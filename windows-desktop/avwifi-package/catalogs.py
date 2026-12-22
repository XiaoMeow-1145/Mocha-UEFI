"""MakeCat with the pinned Microsoft runtime; check signed CTL members independently."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import pefile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'touch-platform'),str(ROOT/'windows-desktop/sdmmc3-driver')]
from catalog_trial import CTL, INDIRECT_DATA, NAME_VALUE, PE_SIP, SHA256_OID, der_fields
from build_pio_1m_dev_package import pkcs7
from return_preflight import alg_oid, attribute_map, require, verified_signers
from stage_catalog_tools import RUNTIME_ROOT, TOOL_ROOT, verified_inputs

SHA1_OID = bytes.fromhex('2b0e03021a')


def cat_fields(raw):
    fields = der_fields(pkcs7(raw))
    require(fields and fields[-1][0]==0x31 and len(fields)>=4,'Invalid catalog SignedData')
    kind,wrapped = der_fields(fields[2][1],[6,0xa0])
    require(kind==CTL,'Catalog content is not a Microsoft CTL')
    ctl, = der_fields(wrapped,[0x30])
    return ctl,der_fields(fields[-1][1])


def pe_image(name, raw):
    if not raw.startswith(b'MZ') and Path(name).suffix.casefold() not in ('.sys','.dll','.exe','.drv','.cpl'):
        return None
    return pefile.PE(data=raw,fast_load=True)


def sip_hash(raw, image, alg):
    if image is None:
        return hashlib.new(alg,raw).digest()
    opt = image.OPTIONAL_HEADER
    table = opt.DATA_DIRECTORY[4]
    checksum, directory = opt.get_field_absolute_offset('CheckSum'),table.get_file_offset()
    h = hashlib.new(alg)
    for begin,end in ((0,checksum),(checksum+4,directory),(directory+8,opt.SizeOfHeaders)):
        h.update(raw[begin:end])
    count = opt.SizeOfHeaders
    for section in sorted(image.sections,key=lambda s:s.PointerToRawData):
        n = section.SizeOfRawData
        if n:
            h.update(raw[section.PointerToRawData:section.PointerToRawData+n])
            count += n
    end = len(raw)-table.Size
    if count>end or (table.Size and table.VirtualAddress!=end):
        raise ValueError('Unsupported PE certificate or overlay layout')
    h.update(raw[count:end])
    h.update(b'\0'*(-end % 8))
    return h.digest()


def catalog_members(raw, files, *, local_names):
    ctl,signers = cat_fields(raw)
    require(signers,'CAT has no primary signature')
    identities = verified_signers(raw,ctl,len(signers))
    fields = der_fields(ctl)
    # The subject algorithm follows the CTL usage, optional identifier/sequence and dates.
    pos = next((i for i in range(1,len(fields)-1) if fields[i][0]==0x30 and fields[i+1][0]==0x30 and
                der_fields(fields[i][1])[:1] and der_fields(fields[i][1])[0][0]==6),None)
    require(pos is not None,'Unsupported catalog entry list')
    records = {}
    for _,entry in der_fields(fields[pos+1][1]):
        subject,packed = der_fields(entry,[4,0x31])
        attrs = attribute_map(packed)
        if INDIRECT_DATA not in attrs:
            continue
        indirect, = der_fields(attrs[INDIRECT_DATA],[0x30])
        sip,info = der_fields(indirect,[0x30,0x30])
        algorithm,digest = der_fields(info,[0x30,4])
        alg = {SHA1_OID:'sha1',SHA256_OID:'sha256'}.get(alg_oid(algorithm))
        if alg is None:
            continue
        if len(subject) in (20,32) and subject!=digest:
            continue
        record = (alg,digest,der_fields(sip)[0][1])
        labels = records.setdefault(record,set())
        if NAME_VALUE in attrs:
            for tag,pair in der_fields(attrs[NAME_VALUE]):
                if tag!=0x30:
                    continue
                key,_,value = der_fields(pair,[0x1e,2,4])
                if key.decode('utf-16-be').casefold()=='file':
                    labels.add(value.decode('utf-16-le').rstrip('\0').replace('\\','/').casefold())
    coverage = {}
    for name,data in files.items():
        image = pe_image(name,data)
        for alg in (('sha256',) if local_names else ('sha256','sha1')):
            digest = sip_hash(data,image,alg)
            matches = [labels for (a,h,kind),labels in records.items() if a==alg and h==digest and (image is None or kind==PE_SIP)]
            if matches and (not local_names or any(name.casefold() in names for names in matches)):
                coverage[name] = {'algorithm':alg,'digest':digest.hex()}
                break
        else:
            raise ValueError('CAT does not cover final bytes: '+name)
    return {'signers':identities,'ctl_sha256':hashlib.sha256(ctl).hexdigest(),'members':coverage}


@contextmanager
def makecat_session():
    verified_inputs()
    with tempfile.TemporaryDirectory(prefix='avwifi-makecat-') as temp:
        root = Path(temp)
        kit = root/'kit'
        kit.mkdir()
        for item in (TOOL_ROOT/'x64').iterdir():
            (kit/item.name).symlink_to(item)
        for name in ('crypt32.dll','msasn1.dll'):
            (kit/name).symlink_to(RUNTIME_ROOT/name)
        data = root/'xdg'
        (data/'applications').mkdir(parents=True)
        env = dict(os.environ,WINEPREFIX=str(root/'wine'),WINEARCH='win64',WINEDEBUG='-all',
                   WINEESYNC='0',WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=',XDG_DATA_HOME=str(data),
                   XDG_CONFIG_HOME=str(root/'config'),XDG_CACHE_HOME=str(root/'cache'))
        def execute(args,cwd,timeout):
            # Background Wine services can inherit stdout past cmd.exe's exit.
            # A file lets subprocess wait for the requested process alone.
            with tempfile.TemporaryFile() as log:
                proc = subprocess.run(args,cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
                if proc.returncode:
                    log.seek(0)
                    raise ValueError(f'{args[1]} failed ({proc.returncode}): '+log.read().decode(errors='replace')[-2000:])
        try:
            execute(['wine','cmd','/d','/c','exit /b 0'],root,600)
            env['WINEDLLOVERRIDES'] += ';wintrust,crypt32,msasn1,appxsip,appxpackaging,msisip=n'
            def make(name,files):
                with tempfile.TemporaryDirectory(dir=root,prefix='catalog-') as stage:
                    stage = Path(stage)
                    content = [ '[CatalogHeader]', 'Name='+name, 'PublicVersion=0x00000001', 'EncodingType=0x00010001',
                                'CatalogVersion=2', 'HashAlgorithms=SHA256', '', '[CatalogFiles]' ]
                    payload = stage/'payload'
                    payload.mkdir()
                    for i,(rel,raw) in enumerate(sorted(files.items())):
                        # Use ASCII source aliases. File attributes keep the actual
                        # relative names read by SetupAPI.
                        alias = f'entry{i}'+Path(rel).suffix
                        (payload/alias).write_bytes(raw)
                        winrel = rel.replace('/','\\')
                        content.extend([f'<HASH>entry{i}=payload\\{alias}', f'<HASH>entry{i}ATTR1=0x10010001:File:{winrel}'])
                    cdf = stage/'package.cdf'
                    cdf.write_bytes(('\r\n'.join(content)+'\r\n').encode('cp1252'))
                    execute(['wine',str(kit/'makecat.exe'),'-v','-r','-o','members.txt','Z:'+str(cdf).replace('/','\\')],stage,180)
                    return (stage/name).read_bytes()
            yield make
        finally:
            subprocess.run(['wineserver','-k'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
