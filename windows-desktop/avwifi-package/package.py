#!/usr/bin/python3 -B
"""Build and independently recheck a multi-driver Windows 15035 ARM32 development release."""
import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
from hashlib import sha1
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from catalogs import ROOT, TOOL_ROOT, cat_fields, catalog_members, makecat_session, pe_image, sip_hash
from driver_inputs import inf_metadata, load_packages, parse_inf, safe_path
from build_pio_1m_dev_package import SG, run, certificate
from return_preflight import require
from stage_catalog_tools import TOOL_MANIFEST_SHA256

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'touch/package'))
from issue import EARLIEST, GUEST_CLOCK, bundle, encoded, sha

OUTPUT = ROOT/'build/windows-avwifi-15035/package/releases'
CERT = 'Mocha-AVWiFi-15035-LOCAL-DEV.cer'
ARCHIVE = 'Mocha-AVWiFi-15035-ARM32.zip'
CONTROLS = ('install.ps1','observe.ps1','NativeObservation.cs','GUEST.md')


def subject(label):
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,23}',label),'Invalid release label (1 to 24 ASCII letters, digits, dots, underscores or hyphens)')
    return 'Mocha AVWiFi '+label+' ARM32 15035 local development'


@contextmanager
def signer(label, work):
    key = rsa.generate_private_key(public_exponent=65537,key_size=3072)
    pub = key.public_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject(label))])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pub)
            .serial_number(x509.random_serial_number()).not_valid_before(EARLIEST)
            .not_valid_after(datetime.now(timezone.utc)+timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub),critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(pub),critical=False)
            .sign(key,hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    certificate(der,subject(label))  # Same local-leaf checks as the SDMMC3 path at issuance.
    pem = work/'public.pem'
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    with os.fdopen(os.memfd_create('mocha-avwifi-one-release',os.MFD_CLOEXEC),'w+b') as secret:
        secret.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        del key
        def sign(name,data):
            secret.seek(0)
            with tempfile.TemporaryDirectory(dir=work) as d:
                source = Path(d)/Path(name).name
                result = Path(d)/'out'
                source.write_bytes(data)
                subprocess.run([SG,'sign','-h','sha256','-certs',pem,'-key',f'/proc/self/fd/{secret.fileno()}',
                                '-in',source,'-out',result],pass_fds=(secret.fileno(),),check=True,capture_output=True,timeout=120)
                return result.read_bytes()
        yield der,sign


def cert_info(der,label):
    cert = x509.load_der_x509_certificate(der)
    cert.verify_directly_issued_by(cert)
    require(cert.subject==x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject(label))]) and
            cert.subject==cert.issuer and cert.public_key().key_size==3072 and
            isinstance(cert.public_key(),rsa.RSAPublicKey) and not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
            list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[ExtendedKeyUsageOID.CODE_SIGNING],
            'Unexpected public development certificate')
    dates = [d.replace(tzinfo=timezone.utc) for d in (cert.not_valid_before,cert.not_valid_after)]
    require(dates[0]<=GUEST_CLOCK<=dates[1],'15035 guest clock outside certificate validity')
    return {'file':CERT,'der_sha256':sha(der),'thumbprint':sha1(der).hexdigest(),'subject':subject(label),
            'valid_utc':[d.isoformat() for d in dates],'timestamped':False}


def preserved(cat,files):
    return cat in files and bool(cat_fields(files[cat])[1])


def selected(cat,layout,files,local):
    names = [n for n in files if not n.lower().endswith('.cat')] if local else sorted({n for s in layout[cat].values() for n in s})
    return {n:files[n] for n in names}


def check_sys(name,raw):
    pe = pe_image(name,raw)
    require(pe and (pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic,pe.OPTIONAL_HEADER.Subsystem)==(0x1c4,0x10b,1),
            'Expected ARMNT PE32 native SYS: '+name)
    return pe


MOCHA_F1 = r'sd\vid_02d0&pid_4354&fn_1'
MOCHA_F2 = r'sd\vid_02d0&pid_4354&fn_2'


def same_sdio_function(left,right):
    if left==right:
        return True
    def terms(device_id):
        return dict(part.split('_',1) for part in device_id[3:].split('&') if '_' in part)
    a,b = terms(left),terms(right)
    shared = a.keys() & b.keys()
    # The generic VID/PID can claim either function. A different FN, revision
    # or OEM qualifier distinguishes the corresponding hardware IDs.
    return {'vid','pid'}<=shared and all(a[k]==b[k] for k in shared)


def installation_profile(details,format_version=3):
    probe_ids,helper_ids,net_ids = set(),set(),set()
    roles,known = {},[]
    helper_order,net_order = None,None
    for folder,infs in details:
        roles[folder] = {}
        for name,inf in infs.items():
            ids = {x.casefold() for m in inf['models'] for x in m['ids'] if x.lower().startswith('sd\\')}
            services = {s.casefold() for s in inf['services']}
            role = (inf['class'] or '').casefold()
            if 'mochasdio' in services and ids:
                if format_version>=3 and role=='system' and ids=={MOCHA_F2}:
                    helper_ids.update(ids)
                    helper_order = len(known)
                    role = 'SDIO function 2 transport'
                else:
                    probe_ids.update(ids)
                    role = 'diagnostic SDIO probe'
            elif role=='net' and ids:
                net_ids.update(ids)
                role = 'SDIO network miniport'
                if 'mochawlan' in services and MOCHA_F1 in ids:
                    net_order = len(known)
            roles[folder][name] = role
            if format_version>=3 and ids:
                for claimed,owner in known:
                    for other in ids:
                        if same_sdio_function(claimed,other):
                            raise ValueError(f'Drivers target the same SDIO function: {owner} ({claimed}) / {folder}/{name} ({other})')
                known.extend((device_id,folder+'/'+name) for device_id in sorted(ids))
    profile = {'roles':roles,'diagnostic_sdio_ids':sorted(probe_ids),'network_sdio_ids':sorted(net_ids)}
    if format_version>=3:
        require(helper_order is None or net_order is None or helper_order<net_order,'Install the F2 transport before the F1 network miniport')
        profile['transport_sdio_ids'] = sorted(helper_ids)
    else:
        # Recheck the selection policy used by existing manifests.
        require(not any(a==b or a.startswith(b+'&fn_') or b.startswith(a+'&fn_') or b.startswith('sd\\class_')
                        for a in probe_ids for b in net_ids),'Diagnostic and Net drivers target the same SDIO function')
    return profile


def issue(packages,label,work):
    details = {p.folder:{n:inf_metadata(n,p.files[n]) for group in p.catalogs.values() for n in group} for p in packages}
    profile = installation_profile(details.items())
    all_local = {p.folder:[cat for cat in p.catalogs if not preserved(cat,p.files)] for p in packages}
    local_needed = any(all_local.values())
    data = {n:(HERE/n).read_bytes().replace(b'\r\n',b'\n').replace(b'\n',b'\r\n') for n in CONTROLS}
    records = []
    with ExitStack() as stack:
        if local_needed:
            der,sign = stack.enter_context(signer(label,work))
            make = stack.enter_context(makecat_session())
            data[CERT] = der
        for i,p in enumerate(packages,1):
            files = p.files.copy()
            local = all_local[p.folder]
            vendor = set(p.catalogs)-set(local)
            if vendor and p.updated_inf:
                raise ValueError('A signed package requires its unchanged, catalog-declaring INF: '+p.folder)
            extra_cats = [n for n in files if n.lower().endswith('.cat') and n not in p.catalogs]
            if p.updated_inf and any(preserved(n,files) for n in extra_cats):
                raise ValueError('Original signed catalog is not declared by the INF: '+p.folder)
            protected = {n for c in vendor for n in selected(c,p.catalogs,files,False)}
            embedded = {}
            for n,raw in list(files.items()):
                if n.lower().endswith('.sys') and (local or n in protected):
                    pe = check_sys(n,raw)
                    if local and n not in protected and not pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size:
                        unsigned = sip_hash(raw,pe,'sha256').hex()
                        files[n] = sign(n,raw)
                        require(unsigned==sip_hash(files[n],check_sys(n,files[n]),'sha256').hex(),'SYS image changed during signing: '+n)
                        embedded[n] = unsigned
            reports = {}
            for cat,layout in p.catalogs.items():
                is_local = cat in local
                members = selected(cat,p.catalogs,files,is_local)
                if is_local:
                    files[cat] = sign(cat,make(cat,members))
                reports[cat] = {'mode':'local' if is_local else 'preserved','infs':list(layout),
                                **catalog_members(files[cat],members,local_names=is_local)}
            path = f'packages/{i:02d}'
            records.append({'input_directory':p.folder,'path':path,'install_infs':[n for members in p.catalogs.values() for n in members],
                    'input_sha256':p.input_sha256,'final_sha256':{n:sha(raw) for n,raw in files.items()},
                    'added_catalog_declaration':p.updated_inf,'embedded_local_sys':embedded,'catalogs':reports,
                    'inf_details':details[p.folder]})
            data.update({path+'/'+n:raw for n,raw in files.items()})
    manifest = {'format':3,'installation_profile':profile,'release':label,'target':'Windows 10 Enterprise ARM32 15035','certificate':cert_info(data[CERT],label) if local_needed else None,
                'makecat':{'manifest_sha256':TOOL_MANIFEST_SHA256,'exe_sha256':sha((TOOL_ROOT/'x64/makecat.exe').read_bytes())} if local_needed else None,
                'controls_sha256':{n:sha(data[n]) for n in CONTROLS},'packages':records}
    data['RELEASE.json'] = encoded(manifest)
    return data


def audit(path,pin=None,inputs=None):
    blob = path.read_bytes()
    archive_hash = sha(blob)
    require(pin is None or pin.lower()==archive_hash,'Archive SHA-256 mismatch')
    with ZipFile(BytesIO(blob)) as z:
        names = z.namelist()
        require(all(safe_path(n)==n for n in names) and len({n.casefold() for n in names})==len(names),'Ambiguous ZIP path')
        manifest = json.loads(z.read('RELEASE.json'))
        label,info,packages = manifest['release'],manifest['certificate'],manifest['packages']
        subject(label)
        require(manifest['format'] in (1,2,3) and packages and manifest['target']=='Windows 10 Enterprise ARM32 15035','Unexpected release format or target')
        profile = installation_profile(((p['input_directory'],{n:p['inf_details'][n] for n in p['install_infs']})
                                        for p in packages),manifest['format'])
        if manifest['format']>=2:
            require(profile==manifest['installation_profile'],'Installation role or SDIO function policy differs')
        expected = {'RELEASE.json',*CONTROLS}
        require(manifest['controls_sha256']=={n:sha(z.read(n)) for n in CONTROLS},'Guest installation file differs')
        if inputs is not None:
            require([(p.folder,p.input_sha256) for p in inputs]==[(p['input_directory'],p['input_sha256']) for p in packages],
                    'Inputs or installation order differ from this release; choose a new release ID')
        with tempfile.TemporaryDirectory(prefix='avwifi-check-') as tmp:
            work = Path(tmp)
            if info:
                der = z.read(CERT)
                require(info==cert_info(der,label),'Public certificate differs')
                expected.add(CERT)
                pem = work/'public.pem'
                pem.write_bytes(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM))
                verify = [SG,'verify','-ignore-cdp','-CAfile',pem,'-time',str(int(GUEST_CLOCK.timestamp())),
                          '-require-leaf-hash','SHA256:'+sha(der)]
            local_seen = False
            for i,p in enumerate(packages,1):
                prefix = p['path']+'/'
                require(prefix==f'packages/{i:02d}/','Incorrect package order')
                files = {n:z.read(prefix+n) for n in p['final_sha256']}
                require(p['final_sha256']=={n:sha(v) for n,v in files.items()},'Package file digest differs')
                expected.update(prefix+n for n in files)
                case = {n.casefold():n for n in files}
                layouts = {}
                infs = sorted(n for n in files if n.lower().endswith('.inf'))
                require(infs and sorted(p['install_infs'])==infs,'Missing/duplicate install INF')
                require(p['inf_details']=={n:inf_metadata(n,files[n]) for n in infs},'INF integration metadata differs')
                for n in p['install_infs']:
                    c,unchanged,needs = parse_inf(n,files[n],files)
                    require(unchanged==files[n],'Published INF has no catalog declaration')
                    layouts.setdefault(case[c.casefold()],{})[n] = needs
                require(set(layouts)==set(p['catalogs']),'Catalog declarations differ from manifest')
                for c,layout in layouts.items():
                    report = p['catalogs'][c]
                    local = report['mode']=='local'
                    require(local or report['mode']=='preserved','Unknown catalog mode')
                    selected_files = selected(c,layouts,files,local)
                    proof = catalog_members(files[c],selected_files,local_names=local)
                    require(report=={'mode':report['mode'],'infs':list(layout),**proof},'Catalog evidence differs: '+c)
                    required = {n for req in layout.values() for n in req}
                    for n in required:
                        if n.lower().endswith('.sys'):
                            check_sys(n,files[n])
                    if local:
                        local_seen = True
                        require(info and [s['certificate_sha256'] for s in proof['signers']]==[info['der_sha256']],
                                'Local CAT signer does not match release leaf')
                        (work/'proof.cat').write_bytes(files[c])
                        run(verify+['-in',work/'proof.cat'])
                        for member in sorted(required):
                            if member.lower().endswith('.sys'):
                                (work/'member.sys').write_bytes(files[member])
                                run(verify+['-catalog',work/'proof.cat','-in',work/'member.sys'])
                    else:
                        require(all(p['input_sha256'][n]==p['final_sha256'][n] for n in {c,*required}),
                                'Preserved package bytes differ: '+c)
                for n,digest in p['embedded_local_sys'].items():
                    require(info and n.lower().endswith('.sys') and sip_hash(files[n],check_sys(n,files[n]),'sha256').hex()==digest,
                            'Embedded SYS content differs: '+n)
                    (work/'proof.sys').write_bytes(files[n])
                    run(verify+['-in',work/'proof.sys'])
                if inputs is not None:
                    source = inputs[i-1]
                    require(p['added_catalog_declaration']==source.updated_inf,'Unexpected INF rewrite list')
                    require(all(files[n]==source.files[n] for n in infs),'Published INF differs from source and catalog declaration')
                    require(all(sip_hash(source.files[n],check_sys(n,source.files[n]),'sha256').hex()==d
                                for n,d in p['embedded_local_sys'].items()),'Signed image differs from supplied source')
                    expected_modes = {c:('preserved' if preserved(c,source.files) else 'local') for c in source.catalogs}
                    require(expected_modes=={c:r['mode'] for c,r in p['catalogs'].items()},'Source catalog mode differs')
                generated = {c for c,r in p['catalogs'].items() if r['mode']=='local'}
                changed = generated | set(p['embedded_local_sys']) | set(p['added_catalog_declaration'])
                require(set(p['input_sha256'])|generated==set(files) and all(p['input_sha256'][n]==p['final_sha256'][n] for n in set(files)-changed),'Unapproved source delta')
            require(local_seen==bool(info),'Development certificate and local package status differ')
        require(set(names)==expected,'Unexpected archive content')
    return manifest,archive_hash


def publish(root,label,output,order):
    subject(label)
    root = root.resolve(strict=True)
    output = output.resolve()
    require(root!=output and root not in output.parents,'Place the output outside the driver input tree')
    inputs = load_packages(root,order)
    output.mkdir(parents=True,exist_ok=True)
    fd = os.open(output,os.O_DIRECTORY|os.O_RDONLY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        dest = output/label
        if dest.exists():
            pin = (dest/'SHA256SUMS').read_text().split()[0]
            manifest,digest = audit(dest/ARCHIVE,pin,inputs)
            require(manifest['release']==label,'Existing release label differs')
            if manifest['certificate']:
                require(sha((dest/CERT).read_bytes())==manifest['certificate']['der_sha256'],'Standalone public certificate differs')
        else:
            with tempfile.TemporaryDirectory(prefix='.release-',dir=output) as temp:
                work = Path(temp)
                data = issue(inputs,label,work)
                staged = work/'release'
                staged.mkdir()
                archive = staged/ARCHIVE
                archive.write_bytes(bundle(data))
                manifest,digest = audit(archive,inputs=inputs)
                sums = digest+'  '+ARCHIVE+'\n'
                if CERT in data:
                    (staged/CERT).write_bytes(data[CERT])
                    sums += sha(data[CERT])+'  '+CERT+'\n'
                (staged/'SHA256SUMS').write_text(sums)
                staged.rename(dest)
        return dest/ARCHIVE,manifest,digest
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='cmd',required=True)
    pack = commands.add_parser('pack',help='Issue once; identical reruns verify the existing release')
    pack.add_argument('input',type=Path)
    pack.add_argument('--release',required=True)
    pack.add_argument('--output-root',type=Path,default=OUTPUT)
    pack.add_argument('--package',action='append',default=[],help='Relative INF directory in desired installation order; repeat for all packages')
    verify = commands.add_parser('verify',help='Recheck final bytes, CAT signatures, INF dependencies and embedded local signatures')
    verify.add_argument('archive',type=Path)
    verify.add_argument('--sha256',help='Expected hash received separately')
    verify.add_argument('--input',type=Path,help='Also check the original source directories')
    verify.add_argument('--package',action='append',default=[])
    args = parser.parse_args()
    os.umask(0o077)
    if args.cmd=='pack':
        path,manifest,digest = publish(args.input,args.release,args.output_root,args.package)
    else:
        path = args.archive
        manifest,digest = audit(path,args.sha256,load_packages(args.input,args.package) if args.input else None)
    print(json.dumps({'archive':str(path),'archive_sha256':digest,'release':manifest['release'],
        'certificate':manifest['certificate'],'install_order':[p['input_directory'] for p in manifest['packages']]},indent=2))


if __name__=='__main__':
    main()
