#!/usr/bin/python3 -B
"""Run a disposable mixed-release test with real MakeCat, a stock signed package and negative controls."""
import argparse
from pathlib import Path
import tempfile
from zipfile import ZipFile

from catalogs import catalog_members
from driver_inputs import inf_metadata, load_packages, parse_inf
from inspect_15035 import IMAGES, MEDIA, run
from integration import BUILD, store
from package import MOCHA_F1, MOCHA_F2, ROOT, audit, bundle, check_sys, installation_profile, publish, require, sha

STOCK_FOLDER = 'prnms004.inf_arm_bc4981279f5d9365'
STOCK_SIGNER = 'aa7a675277fdc8092647737c1b60771d0182808c8048a59dc9d399f09566c2f5'
LOCAL = '''[Version]
Signature="$Windows NT$"
Class=System
ClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}
Provider="Offline simulation"
DriverVer=03/01/2017,0.0.0.1
[Manufacturer]
%Mfg%=Models,NTarm
[Models.NTarm]
%Mfg%=Install,ROOT\\AVWIFIOFFLINESAMPLE
[Install.NT]
CopyFiles=Files
[Install.NT.Services]
AddService=Sample,0x2,Service
[Service]
ServiceBinary=%12%\\sample.sys
ServiceType=1
StartType=3
ErrorControl=1
[Files]
sample.sys
board.txt
[DestinationDirs]
Files=12
[SourceDisksNames]
1="sample"
[SourceDisksFiles.arm]
sample.sys=1
board.txt=1,"Radio Data"
[Strings]
Mfg="Offline simulation"
'''.replace('\n','\r\n').encode('utf-16')


def reject(label,fn,contains):
    try:
        fn()
    except ValueError as exc:
        require(contains in str(exc),f'{label} failed for an unexpected reason: {exc}')
        return str(exc)
    raise ValueError('Negative control accepted: '+label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=BUILD/'package/SIMULATION.json')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='avwifi-simulation-') as tmp:
        top = Path(tmp)
        root = top/'inputs'
        local = root/'local'
        (local/'Radio Data').mkdir(parents=True)
        image = (ROOT/'touch/vhf/.build/15035/MochaTouchVhf.sys').read_bytes()
        (local/'sample.inf').write_bytes(LOCAL)
        (local/'sample.sys').write_bytes(image)
        (local/'Radio Data/board.txt').write_bytes(b'Synthetic package dependency only.\r\n')
        run('wimlib-imagex','extract',MEDIA/IMAGES['Enterprise'][0],'1','/Windows/System32/DriverStore/FileRepository/'+STOCK_FOLDER,
            '--no-acls','--no-attributes','--dest-dir='+str(root))
        order = [STOCK_FOLDER,'local']
        inputs = load_packages(root,order)
        archive,manifest,digest = publish(root,'mixed-a',top/'releases',order)
        audit(archive,digest,inputs)
        original,issued = manifest['packages']
        cat,report = next(iter(original['catalogs'].items()))
        require(report['mode']=='preserved' and [s['certificate_sha256'] for s in report['signers']]==[STOCK_SIGNER] and
                original['input_sha256']==original['final_sha256'],'Original vendor bytes or signer changed')
        proof = issued['catalogs']['sample.cat']
        require(proof['mode']=='local' and set(proof['members'])=={'sample.inf','sample.sys','Radio Data/board.txt'} and
                issued['added_catalog_declaration']==['sample.inf'] and list(issued['embedded_local_sys'])==['sample.sys'],'Wrong local catalog members')
        identical,_,repin = publish(root,'mixed-a',top/'releases',order)
        require(identical==archive and repin==digest,'Repeat changed the release')
        _,next_release,_ = publish(root,'mixed-b',top/'releases',order)
        first,second = manifest['certificate']['der_sha256'],next_release['certificate']['der_sha256']
        require(first!=second,'A second release reused a development leaf')
        _,only_vendor,_ = publish(root/STOCK_FOLDER,'vendor-only',top/'releases',[])
        require(only_vendor['certificate'] is None and only_vendor['makecat'] is None,'Vendor-only package unexpectedly generated a key')
        with ZipFile(archive) as z:
            contents = {n:z.read(n) for n in z.namelist()}
        pref = issued['path']+'/'
        bad = top/'altered.zip'
        bad.write_bytes(bundle({**contents,pref+'Radio Data/board.txt':b'changed'}))
        vendor_inputs = inputs[0].files
        rejected = {
            'pinned_archive_modification':reject('archive pin',lambda:audit(bad,digest),'Archive SHA-256 mismatch'),
            'changed_nested_payload':reject('unpacked file',lambda:audit(bad),'Package file digest differs'),
            'changed_local_catalog_member':reject('local membership',lambda:catalog_members(contents[pref+'sample.cat'],{'Radio Data/board.txt':b'wrong'},local_names=True),'CAT does not cover'),
            'changed_vendor_inf':reject('vendor INF',lambda:catalog_members(vendor_inputs[cat],{original['install_infs'][0]:b'changed'},local_names=False),'CAT does not cover'),
            'missing_inf_dependency':reject('required source',lambda:parse_inf('sample.inf',LOCAL,{'sample.inf':LOCAL,'sample.sys':image}),'missing package file'),
        }
        wrong = bytearray(image)
        pe = check_sys('sample.sys',image)
        position = pe.FILE_HEADER.get_field_absolute_offset('Machine')
        wrong[position:position+2] = b'\x64\xaa'
        rejected['arm64_driver'] = reject('wrong arch',lambda:check_sys('sample.sys',bytes(wrong)),'Expected ARMNT')
        f2 = inf_metadata('MochaSdio.inf',(ROOT/'wifi/MochaSdio.inf').read_bytes())
        f1 = inf_metadata('MochaWlan.inf',(ROOT/'wifi-ndis/MochaWlan.inf').read_bytes())
        helper = ('03-sdio-f2',{'MochaSdio.inf':f2})
        miniport = ('04-wlan-f1',{'MochaWlan.inf':f1})
        profile = installation_profile([helper,miniport])
        require(profile['transport_sdio_ids']==[MOCHA_F2] and profile['network_sdio_ids']==[MOCHA_F1] and not profile['diagnostic_sdio_ids'],'Distinct F2/F1 function pairing failed')
        for label,device_id in [('probe_competes_with_network_driver',MOCHA_F1),('generic_card_claim_competes',MOCHA_F1.split('&fn_')[0])]:
            diagnostic = {**f2,'models':[{'ids':[device_id]}]}
            rejected[label] = reject(label,lambda:installation_profile([('probe',{'probe.inf':diagnostic}),miniport]),'same SDIO function')
        rejected['helper_after_net'] = reject('wrong board order',lambda:installation_profile([miniport,helper]),'F2 transport before')
        (local/'Radio Data/board.txt').write_bytes(b'different source revision')
        rejected['changed_input_same_release_id'] = reject('immutable release',lambda:publish(root,'mixed-a',top/'releases',order),'Inputs or installation order differ')
        result = {'scope':'Disposable packaging simulation on Linux; no device or Windows guest started',
                  'stock_source':STOCK_FOLDER,'stock_signer_sha256':STOCK_SIGNER,'stock_files_preserved':len(original['final_sha256']),
                  'local_members':list(proof['members']),'local_primary_signer_sha256':first,'second_release_signer_sha256':second,
                  'repeat_zip_sha256':repin,'vendor_only_has_local_certificate':False,'negative_controls':rejected,
                  'board_function_pair':profile,'guest_kernel_admission':None,'physical_audio':None,'physical_wifi':None}
    store(args.output,result)
    print('Mixed release, two isolated leaves, identical rerun, vendor-only release and',len(rejected),'negative controls passed:',args.output)


if __name__=='__main__':
    main()
