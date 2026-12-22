#!/usr/bin/python3 -B
"""Check the existing Mocha AV/Wi-Fi artifacts against stock Enterprise without rebuilding them."""
import argparse
from functools import lru_cache
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

import pefile

from driver_inputs import inf_metadata, parse_inf
from inspect_15035 import CLSID, IMAGES, MAPPERS, MEDIA, MMROOT, NETSH, hashes, run
from package import MOCHA_F1, MOCHA_F2, ROOT, check_sys, installation_profile, require, sha

BUILD = ROOT/'build/windows-avwifi-15035'
EVIDENCE = BUILD/'package/TARGET-15035.json'
STOCK = MEDIA/IMAGES['Enterprise'][0]


def store(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=path.parent,delete=False) as f:
        json.dump(data,f,indent=2,ensure_ascii=False)
        f.write('\n')
    Path(f.name).replace(path)


def artifact(path):
    raw = path.read_bytes()
    return {'file':path.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':sha(raw)}


def media_checks():
    matrix = json.loads(EVIDENCE.read_bytes())
    require([(r['wim'],r['index'],r['wim_sha256']) for r in matrix]==[
        ('install.wim',1,IMAGES['Enterprise'][2]),('boot.wim',1,IMAGES['WinPE'][2]),('boot.wim',2,IMAGES['WinPE'][2])], 'Unexpected target evidence')
    require(hashes(STOCK)['sha256']==IMAGES['Enterprise'][2],'Enterprise WIM digest changed')
    for record in matrix:
        reg = record['registry']
        services,groups,components = reg['services'],reg['svchost_groups'],record['pe_export_tables']
        files,software = record['files'],reg['software']
        for svc in ('AudioEndpointBuilder','Audiosrv'):
            require(services[svc]['Start']==2 and groups[svc]['service_listed'] and components[svc+'.dll' if svc=='AudioEndpointBuilder' else 'audiosrv.dll']['exports']['ServiceMain'],'Audio service evidence changed')
        require(software[CLSID]['(Default)'].lower().endswith('mmdevapi.dll') and
                all(components['winmm.dll']['exports'][n] for n in ('waveOutOpen','waveOutWrite')),'WaveOut/MMDevice entry missing')
        if record['wim']=='install.wim':
            for svc,dll in [('WlanSvc','wlansvc.dll'),('Wcmsvc','wcmsvc.dll')]:
                require(groups[svc]['service_listed'] and components[dll]['exports'][services[svc]['ServiceMain']],'Wireless service entry missing')
            require(services['WlanSvc']['Start']==3 and {v.lower() for v in services['WlanSvc']['DependOnService']}=={'nativewifip','rpcss','ndisuio','wcmsvc'},'WlanSvc deps differ')
            require({v.lower() for v in services['Wcmsvc']['DependOnService']}=={'rpcss','nsi'} and all(services[k] for k in ('NativeWifiP','RpcSs','Ndisuio','NSI','WdiWiFi','SDBus')),'Wireless dependency registration missing')
            require(software[NETSH]['wlancfg']=='wlancfg.dll' and components['wlancfg.dll']['exports']['InitHelperDll'] and
                    all(components['wlanapi.dll']['exports'][n] for n in ('WlanScan','WlanGetNetworkBssList','WlanConnect','WlanQueryInterface')),'Native Wi-Fi entry missing')
            require(software[MAPPERS]['wavemapper']=='msacm32.drv' and files['/Windows/Media/chimes.wav'],'Desktop playback entry missing')
        else:
            require(all(services[s] is None for s in ('WlanSvc','Wcmsvc','NativeWifiP','WdiWiFi')) and not files['/Windows/System32/wlanapi.dll'] and not software[NETSH]['wlancfg'],'Stock PE wireless evidence changed')
    r = matrix[0]['registry']
    return {'evidence':artifact(EVIDENCE),'install_wim_sha256':matrix[0]['wim_sha256'],'index':1,
            'control_set':r['control_set'],'audio_services':{s:r['services'][s] for s in ('Audiosrv','AudioEndpointBuilder')},
            'MMDeviceEnumerator':r['software'][CLSID],'stock_render_capture_keys':r['software'][MMROOT],
            'wireless_services':{s:r['services'][s] for s in ('WlanSvc','Wcmsvc','NativeWifiP','RpcSs','Ndisuio','NSI','WdiWiFi','SDBus')},
            'netsh_wlan_helper':r['software'][NETSH]['wlancfg'],'stock_pe_wireless':{'indexes':[1,2],'scan':False,'connect':False}}


@lru_cache(maxsize=None)
def stock_providers():
    base = '/Windows/System32'
    listing = run('wimlib-imagex','dir',STOCK,'1','--path='+base).stdout.decode().splitlines()
    return {p.casefold():p for p in listing if p.rpartition('/')[0].casefold() in (base.casefold(),base.casefold()+'/drivers')}


@lru_cache(maxsize=None)
def provider(name):
    folder = 'drivers/' if name.lower().endswith('.sys') else ''
    path = stock_providers().get(('/Windows/System32/'+folder+name).casefold())
    require(path is not None,'Missing loader provider on stock Enterprise: '+name)
    raw = run('wimlib-imagex','extract',STOCK,'1',path,'--to-stdout').stdout
    p = pefile.PE(data=raw,fast_load=True)
    require(p.FILE_HEADER.Machine==0x1c4,'Unexpected target machine '+name)
    p.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    symbols = p.DIRECTORY_ENTRY_EXPORT.symbols
    return sha(raw),{s.name.decode() for s in symbols if s.name}|{'#'+str(s.ordinal) for s in symbols}


def resolve_imports(imports):
    for name,entries in imports.items():
        _,names = provider(name)
        require(set(entries)<=names,f'Missing Enterprise imports from {name}: {sorted(set(entries)-names)}')
    return {n:{'provider_sha256':provider(n)[0],'exports':v} for n,v in imports.items()}


def linked_driver(image,inf):
    raw = image.read_bytes()
    pe = check_sys(image.name,raw)
    require(pe.OPTIONAL_HEADER.AddressOfEntryPoint & 1,'Missing Thumb entry '+image.name)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    imports = {m.dll.decode().lower():[s.name.decode() if s.name else '#'+str(s.ordinal) for s in m.imports] for m in pe.DIRECTORY_ENTRY_IMPORT}
    inf_bytes = inf.read_bytes()
    cat,_,deps = parse_inf(inf.name,inf_bytes,{inf.name:inf_bytes,image.name:raw})
    return {'sys':artifact(image),'inf':artifact(inf),'inf_details':inf_metadata(inf.name,inf_bytes),'declared_cat':cat,
            'declared_inputs':deps,'linked_imports':resolve_imports(imports),'security_directory_bytes':pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size}


def acpi(path,device,hid,tokens):
    raw = path.read_bytes()
    require(raw[:4]==b'SSDT' and len(raw)==struct.unpack_from('<I',raw,4)[0] and not sum(raw)%256,'SSDT header/checksum differs')
    with tempfile.TemporaryDirectory(prefix='avwifi-aml-read-') as tmp:
        target = Path(tmp)/'table'
        subprocess.run([ROOT/'.deps/acpica/usr/bin/iasl','-p',target,'-d',path],cwd=tmp,check=True,capture_output=True,timeout=20)
        dsl = target.with_suffix('.dsl').read_text()
    for expected in [f'Device ({device})',f'Name (_HID, "{hid}")',*tokens]:
        require(expected in dsl,'Missing decoded AML resource '+expected)
    return {**artifact(path),'device':device,'hid':hid,'checksum':sum(raw)%256,'verified_terms':tokens}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=BUILD/'package/INTEGRATION.json')
    args = parser.parse_args()
    target = media_checks()
    hostdir,adir = BUILD/'wifi-board',BUILD/'audio-windows'
    host = linked_driver(hostdir/'mochawifi.sys',hostdir/'mochawifi.inf')
    host_ids = {i for m in host['inf_details']['models'] for i in m['ids']}
    require(host_ids=={r'ACPI\MOCH0001'} and host['inf_details']['class']=='SDHost' and 'SdPortInitialize' in host['linked_imports']['sdport.sys']['exports'],'SDMMC1 binding mismatch')
    host['ssdt'] = acpi(hostdir/'SDC1.aml','SDC1','MOCH0001',['0x700B0000','0x00000200','0x0000002E','Device (WFN1)','Device (WFN2)'])
    host['role'] = 'SDMMC1 host controller'
    board = json.loads((hostdir/'build.json').read_bytes())
    require(host['sys']['sha256']==board['sha256'],'Host changed since its own build')
    audio = {'ssdt':acpi(BUILD/'audio/AUD0.aml','AUD0','MOCH0002',['0x70301000','0x00000088']),
             'inf_details':inf_metadata('MochaAud.inf',(ROOT/'audio-windows/MochaAud.inf').read_bytes())}
    require(any(r'ACPI\MOCH0002' in m['ids'] for m in audio['inf_details']['models']) and
            {'ks.inf','wdmaudio.inf'}<=set(audio['inf_details']['includes']) and len(audio['inf_details']['interfaces'])>=4,'Audio model/interfaces mismatch')
    build = runpy.run_path(str(ROOT/'audio-windows/build.py'))
    obj,refs,pc = {},set(),set()
    for stem in ('adapter','filters','stream'):
        path = adir/'objects'/(stem+'.obj')
        sym = build['coff_symbols'](path)
        board_refs = sorted(k for k,v in sym.items() if v==0 and k.startswith('MochaBoard'))
        pc_refs = sorted(k[6:] for k,v in sym.items() if v==0 and k.startswith('__imp_Pc'))
        obj[stem] = {**artifact(path),'board_imports':board_refs,'portcls_imports':pc_refs}
        refs.update(board_refs)
        pc.update(pc_refs)
        if stem=='filters':
            require(all(any(k.startswith('?'+f+'@@') and v>0 for k,v in sym.items()) for f in ('WaveFilter','TopologyFilter')),'Missing actual filter descriptors')
    require(refs==build['ABI'] and {'PcInitializeAdapterDriver','PcRegisterPhysicalConnection','PcRegisterSubdevice'}<=pc,'Audio object ABI mismatch')
    audio.update(objects=obj,portcls=resolve_imports({'portcls.sys':sorted(pc)}),board_abi=sorted(refs))
    linked = adir/'unsigned/MochaAud.sys'
    audio['linked_driver'] = linked_driver(linked,linked.with_suffix('.inf')) if linked.is_file() else None
    transport = BUILD/'wifi/driver/MochaSdio.sys'
    miniport = BUILD/'wifi-ndis/MochaWlan.sys'
    f2 = linked_driver(transport,transport.with_suffix('.inf')) if transport.is_file() else None
    f1 = linked_driver(miniport,miniport.with_suffix('.inf')) if miniport.is_file() else None
    wireless = [(k,{v['inf']['file']:v['inf_details']}) for k,v in [('F2',f2),('F1',f1)] if v]
    roles = installation_profile(wireless)
    if f2:
        require(roles['transport_sdio_ids']==[MOCHA_F2] and 'WdfVersionBind' in f2['linked_imports']['wdfldr.sys']['exports'],'F2 transport or KMDF binding differs')
    if f1:
        require(roles['network_sdio_ids']==[MOCHA_F1] and 'NdisMRegisterMiniportDriver' in f1['linked_imports']['ndis.sys']['exports'],'F1 Net binding or NDIS registration differs')
    report = {'target':target,'host':host,'audio':audio,'sdio_f2_transport':f2,'sdio_f1_network':f1,'wireless_roles':roles,
        'integration_roles':['SDMMC1 host binds ACPI\\MOCH0001','Audio render binds ACPI\\MOCH0002',
                             'MochaSdio binds BCM4354 FN_2 for data transport','MochaWlan binds BCM4354 FN_1 as the network miniport'],
        'physical_observations':{'booted_on_board':None,'speaker_heard':None,'wlan_scan':None,'associated':None,'traffic':None}}
    store(args.output,report)
    print(json.dumps({'report':str(args.output),'sdmmc1_sys':host['sys']['sha256'],'portcls_imports':len(pc),'board_abi':len(refs),
                      'audio_linked':bool(audio['linked_driver']),'f2_linked':bool(f2),'f1_linked':bool(f1)},indent=2))


if __name__=='__main__':
    main()
