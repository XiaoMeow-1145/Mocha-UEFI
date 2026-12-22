#!/usr/bin/python3 -B
"""Inspect the stock ARM32 WIM indexes without applying or modifying an image."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'touch/package'), str(ROOT / 'windows-desktop')]
from target_15035 import IMAGES, MEDIA
from deploy_media import hashes, hive_node, hive_value, hivex_module, run

SYSTEM32 = '''audiodg.exe AudioEng.dll AudioSes.dll AudioEndpointBuilder.dll audiosrv.dll
MMDevAPI.dll winmm.dll winmmbase.dll wdmaud.drv msacm32.drv ksuser.dll
mmsys.cpl SndVol.exe wlansvc.dll wlanapi.dll wlancfg.dll wlanext.exe wlanmsm.dll
wlansec.dll wlanutil.dll wcmsvc.dll certutil.exe pnputil.exe drvload.exe bcdedit.exe
netsh.exe sc.exe net.exe reg.exe svchost.exe control.exe rundll32.exe dism.exe
wpeinit.exe ipconfig.exe ping.exe WindowsPowerShell/v1.0/powershell.exe'''.split()
DRIVERS = 'portcls.sys ks.sys swenum.sys drmk.sys WdiWiFi.sys nwifi.sys vwifibus.sys vwififlt.sys ndis.sys ndisuio.sys sdbus.sys sdport.sys sdstor.sys'.split()
INFS = 'audioendpoint.inf wdmaudio.inf ks.inf netnwifi.inf netvwifibus.inf sdbus.inf sdstor.inf'.split()
SERVICES = '''AudioEndpointBuilder Audiosrv RpcSs PlugPlay MMCSS WlanSvc Wcmsvc NativeWifiP
Ndisuio NDIS NSI WdiWiFi vwifibus vwififlt SDBus SDPort SDstor swenum AudioEndpoint'''.split()
EXPORTS = {
    'MMDevAPI.dll': ['DllGetClassObject', 'ActivateAudioInterfaceAsync'],
    'winmm.dll': ['waveOutGetNumDevs','waveOutGetDevCapsW','waveOutOpen','waveOutPrepareHeader','waveOutWrite','waveOutClose','PlaySoundW'],
    'wlansvc.dll': ['WlanSvcMain'], 'wcmsvc.dll': ['WcmSvcMain'], 'wlancfg.dll': ['InitHelperDll'],
    'wlanapi.dll': ['WlanOpenHandle','WlanEnumInterfaces','WlanScan','WlanGetAvailableNetworkList','WlanGetNetworkBssList','WlanSetProfile','WlanConnect','WlanRegisterNotification','WlanQueryInterface'],
    'ndis.sys': ['NdisMRegisterMiniportDriver','NdisMRegisterWdiMiniportDriver','NdisMDeregisterWdiMiniportDriver'],
    'WdiWiFi.sys': ['Wdi_NdisMRegisterWdiMiniportDriver','Wdi_NdisMDeregisterWdiMiniportDriver'],
    'sdbus.sys': [],  # SD bus clients obtain SDBUS_INTERFACE_STANDARD via PnP.
    'sdport.sys': ['SdPortInitialize'], 'portcls.sys': ['PcInitializeAdapterDriver', 'PcRegisterSubdevice'],
    'audiosrv.dll': ['ServiceMain'], 'AudioEndpointBuilder.dll': ['ServiceMain'],
}
CLSID = r'Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}\InprocServer32'
MMROOT = r'Microsoft\Windows\CurrentVersion\MMDevices\Audio'
MAPPERS = r'Microsoft\Windows NT\CurrentVersion\Drivers32'
SVCHOST = r'Microsoft\Windows NT\CurrentVersion\Svchost'
NETSH = r'Microsoft\NetSh'
CLASS = '\\Control\\Class\\'
CLASSES = {'AudioEndpoint':'{c166523c-fe0c-4a94-a586-f1a80cfbbf3e}', 'Media':'{4d36e96c-e325-11ce-bfc1-08002be10318}', 'Net':'{4d36e972-e325-11ce-bfc1-08002be10318}', 'SDHost':'{a0a588a4-c46f-4b37-b7ea-c82fe89870c6}'}


def registry(work):
    lib = hivex_module()
    system, software = [lib.Hivex(str(work / 'Windows/System32/config' / n)) for n in ('SYSTEM','SOFTWARE')]
    select = {k:hive_value(system,'Select',k) for k in ('Current','Default','LastKnownGood')}
    cs = 'ControlSet%03d' % (select['Current'] or select['Default'])
    def value(hive, path, name):
        data = hive_value(hive, path, name)
        if isinstance(data,bytes):
            return data.decode('utf-16-le').rstrip('\0').split('\0') if data else []
        return data
    services = {}
    service_groups = {}
    for name in SERVICES:
        path = cs + '\\Services\\' + name
        if hive_node(system, path) is None:
            services[name] = None
            continue
        vals = {k:value(system,path,k) for k in ('Start','Type','ImagePath','ObjectName','Group','DependOnService')}
        for parameter in ('ServiceDll','ServiceMain'):
            vals[parameter] = value(system,path+'\\Parameters',parameter)
        services[name] = {k:v for k,v in vals.items() if v is not None}
        image = vals['ImagePath'] or ''
        if ' -k ' in image.lower():
            group = image.split()[image.lower().split().index('-k')+1]
            members = value(software,SVCHOST,group) or []
            service_groups[name] = {'group':group,'service_listed':name.casefold() in [v.casefold() for v in members]}
    def children(hive,path):
        node = hive_node(hive,path)
        return None if node is None else sorted(hive.node_name(n) for n in hive.node_children(node))
    return {'select':select, 'control_set':cs, 'services':services, 'svchost_groups':service_groups,
            'setup_classes':{n:value(system,cs+CLASS+guid,'Class') for n,guid in CLASSES.items()},
            'software':{CLSID:{'(Default)':value(software,CLSID,''),'ThreadingModel':value(software,CLSID,'ThreadingModel')},
                    MAPPERS:{n:value(software,MAPPERS,n) for n in ('wave','wave1','wavemapper','mixer')},
                    NETSH:{n:value(software,NETSH,n) for n in ('wlancfg','wlan','interface','dhcpclient')},
                    MMROOT:{n:children(software,MMROOT+'\\'+n) for n in ('Render','Capture')}}}


def inspect(wim, index, pinned):
    info = run('wimlib-imagex','info',wim,index).stdout.decode().splitlines()
    fields = dict(line.split(':',1) for line in info if ':' in line)
    name,arch,build = [fields[k].strip() for k in ('Name','Architecture','Build')]
    if (arch,build) != ('ARM','15035'):
        raise ValueError(f'Unexpected target {wim.name} index {index}: {arch} {build}')
    paths = run('wimlib-imagex','dir',wim,index,'--path=/Windows').stdout.decode().splitlines()
    entries = {p.casefold():p for p in paths}
    wanted = (['/Windows/System32/'+f for f in SYSTEM32] + ['/Windows/System32/drivers/'+f for f in DRIVERS]
              + ['/Windows/INF/'+f for f in INFS] + ['/Windows/Media/chimes.wav','/Windows/Media/Windows Notify.wav'])
    file_table = {p:entries.get(p.casefold()) for p in wanted}
    with tempfile.TemporaryDirectory(prefix='avwifi-wim-') as d:
        dest = Path(d)
        configs = ['/Windows/System32/config/'+n for n in ('SYSTEM','SOFTWARE')]
        images = {p.rsplit('/',1)[-1]:actual for p,actual in file_table.items() if actual and p.rsplit('/',1)[-1] in EXPORTS}
        run('wimlib-imagex','extract',wim,index,*configs,*images.values(),'--no-acls','--no-attributes',
            '--no-globs','--preserve-dir-structure','--dest-dir='+d)
        exports = {}
        for key, relative in images.items():
            data = (dest / relative.lstrip('/')).read_bytes()
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            if pe.FILE_HEADER.Machine != 0x1c4:
                raise ValueError('Unexpected PE Machine at '+relative)
            names = {sym.name.decode():sym.forwarder for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols if sym.name} if hasattr(pe,'DIRECTORY_ENTRY_EXPORT') else {}
            exports[key] = {'sha256':sha256(data).hexdigest(),'machine':'ARMNT',
                            'exports':{n:(names[n].decode() if names[n] else True) if n in names else False for n in EXPORTS[key]}}
        hives = registry(dest)
        hive_hashes = {p:hashes(dest/p.lstrip('/'))['sha256'] for p in configs}
    return {'wim':wim.name,'index':int(index),'name':name,'architecture':arch,'build':int(build),'wim_sha256':pinned,
            'files':file_table,'pe_export_tables':exports,'registry':hives,'offline_hive_sha256':hive_hashes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    args = parser.parse_args()
    result = []
    for target,indices in [('Enterprise',['1']),('WinPE',['1','2'])]:
        filename,_,pinned = IMAGES[target]
        wim = MEDIA/filename
        if hashes(wim)['sha256'] != pinned:
            raise ValueError('Original media SHA-256 mismatch: '+filename)
        result.extend(inspect(wim,i,pinned) for i in indices)
    data = json.dumps(result,indent=2,ensure_ascii=False)+'\n'
    if args.output:
        args.output.parent.mkdir(exist_ok=True,parents=True)
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=args.output.parent,delete=False) as f:
            f.write(data)
        Path(f.name).replace(args.output)
    else:
        print(data,end='')


if __name__ == '__main__':
    main()
