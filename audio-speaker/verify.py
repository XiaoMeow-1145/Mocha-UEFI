#!/usr/bin/python3 -B
"""Compile all board sources with the RS5 WDK and audit a linked SYS against 15035."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STOCK = ROOT/'build/windows-avwifi-15035/audio'  # existing, read-only reference inputs
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT/'touch-platform'), str(ROOT/'windows-desktop')]
import verify_wdk as wdk
from deploy_media import run

def compile_board(temp, out):
    env = dict(os.environ, LD_LIBRARY_PATH=':'.join(str(wdk.LLVM/p) for p in ('lib/x86_64-linux-gnu','lib/llvm-18/lib')))
    flags = ['-target','thumbv7-pc-windows-msvc','-fms-compatibility-version=19.15','-fms-extensions','-ffreestanding',
             '-D_ARM_=1','-D_KERNEL_MODE=1','-D_WIN32_WINNT=0x0A00','-DNTDDI_VERSION=0x0A000003',
             '-ivfsoverlay',str(wdk.header_overlay(wdk.KIT,temp)),'-Werror=unknown-escape-sequence','-Os']
    for path in wdk.INCLUDES: flags += ['-isystem',str(wdk.KIT/path)]
    for name in ('board','codec','tegra'):
        subprocess.run([wdk.LLVM/'bin/clang-18',*flags,'-c',HERE/(name+'.c'),'-o',temp/(name+'.obj')],env=env,check=True)
    subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror',HERE/'tests/ring.c','-o',temp/'ring'],check=True)
    subprocess.run([temp/'ring'],check=True)
    subprocess.run([sys.executable,'-B',HERE/'profiles.py','--check'],check=True)
    subprocess.run([ROOT/'.deps/acpica/usr/bin/iasl','-p',str(temp/'AUD0'),str(HERE/'AUD0.asl')],check=True)
    (out/'AUD0.aml').write_bytes((temp/'AUD0.aml').read_bytes())
    print('Compiled three ARMNT hardware objects and ACPI table',flush=True)

def check_stock():
    tree = STOCK / 'ref/stock-boot-86d000.dtb'
    expected = '4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54'
    if hashlib.sha256(tree.read_bytes()).hexdigest() != expected:
        raise ValueError('Factory boot DTB SHA-256 mismatch')
    usr = ROOT / '.deps/sysroot/usr'
    env = dict(os.environ, LD_LIBRARY_PATH=str(usr / 'lib/x86_64-linux-gnu'))

    def prop(node, name, fmt='x'):
        return subprocess.check_output([usr / 'bin/fdtget', '-t', fmt, tree, node, name],
                                       text=True, env=env).split()

    def match(node, name, values, fmt='x'):
        actual = prop(node, name, fmt)
        if actual != values.split():
            raise ValueError(f'Factory DTB {node} {name} = {actual}, expected {values}')

    match('/', 'compatible', 'nvidia,mocha nvidia,tegra124', 's')
    match('/dma@60020000', 'reg', '60020000 1400')
    match('/i2c@7000c000', 'reg', '7000c000 100')
    match('/i2c@7000c000', 'status', 'okay', 's')
    match('/i2c@7000c000', 'clock-frequency', '61a80')
    match('/ahub', 'reg', '70300000 200 70300800 800 70300200 200')
    match('/ahub/i2s@70301000', 'reg', '70301000 100')
    for node in ('/ahub', '/ahub/i2s@70301000'):
        match(node, 'status', 'disabled', 's')
    if prop('/dma@60020000', 'interrupts')[:3] != ['0', '68', '4']:
        raise ValueError('Factory DTB channel 0 interrupt differs from level-high SPI 104')
    if prop('/ahub', 'nvidia,dma-request-selector')[:2] != prop('/dma@60020000', 'phandle') + ['1']:
        raise ValueError('Factory DTB APBIF0 DMA request differs from APBDMA request 1')

    for pad, function, input_en, tristate in (
        ('dap1_fs_pn0', 'i2s0', '1', '1'), ('dap1_din_pn1', 'i2s0', '1', '1'),
        ('dap1_dout_pn2', 'i2s0', '0', '1'), ('dap1_sclk_pn3', 'i2s0', '1', '1'),
        ('dap_mclk1_pw4', 'extperiph1', '0', '0'),
        ('gen1_i2c_scl_pc4', 'i2c1', '1', '0'), ('gen1_i2c_sda_pc5', 'i2c1', '1', '0'),
    ):
        node = '/pinmux/common/' + pad
        match(node, 'nvidia,pins', pad, 's')
        match(node, 'nvidia,function', function, 's')
        match(node, 'nvidia,enable-input', input_en)
        match(node, 'nvidia,tristate', tristate)
        if function == 'i2c1':
            match(node, 'nvidia,open-drain', '0')

    etc = STOCK.parent / 'oem/miui-cn/system/etc'
    controls = ET.parse(etc / 'nvaudio_conf.xml').findall('.//playback/device[@name="speaker"]/path[@name="on"]/ctl')
    normal = {ctl.get('name'): ctl.get('val') for ctl in controls
              if not ctl.get('tag') and ctl.get('mode', 'AUDIO_MODE_NORMAL') == 'AUDIO_MODE_NORMAL'}
    expected_route = {'DAC L2 Mux': 'IF1 DAC', 'DAC R2 Mux': 'IF1 DAC', 'IF2 ADC Mux': 'IF_ADC2'}
    for side in ('Left', 'Right'):
        prefix = side + ' Spk '
        expected_route.update({prefix + 'Input Channel Mux': side, prefix + 'Amplifier Channel Mux': 'DSP',
                               prefix + 'Output Voltage': '8.5V', prefix + 'Max Coil Current': '1.9A',
                               prefix + 'Preset File': f'tfa9890_{side.lower()}_music.preset',
                               prefix + 'Equalizer File': f'tfa9890_{side.lower()}_music.eq'})
    for name, value in expected_route.items():
        if normal.get(name) != value:
            raise ValueError(f'Factory speaker route {name} differs from {value}')
    subprocess.run([sys.executable, '-B', HERE / 'profiles.py', '--check', etc / 'firmware'], check=True)
    print('Verified factory DTB, seven pads, DMA request and IRQ, normal stereo route and nine OTA profiles', flush=True)
    return dict(dtb_sha256=expected, dtb_bytes=tree.stat().st_size, pads=7, dma_request=1, spi=104,
                route=expected_route, profiles=9, route_sha256=hashlib.sha256((etc/'nvaudio_conf.xml').read_bytes()).hexdigest())


def imports(path, out):
    import pefile
    data=path.read_bytes()
    image=pefile.PE(data=data)
    if image.FILE_HEADER.Machine!=0x1c4 or image.OPTIONAL_HEADER.Subsystem!=1: raise ValueError('Expected ARMNT native SYS')
    wim=ROOT/'.deps/windows-media/15035-arm32/sources/install.wim'
    info=run('wimlib-imagex','info',wim,'1').stdout.decode().splitlines()
    fields=dict(line.split(':',1) for line in info if ':' in line)
    if fields['Architecture'].strip()!='ARM' or fields['Build'].strip()!='15035': raise ValueError('Wrong target WIM')
    report={'sys':path.name,'sys_sha256':hashlib.sha256(data).hexdigest(),'sys_bytes':len(data),'target':wim.name,'index':1,'machine':'ARMNT','build':15035,'modules':{}}
    modules={}
    def module(name):
        if name not in modules:
            directory='drivers/' if name.endswith('.sys') else ''
            raw=run('wimlib-imagex','extract',wim,1,'/Windows/System32/'+directory+name,'--to-stdout').stdout
            pe=pefile.PE(data=raw,fast_load=True)
            if pe.FILE_HEADER.Machine!=0x1c4: raise ValueError('Target machine mismatch: '+name)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            symbols=pe.DIRECTORY_ENTRY_EXPORT.symbols
            modules[name]={s.name:s for s in symbols if s.name}
            modules[name].update({s.ordinal:s for s in symbols})
            report['modules'][name]={'sha256':hashlib.sha256(raw).hexdigest(),'resolved':[]}
        return modules[name]
    def resolve(name,key,seen):
        if (name,key) in seen: raise ValueError('Forwarder cycle')
        exp=module(name).get(key)
        if not exp: raise ValueError(f'{name} lacks {key!r}')
        if not exp.forwarder: return
        dest,sym=exp.forwarder.decode('ascii').rsplit('.',1)
        dest=dest.lower()
        if '.' not in dest: dest+=('.exe' if dest=='ntoskrnl' else '.dll')
        resolve(dest,int(sym[1:]) if sym.startswith('#') else sym.encode(),seen|{(name,key)})
    for desc in image.DIRECTORY_ENTRY_IMPORT:
        name=desc.dll.decode().lower()
        for entry in desc.imports:
            key=entry.name or entry.ordinal
            resolve(name,key,set())
            report['modules'][name]['resolved'].append(key.decode() if isinstance(key,bytes) else key)
    result=out/'target-imports.json'
    result.write_text(json.dumps(report,indent=2)+'\n')
    print('15035 exports resolved:',sum(len(x['resolved']) for x in report['modules'].values()),report['sys_sha256'],flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sys',type=Path)
    parser.add_argument('--stock', action='store_true', help='check the extracted MIUI China boot DTB, route and firmware')
    parser.add_argument('--out', required=True, type=Path, help='new verification directory; stock inputs stay read-only')
    args=parser.parse_args()
    out=args.out.resolve()
    if out==STOCK.parent or STOCK.parent in out.parents:
        parser.error('choose an output outside the existing integration build')
    out.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='mocha-speaker-') as work: compile_board(Path(work),out)
    if args.stock: (out/'stock.json').write_text(json.dumps(check_stock(),indent=2)+'\n')
    if args.sys: imports(args.sys,out)
