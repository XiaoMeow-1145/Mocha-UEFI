#!/usr/bin/env python3
"""Check the released Mocha DTB. --fetch reads one verified member of Xiaomi's recovery ZIP."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT/'build/windows-avwifi-15035/wifi-board'
DTB = OUT/'miui-cn-board.dtb'
DT_SHA = '4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54'
BOOT_SHA = '3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f'
ROM = 'https://cdnorg.d.miui.com/V9.2.4.0.KXFCNEK/miui_MIPAD_V9.2.4.0.KXFCNEK_97354839c6_4.4.zip'


def fetch():
    sys.path.insert(0,str(ROOT/'build/windows-avwifi-15035/oem'))
    from inspect_miui import PublicArchive
    with PublicArchive(ROM) as remote, zipfile.ZipFile(remote) as rom, rom.open('boot.img') as member:
        info = rom.getinfo('boot.img')
        assert (info.CRC,info.file_size)==(0x899a64a5,8921088)
        image = bytearray()
        while chunk := member.read(1<<20):
            image.extend(chunk)
        assert image[:8]==b'ANDROID!' and hashlib.sha256(image).hexdigest()==BOOT_SHA
        kernel,_,ramdisk,_,second,_,_,page,length = struct.unpack_from('<9I',image,8)
        offset = page + sum((size+page-1)//page*page for size in (kernel,ramdisk,second))
        assert (page,offset,length)==(2048,8835072,84648)
        data = image[offset:offset+length]
        assert hashlib.sha256(data).hexdigest()==DT_SHA
        if not DTB.exists() or DTB.read_bytes()!=data:
            with tempfile.NamedTemporaryFile(dir=OUT,delete=False) as stage:
                stage.write(data)
            Path(stage.name).replace(DTB)


def inspect():
    data = DTB.read_bytes()
    assert int.from_bytes(data[:4],'big')==0xd00dfeed and int.from_bytes(data[4:8],'big')==len(data)==84648
    assert hashlib.sha256(data).hexdigest()==DT_SHA
    root = ROOT/'.deps/sysroot/usr'
    env = dict(os.environ,LD_LIBRARY_PATH=str(root/'lib/x86_64-linux-gnu'))

    def get(path, prop, kind='s'):
        return subprocess.check_output([root/'bin/fdtget','-t',kind,DTB,path,prop],env=env,text=True).strip()

    identity = {key:get('/',key) for key in ('model','compatible','nvidia,dtsfilename','nvidia,boardids')}
    assert identity['nvidia,dtsfilename'].endswith('/tegra124-mocha.dts')
    assert identity['nvidia,boardids'].split()==['1780:1100:3:A:7','1845:1000:0:A:7']
    pins = {}
    for name, mux, input_enabled, pull in [('sdmmc1_clk_pz0','sdmmc1',1,0),('sdmmc1_cmd_pz1','sdmmc1',1,2),
             ('sdmmc1_dat0_py7','sdmmc1',1,2),('sdmmc1_dat1_py6','sdmmc1',1,2),('sdmmc1_dat2_py5','sdmmc1',1,2),
             ('sdmmc1_dat3_py4','sdmmc1',1,2),('gpio_x7_aud_px7','safe',0,0),('pu5','safe',1,2)]:
        path='/pinmux/common/'+name
        actual=[get(path,'nvidia,function')]+[int(get(path,'nvidia,'+key,'u')) for key in ('enable-input','pull','tristate')]
        assert actual==[mux,input_enabled,pull,0]
        pins[name]=dict(zip(('mux','input','pull','tristate'),actual))
    drive='/pinmux/drive/drive_sdio1'
    strength = {key:int(get(drive,'nvidia,'+key,'u')) for key in ('high-speed-mode','schmitt','pull-down-strength','pull-up-strength','slew-rate-rising','slew-rate-falling')}
    assert list(strength.values())==[1,0,32,42,0,0]
    rail='/i2c@7000d000/tps65913/pmic/regulators/smps8'
    assert get(rail,'regulator-name')=='vdd-1v8'
    assert [int(get(rail,k,'u')) for k in ('regulator-min-microvolt','regulator-max-microvolt')]==[1800000,1800000]
    assert get(rail,'regulator-boot-on','u')==get(rail,'regulator-always-on','u')==''
    consumers=[get(rail+'/consumers/c11','regulator-consumer-supply'),get(rail+'/consumers/c11','regulator-consumer-device'),get(rail+'/consumers/c12','regulator-consumer-supply')]
    assert consumers==['vddio_sdmmc','sdhci-tegra.0','pwrdet_sdmmc1']
    return {'archive':ROM,'member':'boot.img','boot_crc32':'899a64a5','boot_sha256':BOOT_SHA,'boot_bytes':8921088,
            'dtb_offset':8835072,'dtb_bytes':len(data),'dtb_sha256':DT_SHA,'identity':identity,'pinmux':pins,
            'drive_sdio1':strength,'smps8':{'microvolts':1800000,'boot_on':True,'always_on':True,'consumers':consumers}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch',action='store_true',help='Read boot.img in memory and verify it against the frozen hash.')
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    if args.fetch:
        fetch()
    result=inspect()
    (OUT/'oem-board.json').write_text(json.dumps(result,indent=2)+chr(10))
    print(DTB,result['dtb_sha256'])
