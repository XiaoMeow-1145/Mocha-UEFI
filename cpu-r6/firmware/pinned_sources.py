#!/usr/bin/env python3
"""Fetch (or verify an offline tree of) the pinned CPU bring-up sources, never run them."""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import urllib.request

PIN='8e2ed51f321777d3e1f21d9d72effaa9420ddd4e'
BASE='https://raw.githubusercontent.com/MiPadLinux/android_kernel_xiaomi_mocha/'+PIN+'/'
LOCK={}
for row in '''arch/arm/configs/mocha_android_defconfig 1ebc46b9b7b2a7816348e1347803d2e9e3fb75d4
arch/arm/configs/mocha_linux_defconfig fb177a4acd9699e4e8e987bfad2c3b07358ff1dc
arch/arm/configs/mocha_lineage_defconfig 9da02f3c1775247278560373ed81ec2cc886bde6
arch/arm/mach-tegra/board-mocha.c 32d3a32dc65d6eec364b623b71c4b24c90fe83d2
arch/arm/mach-tegra/headsmp.S 211521055116b3cc773d15cc3355666dac54cb3a
arch/arm/mach-tegra/reset.c 2e7dc699a73227f537163701b9ffbf0ad96b8b57
arch/arm/mach-tegra/reset.h 66029d8463a04fca2e675ec3e5ea92b69d180c63
arch/arm/mach-tegra/platsmp.c 461538ce96dcb1dcf77e67c5daac717e3764ef45
arch/arm/mach-tegra/pm.c f3ba4030ced277c74c75fffc2a0bcf9a6aa42b77
arch/arm/mach-tegra/common.c 6e619035db295b5f3c812aff667ec31aef4eaee6
arch/arm/boot/dts/tegra124-mocha.dts 1bd569cb2560dc2ed05d5ce9503dc8152b8a5ab7
arch/arm/boot/dts/tegra124.dtsi edfb2e13fdd1d0ef376fa37b20550e752d5e0295
arch/arm/boot/dts/tegra124-soc.dtsi 5c8402329aec834effc51e06c7e6bee2b3a88fd9
arch/arm/mach-tegra/flowctrl.c 88b151551ef16347f669061c8ce0ecffe9caf3aa
include/linux/tegra-powergate.h b9017ec48356984da5b991e8ea1b8e6b4c465649
arch/arm/kernel/head.S f935b5f651f0874166235444bc741af08a459b19
arch/arm/mach-tegra/sleep.h 18a8f5a2764d2bfacdf7565994ef1cb28229b2b7'''.splitlines():
    path, blob=row.split(); LOCK[path]=blob

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--verify',type=Path,help='existing directory; read only')
    group.add_argument('--fetch',type=Path,help='new private directory; refuses to overwrite')
    args=parser.parse_args()
    root=args.verify or args.fetch
    if args.fetch: root.mkdir(mode=0o700,exist_ok=False)
    def one(item):
        name,expected=item; path=root/name
        if args.fetch:
            with urllib.request.urlopen(BASE+name,timeout=30) as response: data=response.read()
        else: data=path.read_bytes()
        blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        if blob!=expected: raise ValueError('Git blob mismatch for '+name)
        if args.fetch:
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with path.open('xb') as f: f.write(data)
        return name,dict(git_blob=blob,sha256=hashlib.sha256(data).hexdigest(),bytes=len(data))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool: files=dict(pool.map(one,LOCK.items()))
    print(json.dumps(dict(repository='MiPadLinux/android_kernel_xiaomi_mocha',commit=PIN,files=files),indent=2))
if __name__=='__main__': main()
