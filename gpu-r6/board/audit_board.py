#!/usr/bin/env python3
"""Authenticate pinned sources and inspect actual (not freshly authored) R6 firmware tables."""
from pathlib import Path
import hashlib, json, mmap, re, struct, subprocess, tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
R6 = ROOT/'build/windows-touch-15035-0.2.1.0-r6'
COMMIT = '8e2ed51f321777d3e1f21d9d72effaa9420ddd4e'
REPO = 'https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/'+COMMIT+'/'
DTS = 'arch/arm/boot/dts/'
MACH = 'arch/arm/mach-tegra/'
PLAT = 'drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c'

def sha(b): return hashlib.sha256(b).hexdigest()
def require(test, msg):
    if not test: raise ValueError(msg)

def immutable_sources():
    index = json.loads((HERE/'references/tree.json').read_bytes())
    require(index['sha']==COMMIT and not index['truncated'], 'wrong or truncated pinned Git tree')
    blobs = {e['path']: e['sha'] for e in index['tree'] if e['type']=='blob'}
    files = {}; root = HERE/'references/kernel'
    for f in sorted(p for p in root.rglob('*') if p.is_file()):
        rel = str(f.relative_to(root)); data = f.read_bytes()
        digest = hashlib.sha1(b'blob '+str(len(data)).encode()+bytes(1)+data).hexdigest()
        require(digest==blobs.get(rel), 'Git blob mismatch: '+rel)
        files[rel] = {'git_blob':digest,'sha256':sha(data),'url':REPO+rel}
    return files

def source(f): return (HERE/'references/kernel'/f).read_text()
def flat_node(dts, regex):
    match = re.search(regex+r'\s*\{',dts)
    if not match: raise ValueError('missing DTS node: '+regex)
    start = match.end(); depth=1
    for i in range(start,len(dts)):
        depth += (dts[i]=='{') - (dts[i]=='}')
        if depth==0: return dts[start:i]
    raise ValueError('unterminated node')

def cells(node, prop):
    value = re.search(r'^\s*'+re.escape(prop)+r'\s*=\s*([^;]+);',node,re.M)
    if not value: raise ValueError('missing '+prop)
    value=re.sub(r'/\*.*?\*/','',value.group(1),flags=re.S)
    return [int(s,0) for s in re.findall(r'0[xX][0-9a-fA-F]+|\b[0-9]+\b',value)]

def boot_resources():
    soc=source(DTS+'tegra124-soc.dtsi'); mocha=source(DTS+'tegra124-mocha.dts'); plat=source(PLAT)
    require('tegra124-tn8.dtsi' in mocha and 'tegra124.dtsi' in source(DTS+'tegra124-tn8.dtsi') and 'tegra124-soc.dtsi' in source(DTS+'tegra124.dtsi'),'wrong include chain')
    block=flat_node(soc,r'\bgk20a'); regs=cells(block,'reg'); irqs=cells(block,'interrupts'); clients=cells(block,'nvidia,memory-clients')
    require(regs==[0x57000000,0x1000000,0x58000000,0x1000000,0x538f0000,0x1000] and irqs==[0,157,4,0,158,4] and clients==[30,31],'wrong pinned GPU tuple')
    require('/* Used on ASIM only */' in plat and 'TEGRA_GK20A_SIM_BASE' in plat,'missing ASIM exclusion')
    require('"PLLG_ref"' in plat and '"pwr"' in plat and '"emc"' in plat,'missing platform clocks')
    sw=source(MACH+'include/mach/tegra-swgid.h'); require(re.search(r'#define SWGID_GPU\s+30\b',sw) and re.search(r'#define SWGID_GPUB\s+31\b',sw),'wrong downstream client names')
    pmic=DTS+'tegra124-platforms/tegra124-tn8-pmic-e1736-1000-a00.dtsi'
    require(pmic.removeprefix(DTS) in mocha and 'palmas: tps65913' in source(pmic),'PMIC is not on this board include chain')
    p=flat_node(source(pmic),r'\bsmps45');require('"vdd-gpu"' in p and '"vdd_gpu"' in p and 'regulator-boot-on;' in p,'wrong regulator')
    require('tegra_unpowergate_partition(TEGRA_POWERGATE_GPU)' in plat and 'tegra_dvfs_get_rail_by_name("vdd_gpu")' in source(MACH+'powergate-t12x.c'),'wrong rail provider')
    dc=flat_node(soc,r'\bdc@54200000'); ds=flat_node(mocha,r'\bdc@54200000'); panel=source(DTS+'panel-s-wqxga-7-9-x6.dtsi')
    require(cells(dc,'reg')==[0x54200000,0x40000] and cells(dc,'interrupts')==[0,73,4] and 'status = "okay"' in ds,'DC0 mismatch')
    require(cells(panel,'hactive')==[1536] and cells(panel,'vactive')==[2048] and 'TEGRA_GPIO(H, 3)' in panel,'panel mismatch')
    dc1=flat_node(soc,r'\bdc@54240000'); require(cells(dc1,'reg')==[0x54240000,0x40000] and cells(dc1,'interrupts')==[0,74,4],'DC1 mismatch')
    require(cells(panel,'nvidia,dsi-n-data-lanes')==[8] and 'TEGRA_DSI_GANGED_SYMMETRIC_LEFT_RIGHT' in panel and 'panel-s-wqxga-7-9-x6.dtsi' in mocha,'panel links mismatch')
    return {'gpu':{'reg_hex':[[hex(a),hex(b)] for a,b in zip(regs[:4:2],regs[1:4:2])], 'excluded_asim_hex':[hex(v) for v in regs[4:]],'spi_numbers':irqs[1::3],'gic_intids':[v+32 for v in irqs[1::3]],'trigger':'level-high','downstream_swgid':{'GPU':30,'GPUB':31},'downstream_clocks':['PLLG_ref','pwr','emc'],'pmic':'TPS65913/Palmas SMPS45 (vdd-gpu -> vdd_gpu); boot-on property only','powergate':'TEGRA_POWERGATE_GPU','power_and_dma_in_windows':'not observed'},'scanout':{'DC0_reg_hex':list(map(hex,cells(dc,'reg'))),'DC0_spi':73,'DC1_reg_hex':list(map(hex,cells(flat_node(soc,r"\bdc@54240000"),'reg'))),'DC1_spi':74,'active_panel':'s,wqxga-7-9-x6','pixels':[1536,2048],'reset_gpio':'PH3 (panel only)','links':'ganged left/right DSI, 8 data lanes total'}}

def check_r6():
    dtb=(R6/'pe-firmware/board-touch.dtb').read_bytes(); dts=subprocess.check_output([ROOT/'build/mocha/scripts/dtc/dtc','-q','-I','dtb','-O','dts',R6/'pe-firmware/board-touch.dtb'],text=True,stderr=subprocess.DEVNULL)
    gpu=flat_node(dts,r'\bgpu@57000000'); require('status = "disabled"' in gpu and cells(gpu,'reg')==[0x57000000,0x1000000,0x58000000,0x1000000] and cells(gpu,'interrupts')==[0,157,4,0,158,4],'unrecognized R6 DT GPU')
    provider=cells(gpu,'iommus'); mc=flat_node(dts,r'\bmemory-controller@70019000'); require(cells(mc,'phandle')==provider[:1] and 'nvidia,tegra124-mc' in mc and provider[1]==19,'wrong R6 IOMMU provider')
    require('interrupt-names = "stall", "nonstall"' in gpu and 'clock-names = "gpu", "pwr"' in gpu and 'reset-names = "gpu"' in gpu and cells(gpu,'resets')==[3,184] and cells(gpu,'clocks')==[3,184,3,267],'R6 interrupt/clock/reset binding changed')
    bind=ROOT/'build/u-boot-src/dts/upstream/include/dt-bindings/memory/tegra124-mc.h'; require(re.search(r'#define TEGRA_SWGROUP_GPU\s+19\b',bind.read_text()),'R6 TEGRA_SWGROUP_GPU binding mismatch')
    out={'dtb_sha256':sha(dtb),'dtb_gpu':{'status':'disabled','compatible':'nvidia,gk20a','reg':cells(gpu,'reg'),'spi':[157,158],'iommu_phandle_and_group':provider,'iommu_provider':'nvidia,tegra124-mc','iommu_group':'TEGRA_SWGROUP_GPU (R6 binding)','binding_sha256':sha(bind.read_bytes()),'clock_names':['gpu','pwr'],'reset_name':'gpu','clocks':cells(gpu,'clocks'),'resets':cells(gpu,'resets')},'images':{}}
    images=[('desktop','desktop/mocha-tf-r6.img', [('normal','desktop/dsdt.aml'),('dpd_stuck_prefix','desktop/dsdt-no-wifi.aml')]),('ram_pe','board/mocha-pe-r6.img',[('installed','pe-firmware/installed-dsdt.aml')])]
    for kind,path,tables in images:
        with (R6/path).open('rb') as handle, mmap.mmap(handle.fileno(),0,access=mmap.ACCESS_READ) as img:
            pos=img.find(dtb); require(pos>=0 and img[:8]==b'ANDROID!','DTB missing from '+kind)
            im={'file':str((R6/path).relative_to(ROOT)),'bytes':len(img),'sha256':sha(img),'dtb_offset':pos,'tables':{}}
            for variant,n in tables:
                table=(R6/n).read_bytes(); require(table[:4]==b'DSDT' and struct.unpack_from('<I',table,4)[0]==len(table) and sum(table)%256==0,'bad DSDT checksum')
                off=img.find(table[36:]); require(off>=0,'DSDT AML body missing from released image')
                with tempfile.TemporaryDirectory(dir=HERE/'out') as td:
                    stem=Path(td)/'table'; stem.with_suffix('.aml').write_bytes(table)
                    subprocess.run([ROOT/'.deps/acpica/usr/bin/iasl','-d',stem.with_suffix('.aml')],check=True,capture_output=True)
                    dsl=stem.with_suffix('.dsl').read_text()
                names=re.findall(r'\bDevice\s*\(\s*(\w+)\s*\)',dsl); expected={'normal':['CPU0','SDC3','MTCH','AUD0','SDC1','WFN1','WFN2'],'dpd_stuck_prefix':['CPU0','SDC3','MTCH','AUD0'],'installed':['CPU0','SDC3','MTCH']}; require(names==expected[variant],'device namespace changed')
                im['tables'][variant]={'aml_sha256':sha(table),'bytes':len(table),'devices':names,'hid_strings':re.findall(r'_HID,\s*"([^"]+)"',dsl),'embedded_body_offset':off}
            out['images'][kind]=im
    return out

def main():
    (HERE/'out').mkdir(exist_ok=True); report={'scope':'Static checks of pinned downstream Git blobs and released Android boot image payloads. Not a live Windows assignment, voltage, or GPU execution test.','commit':COMMIT,'sources':immutable_sources(),'downstream':boot_resources(),'r6':check_r6()}; path=HERE/'out/board-evidence.json';path.write_text(json.dumps(report,indent=2)+'\n');print(path)
if __name__=='__main__':main()
