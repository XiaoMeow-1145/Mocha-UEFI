#!/usr/bin/python3
"""Evaluate only static ACPI objects from pinned files; never install a table or driver."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from gate_bridge import gate_replay

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TABLES = ROOT/'build/windows-touch-15035-0.2.1.0-r6/desktop'
TOOLS = ROOT/'.deps/acpica/usr/bin'
BOARD = HERE.parent/'board/references'
STAGE = HERE.parent/'miniport-stage1'
NODE = '_SB.G20A'
COMMIT = '8e2ed51f321777d3e1f21d9d72effaa9420ddd4e'
SOC = 'arch/arm/boot/dts/tegra124-soc.dtsi'
PLATFORM = 'drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c'
CORE = 'drivers/gpu/nvgpu/gk20a/gk20a.c'
BLOBS = {SOC:'5c8402329aec834effc51e06c7e6bee2b3a88fd9', PLATFORM:'c94d35176c11402da98d9fcab7dda72406269962', CORE:'ec391057491fa8d0062fbad25be982a3215b5350'}
BRANCHES = {'normal':('dsdt.aml','active','a1e32c1e1f0f79be966418c4104c22c1a59d7ad0165fad1ae7cd07fedb97a2d9'),
            'dpd_stuck_no_wifi':('dsdt-no-wifi.aml','dpd_stuck','1b46b15b22976faec878dc1e363ac159f10befc387f52024ec853663486ecca2')}
IMAGE_SHA = 'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c'
ATTRS = {'_HID','_CID','_UID','_STA','_CRS','_ADR'}


def check(value, reason):
    if not value: raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def table(data, signature):
    check(len(data) >= 36 and data[:4] == signature and len(data) == struct.unpack_from('<I',data,4)[0] and sum(data) % 256 == 0,
          'table header length/signature/checksum mismatch')


def board_contract():
    tree = json.loads((BOARD/'tree.json').read_bytes())
    check(tree['sha'] == COMMIT and not tree['truncated'], 'unexpected source tree')
    index = {v['path']:v['sha'] for v in tree['tree'] if v['type']=='blob'}
    texts={}
    for path,oid in BLOBS.items():
        data = (BOARD/'kernel'/path).read_bytes()
        check(hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest() == index[path] == oid, 'bad source: '+path)
        texts[path]=data.decode()
    match = re.search(r'\bgk20a\s*\{([^{}]*)\};',texts[SOC],re.S)
    check(match and '"nvidia,tegra124-gk20a"' in match[1], 'unexpected GPU node')
    def cells(prop):
        v=re.search(r'\b'+prop+r'\s*=\s*([^;]*);',match[1]); check(v,'missing '+prop)
        return [int(x,0) for x in re.findall(r'0x[\da-fA-F]+|\b\d+\b',v[1])]
    regs,irq=cells('reg'),cells('interrupts')
    check(regs==[0x57000000,0x1000000,0x58000000,0x1000000,0x538f0000,0x1000] and irq==[0,157,4,0,158,4], 'wrong board resources')
    check(re.search(r'/\* Used on ASIM only \*/\s*\.start\s*=\s*TEGRA_GK20A_SIM_BASE',texts[PLATFORM]), 'missing ASIM exclusion')
    for i,name in enumerate(('stall','nonstall')):
        check(re.search(r'gk20a->irq_'+name+r'\s*=\s*platform_get_irq\(dev,\s*'+str(i)+r'\)',texts[CORE]),'wrong IRQ index')
        request=r'devm_request_threaded_irq\(\s*&dev->dev,\s*gk20a->irq_'+name+r',\s*gk20a_intr_isr_'+name+r',\s*gk20a_intr_thread_'+name+r',\s*0,\s*"gk20a_'+name+r'",\s*gk20a\)'
        check(re.search(request,texts[CORE]),'cannot establish zero IRQ request flags for '+name)
    return {'commit':COMMIT,'git_blob_ids':BLOBS, 'memory':[[regs[0],regs[1]],[regs[2],regs[3]]],
            'asim_only':regs[4:],'dt_spi':irq[1::3],'gsi':[x+32 for x in irq[1::3]],'dt_irq_sense':'level/high',
            'linux_request_flags':[0,0],'linux_irqf_shared_requested':False}


def resources(data):
    # Only descriptor forms actually found in these pinned tables are accepted.
    out=[]; i=0
    while i < len(data):
        tag=data[i]
        if tag==0x79:
            check(i+2==len(data) and (data[i+1]==0 or sum(data)%256==0),'invalid EndTag/checksum')
            return out
        check(i+3<=len(data) and tag in {0x86,0x89},'unhandled/truncated ACPI descriptor')
        size=struct.unpack_from('<H',data,i+1)[0]; end=i+3+size
        check(end<=len(data),'short ACPI descriptor'); p=data[i+3:end]
        if tag==0x86:
            check(size==9,'invalid FixedMemory32 length'); flags,base,length=struct.unpack('<BII',p)
            check(flags in (0,1) and length and base+length<=1<<32,'invalid FixedMemory32 fields')
            out.append({'kind':'memory','base':base,'length':length,'read_write':bool(flags)})
        else:
            check(size==6,'expected single Extended Interrupt without resource source'); flags,count,gsi=struct.unpack('<BBI',p)
            check(count==1 and flags<32,'invalid Extended Interrupt fields')
            out.append({'kind':'irq','gsi':gsi,'consumer':bool(flags&1),'edge':bool(flags&2),
                        'active_low':bool(flags&4),'shared':bool(flags&8),'wake':bool(flags&16)})
        i=end
    raise ValueError('missing ACPI EndTag')


def run(args,wd):
    proc=subprocess.run(args,cwd=wd,capture_output=True,text=True,timeout=20)
    text=proc.stdout+'\n'+proc.stderr
    check(proc.returncode==0 and not re.search(r'\bAE_[A-Z_]+|ACPI (?:Error|Exception|Warning)|not found|could not',text,re.I),text[-4500:])
    return text


def execute(paths,commands,wd):
    text=run([TOOLS/'acpiexec','-di','-dr','-r','-b',';'.join(commands),*paths],wd)
    check(re.search(r'ACPI: '+str(len(paths))+r' ACPI AML tables? successfully acquired and loaded',text),'wrong table count: '+text[:3000])
    return text


def namespace(paths,wd):
    output=execute(paths,['paths'],wd)
    ns={}
    for kind,name in re.findall(r'^\s*\d+\s+(\w+)\s+(_SB[.A-Z0-9_]*)\s*$',output,re.M):
        check(name not in ns,'duplicate namespace path '+name); ns[name]=kind
    check(ns.get('_SB')=='Device' and ns.get('_SB.CPU0')=='Device','missing R6 namespace')
    if len(paths)==2:
        check(re.search(r'Table \[SSDT: GK20ALAB\].*?5 Objects with\s+1 Devices,\s+0 Regions,\s+0 Methods',output),'unexpected active AML in SSDT')
    return ns


def read_values(ns, paths, wd):
    wanted={name:kind for name,kind in ns.items() if name.split('.')[-1] in ATTRS or kind=='Region'}
    check(all(k in ('Region','String','Integer','Buffer') for k in wanted.values()),'would evaluate executable AML')
    out={}
    items=list(wanted.items())
    for start in range(0,len(items),6):
        batch=items[start:start+6]
        text=execute(paths,[('dump ' if t=='Region' else 'evaluate ')+chr(92)+n for n,t in batch],wd)
        mark=list(re.finditer(r'^(?:Evaluating |Object 0x[0-9a-fA-F]+: Namespace Node - Pathname: )\\([\w.]+)\s*$',text,re.M))
        check([m[1] for m in mark]==[n for n,_ in batch],'missing evaluation or region dump')
        for j,(name,kind) in enumerate(batch):
            body=text[mark[j].end():mark[j+1].start() if j+1<len(mark) else len(text)]
            if kind=='Region':
                def item(field):
                    v=re.search(r'^\s*'+field+r'\s+: (?:0x)?([\da-fA-F]+)\s*$',body,re.M); check(v,'missing '+field+' for '+name); return int(v[1],16)
                check(item('Space Id')==0,'unhandled non-SystemMemory region')
                out[name]={'kind':'region','base':item('Address'),'length':item('Length')}
                check(out[name]['length']>0,'empty region')
            elif kind=='String':
                v=re.search(r'\[String\] Length ([\da-fA-F]+) = "([^"]*)"',body); check(v and int(v[1],16)==len(v[2]),'bad String '+name);out[name]=v[2]
            elif kind=='Integer':
                v=re.search(r'\[Integer\] = ([\da-fA-F]+)',body);check(v,'missing Integer '+name);out[name]=int(v[1],16)
            else:
                header=re.search(r'\[Buffer\] Length ([\da-fA-F]+) =\s*\n',body);check(header,'missing Buffer '+name)
                data=bytearray()
                for offset,chunk in re.findall(r'^\s*([\da-fA-F]{4}):\s*([\da-fA-F ]+?)\s*//',body[header.end():],re.M):
                    check(int(offset,16)==len(data),'non-contiguous ACPICA buffer');data.extend(bytes.fromhex(chunk))
                check(len(data)==int(header[1],16),'truncated ACPICA buffer '+name)
                out[name]={'hex':data.hex(),'descriptors':resources(data)}
    return out


def conflicts(owner_a,a,owner_b,b):
    if a['kind'] in ('memory','region') and b['kind'] in ('memory','region'):
        lo=max(a['base'],b['base']); hi=min(a['base']+a['length'],b['base']+b['length'])
        if lo<hi: return {'a':owner_a,'b':owner_b,'kind':'address','first':lo,'last':hi-1}
    if a['kind']==b['kind']=='irq' and a['gsi']==b['gsi']:
        return {'a':owner_a,'b':owner_b,'kind':'interrupt','gsi':a['gsi']}
    return None


def overlap(existing,gpu):
    uses=[]
    for n,v in existing.items():
        if isinstance(v,dict):
            if 'descriptors' in v: uses.extend((n+'['+str(i)+']',r) for i,r in enumerate(v['descriptors']))
            if v.get('kind')=='region': uses.append((n,v))
    gpu=[(NODE+'._CRS['+str(i)+']',x) for i,x in enumerate(gpu)]
    coll=[]
    for i,(own,a) in enumerate(gpu):
        for other,b in uses+gpu[:i]:
            item=conflicts(own,a,other,b)
            if item: coll.append(item)
    return coll,dict(Counter(r['kind'] for _,r in uses))


def validate_fixture(acpi,contract):
    mem=[r for r in acpi if r['kind']=='memory']; irq=[r for r in acpi if r['kind']=='irq']
    check(len(acpi)==4 and [[r['base'],r['length']] for r in mem]==contract['memory'] and all(r['read_write'] for r in mem),'bad GPU windows')
    check([r['gsi'] for r in irq]==contract['gsi'] and all(r['consumer'] and not (r['edge'] or r['active_low'] or r['shared'] or r['wake']) for r in irq),'bad GIC routing/attrs')


def controls(values,gpu,contract):
    mem=values['_SB.SDC3._CRS']['descriptors'][0]; irq=values['_SB.SDC3._CRS']['descriptors'][1]; region=values['_SB.SDC3.GPV2']
    tests={}
    for label,conflict,other,edit,idx in [
            ('last byte of SDC3 window','address','_SB.SDC3._CRS[0]',{'base':mem['base']+mem['length']-1},0),
            ('overlap GPIO SystemMemory OpRegion','address','_SB.SDC3.GPV2',{'base':region['base']+region['length']-1},0),
            ('reuse SD GSI','interrupt','_SB.SDC3._CRS[1]',{'gsi':irq['gsi']},2),
            ('overlap first GPU window','address',NODE+'._CRS[0]',{'base':gpu[0]['base']+gpu[0]['length']-1},1),
            ('duplicate GPU interrupt','interrupt',NODE+'._CRS[2]',{'gsi':gpu[2]['gsi']},3)]:
        sample=[dict(r) for r in gpu];sample[idx].update(edit);coll,_=overlap(values,sample)
        result=next((c for c in coll if c['kind']==conflict and c['b']==other),None);check(result,'missed conflict: '+label);tests[label]=result
    # CM line descriptors do not prove board electrical polarity: catch it at the AML layer.
    issue=[dict(r) for r in gpu];issue[2]['active_low']=True
    try: validate_fixture(issue,contract)
    except ValueError: tests['active-low rejected in firmware layer']=True
    else: raise ValueError('active-low silently accepted')
    return tests


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--out',type=Path,required=True,help='new directory only');args=ap.parse_args()
    out=args.out.resolve(); check(out.parent.is_dir() and not out.exists(),'output must be a new directory')
    board=board_contract(); image=(TABLES/'mocha-tf-r6.img').read_bytes(); check(sha(image)==IMAGE_SHA,'wrong released desktop image')
    verified=json.loads((TABLES/'verification.json').read_bytes()); check(verified['revision']==6,'wrong release receipt')
    candidate='Gk20aAbsent'; branches={}
    with tempfile.TemporaryDirectory(dir=out.parent,prefix='board-acpi-') as tmp:
        wd=Path(tmp);fixture=wd/(candidate+'.aml');asl=HERE/(candidate+'.asl')
        compiler=run([TOOLS/'iasl','-we','-p',wd/candidate,asl],wd)
        check('0 Errors, 0 Warnings, 0 Remarks' in compiler and re.search(r'\b0 opcodes\b',compiler),'unexpected compiler diagnostics/opcodes')
        aml=fixture.read_bytes();table(aml,b'SSDT')
        for name,(filename,key,expected) in BRANCHES.items():
            path=TABLES/filename;d=path.read_bytes();table(d,b'DSDT')
            check(sha(d)==expected==verified['modeled_handoff'][key]['installed_dsdt_sha256'],'wrong real DSDT '+name)
            offset=image.find(d[36:]);check(offset>=0 and offset==verified['boot']['linked_dsdt_body_offset'],'DSDT body not in released image')
            base=namespace([path],wd);combined=namespace([path,fixture],wd)
            check(NODE not in base and all(combined.get(k)==v for k,v in base.items()),'replaced a board object')
            extra={n:t for n,t in combined.items() if n not in base}
            check(extra=={NODE:'Device',NODE+'._HID':'String',NODE+'._UID':'Integer',NODE+'._STA':'Integer',NODE+'._CRS':'Buffer'},'unexpected additional interface/AML')
            existing=read_values(base,[path],wd); joint=read_values(combined,[path,fixture],wd)
            check(all(joint.get(k)==v for k,v in existing.items()),'changed a board value/descriptor/region')
            hid=joint[NODE+'._HID']; sta=joint[NODE+'._STA']; fixture_buffer=joint[NODE+'._CRS']; gpu=fixture_buffer['descriptors']
            check(hid=='MOCH0016' and sta==0 and joint[NODE+'._UID']==0 and hid not in existing.values(),'device not private/absent')
            validate_fixture(gpu,board); coll,counts=overlap(existing,gpu);check(not coll,'board resource conflict: '+str(coll))
            branches[name]={'dsdt':filename,'dsdt_sha256':expected,'dsdt_bytes':len(d),'body_offset_in_android_image':offset,
                 'baseline_devices':[n for n,k in base.items() if k=='Device' and n!='_SB'], 'baseline_namespace':base,
                 'unchanged_values':existing,'unchanged_namespace_paths':len(base),'added_namespace':extra,'added_hid':hid,
                 'added_sta':sta,'added_uid':0,'added_crs':fixture_buffer,'existing_descriptor_counts':counts,
                 'gpu_vs_existing_or_self_conflicts':coll,'negative_controls':controls(existing,gpu,board),
                 'actual_sys_replay':gate_replay(STAGE,hid,gpu)}
        check(branches['normal']['added_crs']==branches['dpd_stuck_no_wifi']['added_crs'],'SSDT differs by branch')
        report={'scope':'Off-device ACPICA + actual ARMNT SYS instructions with modeled Windows CM/HAL/WDF boundary; no firmware modification, install, power or device access.',
                'original_image_sha256':IMAGE_SHA,'board':board,'ssdt_bytes':len(aml),'ssdt_sha256':sha(aml),'ssdt_active_opcodes':0,
                'acpica_version':re.search(r'version (\d{8})',compiler)[1],'tool_sha256':{n:sha((TOOLS/n).read_bytes()) for n in ('iasl','acpiexec')},
                'acpiexec_options':['-di','-dr','-r'], 'source_sha256':{n:sha((HERE/n).read_bytes()) for n in ('Gk20aAbsent.asl','verify.py','gate_bridge.py')},
                'actual_windows_pnp':False,'installed_or_published':False,'real_hardware_access':False,'branches':branches}
        out.mkdir();(out/(candidate+'.aml')).write_bytes(aml)
        (out/'audit.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    for name,b in branches.items():
        print(name,'_STA =',b['added_sta'],'existing',b['existing_descriptor_counts'],'conflicts',len(b['gpu_vs_existing_or_self_conflicts']),
              'gate Thumb instructions',b['actual_sys_replay']['instruction_count'])
    print('PASS',len(aml),'byte SSDT',sha(aml),'two released DSDT branches')

if __name__=='__main__':
    main()
