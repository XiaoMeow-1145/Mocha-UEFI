#!/usr/bin/python3
"""Static checks of the exact shipped secondary paths; no ARM instructions are executed."""
import argparse, hashlib, json, struct
from pathlib import Path
HERE=Path(__file__).resolve().parent
BOOT='3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f'
IMAGE='d835a07d366086f078769d61760605c899bb4c102484a2192d47201d92e2cfc7'
PINS={
 'tegra_smp_ops':(0xc0d83624,'4ab9454b5a33e3183c9eeac8fe0fab9e3df261296e69c2173508ad50e337d6a2'),
 'tegra_smp_prepare_cpus':(0xc0d32230,'b454a83a3f5cfaf3eaedebeb4f02e49454a3ae0d9a03224addea7c20d98379ed'),
 'tegra_boot_secondary':(0xc08f4698,'904655a4e2b9596d638794ea9e1c767c8248a3b9a82478cf4045f6d3ac85eb16'),
 'tegra_cpu_reset_handler_init':(0xc0d32384,'4367df05bd553345c5d982ec26805b1a34e29f5b4a0a9855afc1ec73ba119bad'),
 'tegra_cpu_reset_handler_enable':(0xc004acb8,'e92db955c67f32fa8392cef875531b2ae37b8f9875060a1f00971ee42f067103'),
 'tegra_sm_generic':(0xc069be5c,'a4ab7a56bc27182f2f4dcc898463090702cb35ea49dc417fbf8727b7af9b4d24'),
 '__gnu_mcount_nc':(0xc000efe4,'d976c349dc0a8d256dc0d491d7ada8bcf2ec2cff6f595eb7ff8be9d7c19d21bb'),
 'tegra_secondary_startup':(0xc08f4af4,'1c2d782c402f4b6f12fecd7ce6f05356791f861c6624386cf1d5accfe5b33ce0'),
 '__tegra_cpu_reset_handler':(0xc0904280,'94ecdc51f58ddf2de1fce91a94750a759bee8ff11c52581967985b42f86dcaf9'),
 '__is_not_lp1':(0xc09042c4,'2076b3dbaffd3890c79a9583364767866681f4abe8c89712be6730141f4a8f14'),
 '__is_not_lp2':(0xc09042e0,'dd319a25299432c16181144da871041c538d2dfd09832e2a7dcfcd74704d6250'),
 '__die':(0xc09042f8,'5c4cbf6b4bfa45689f84a29e4c48fd9e8944ba74e8bed79067b7262cfca6b6fd'),
 '__tegra_cpu_reset_handler_data':(0xc0904340,'89553a5a14d48aa0d46ad841fa1d64ee59af4c92ed01e46a22d491108f514121'),
 '__invalidate_cpu_state':(0xc09041e8,'fc84d6665394ecad92f7fb0e2738c0be0657fe6dfcf14ae53d71d05cdad17fe0'),
 '__enable_i_cache_branch_pred':(0xc0904214,'9d7dc8bb265bbbe4764619a6a0a846940577529580a941c144d7af881ad0f7ca'),
 'secondary_startup':(0xc08f3a20,'4f2caa799e68920db3d17d23750e58eef4f040073dec6ca02e5de51515291ec4'),
 'tegra_get_chip_id':(0xc002612c,'84773de4815b5ae93b19e4d6d023f2ea6334987381e0c6d360cdc001b1823120'),
 'flowctrl_write_cpu_csr':(0xc00402fc,'476542893704cfd829dcd63a6b70d2c9a83773b7c71a2ebf5b8d93d4b46fcf43'),
 'flowctrl_write_cpu_halt':(0xc0040328,'29ee77e9924ecd2814ec1f35098da99ac1a3488541e57d18c37918377fdc3bf0'),
 'flowctrl_offset_cpu_csr':(0xc0e0fd10,'88175fb3f1d68ce43a9ba1bb61cd5a2416cc7955222c8ed7f7e5f4ea18c8c2f3'),
 'flowctrl_offset_halt_cpu':(0xc0e0fd14,'7b5c9207937ff044eea8abc00ebdcdaf525d4c65caf36121c89b5903183c5607'),
 'tegra_io_desc':(0xc0d83584,'ce4cdb185c3096a333bbc57ca34a1c36470b67dacb6bb785b66a2878c7757742'),
 'v7_coherent_kern_range':(0xc0021d34,'bbb7b9e6c840cd961069c6190d8a27df931b171d41e15e4875d540f488cc4cd1'),
}

def require(ok,msg):
    if not ok: raise ValueError(msg)

def evaluate(d):
    require(d['boot']['sha256']==BOOT and d['boot']['bytes']==8921088,'boot identity')
    require(d['image']['Image_sha256']==IMAGE and d['image']['Image_bytes']==16557772,'Image identity')
    expect={'SMP':'y','NR_CPUS':'4','ARCH_TEGRA_12x_SOC':'y','TEGRA_USE_SECURE_KERNEL':'y','TRUSTED_LITTLE_KERNEL':'y','TRUSTED_FOUNDATIONS':'n','ARM_PSCI':'n'}
    require(all(d['flags'].get(k)==v for k,v in expect.items()),'shipped selectors')
    syms={s['name']:int(s['address'],16) for s in d['symbols']}
    chunks={int(c['address'],16):bytes.fromhex(c['hex']) for c in d['chunks']}
    for name,(addr,digest) in PINS.items():
        require(syms[name]==addr and hashlib.sha256(chunks[addr]).hexdigest()==digest,name+' code/data identity')
    def word(addr):
        hits=[struct.unpack_from('<I',b,addr-a)[0] for a,b in chunks.items() if a<=addr and addr+4<=a+len(b)]
        require(len(hits)>0 and len(set(hits))==1,'word coverage '+hex(addr)); return hits[0]
    def edge(pc,target,link):
        w=word(pc); require(w>>24==(0xeb if link else 0xea),'unconditional ARM B/BL '+hex(pc))
        off=w&0xffffff; off=off-(1<<24) if off&(1<<23) else off
        require((pc+8+4*off)&0xffffffff==syms[target],'linked target '+target)
        return {'pc':hex(pc),'target':target,'address':hex(syms[target]),'instruction':'BL' if link else 'B'}
    require(d['machine']['descriptor_Image_offset']==14128268,'Mocha machine descriptor')
    ptrs=[0xc0d32270,0xc0d32230,0xc08f4a90,0xc08f4698,0xc003ffa8,0xc0040024,0xc004ac78]
    require([int(p,16) for p in d['smp_table']['pointers']]==ptrs,'SMP operations slots')
    require(list(struct.unpack('<7I',chunks[syms['tegra_smp_ops']]))==ptrs,'SMP table bytes')
    edges=[edge(*v) for v in [
      (0xc0d32264,'tegra_cpu_reset_handler_init',False),(0xc0d323c8,'v7_coherent_kern_range',True),
      (0xc0d323d0,'tegra_cpu_reset_handler_enable',False),(0xc004acfc,'memcpy',True),
      (0xc004ad14,'tegra_sm_generic',True),(0xc069be60,'__gnu_mcount_nc',True),
      (0xc08f46c8,'tegra_get_chip_id',True),(0xc08f49c8,'flowctrl_write_cpu_csr',True),
      (0xc08f49d4,'flowctrl_write_cpu_halt',True),(0xc08f4af4,'__invalidate_cpu_state',True),
      (0xc08f4af8,'secondary_startup',False)]]
    require(word(0xc069be64)==0xe1600070 and word(0xc069be68)==0xe12fff1e,'real SMC #0 then BX LR')
    require([word(a) for a in (0xc000efe4,0xc000efe8,0xc000efec)]==[0xe1a0c00e,0xe8bd4000,0xe1a0f00c],'profiling stub preserves r0-r2')
    require([word(a) for a in (0xc004ad04,0xc004ad08,0xc004ad0c,0xc004ad10)]==[0xe3a00001,0xe1a02005,0xe3480200,0xe0661001],'secure call argument setup')
    start=word(0xc004ad28); end=word(0xc004ad2c)
    require(start==syms['__tegra_cpu_reset_handler_start'] and end==syms['__tegra_cpu_reset_handler_end'],'copied region endpoints')
    smc_args=[0x82000001,(word(0xc004ad30)-start)&0xffffffff,0]
    require(smc_args==[0x82000001,0x40000000,0] and end-start==256,'secure ABI and copied size')
    require(word(0xc004ad18)==0xe3a03001 and word(0xc004ad1c)==0xe5c43000,'SMC return ignored before enabled flag')
    require(word(0xc0d323dc)==syms['tegra_secondary_startup'] and word(0xc0d323e0)==syms['tegra_resume'],'reset slot targets')
    slots={'0':'runtime first word of cpu_present_mask','1':'LP1 mask (initial zero)','2':'LP2 mask (initial zero)',
           '3':hex((syms['tegra_secondary_startup']+0x81000000)&0xffffffff),
           '4':hex((syms['tegra_resume']+0x81000000)&0xffffffff),'5':'0x40001000'}
    require(word(0xc0904280)==0xee10afb0 and word(0xc09042e8)==0xe59ce00c and word(0xc09042f4)==0xe12fff1e,'normal reset dispatch')
    require(word(0xc08f46f4)==0xe3500040 and word(0xc08f46fc)==0xea000096,'Tegra12 selector selects inlined release path')
    require(word(0xc08f46a4)==0xe7924100 and word(0xc08f4990)==0xe7934104,'two runtime logical-map loads')
    require(word(0xc08f49bc)==0x0a000007 and word(0xc08f49fc)==0xe5034bcf,'power-history branch and PMC store')
    require(chunks[syms['flowctrl_offset_cpu_csr']]==bytes([8,0x18,0x20,0x28]),'FC CSR offsets')
    require(chunks[syms['flowctrl_offset_halt_cpu']]==bytes([0,0x14,0x1c,0x24]),'FC halt offsets')
    maps=[struct.unpack_from('<4I',chunks[syms['tegra_io_desc']],i) for i in range(0,160,16)]
    for row in [(0xfda00000,0x60000,0x100000,0),(0xfdc00000,0x70000,0x400000,0),(0xfd600000,0x40000,0x40000,0)]:
        require(row in maps,'retained I/O mapping descriptor')
    return {'scope':'Static shipped Linux consumer evidence only; no hardware, SMC, AP or Windows execution.',
      'boot_sha256':BOOT,'image_sha256':IMAGE,'selectors':expect,'checked_code_or_data_symbols':len(PINS),
      'smp_table':{'address':hex(syms['tegra_smp_ops']),'init_cpus':hex(ptrs[0]),'prepare_cpus':hex(ptrs[1]),'secondary_init':hex(ptrs[2]),'boot_secondary':hex(ptrs[3])},
      'linked_edges':edges,'reset_copy':{'from_va':hex(start),'to_va':'0xfd600000','to_pa':'0x40000000','bytes':end-start,'data_offset':'0xc0','data_slots':slots},
      'secure_call':{'call_pc':'0xc004ad14','callee':'0xc069be5c','smc_pc':'0xc069be64','smc_immediate':0,'r0_r1_r2':[hex(v) for v in smc_args],'return':'ignored, then is_enabled=1'},
      'release':{'selector':'cached chip_id == 0x40 and MPIDR cluster field == 0','logical_map':'two dynamic __cpu_logical_map loads; identity map is not proved by the raw Image',
       'first_power':{'store_pc':'0xc08f49fc','va':'0xfdc0e430','pa':'0x7000e430','value':'0x100 | (physical CPU + 8), nonzero CPUs; CPU0 special case 0x10e','cpu1_2_3_values_if_identity_map':['0x109','0x10a','0x10b']},
       'previously_powered':{'csr_value':'0x1','halt_value':'0x48000000','csr_offsets':[8,24,32,40],'halt_offsets':[0,20,28,36],'base_va':'0xfda07000','base_pa':'0x60007000','writes':'STR, DSB SY, readback'}},
      'unresolved_provider':['SMC selector dispatch and vector registration implementation in resident secure provider',
       'PMC/flow-controller hardware acceptance, reset release and AP arrival at physical 0x40000000',
       'security/mode/endianness/MMU/cache/coherency/interrupt and architectural register state on AP entry',
       'runtime present/power masks and logical mapping, matching per-CPU Linux secondary data',
       'a Windows-owned AP entry/handshake and actual CPU0-3 scheduling']}

def focus(d):
    """Retain only the scoped proof, its literals, and nearby symbol names."""
    keep=set(PINS)|{'tegra_secondary_init','cpu_present_mask','tegra_cpu_power_mask','__cpu_logical_map','__tegra_cpu_reset_handler_end'}
    addresses={int(s['address'],16) for s in d['symbols'] if s['name'] in keep}
    chunks=[]
    for c in d['chunks']:
        a=int(c['address'],16)
        if a not in addresses: continue
        c=dict(c)
        if '__tegra_cpu_reset_handler_end' in c['names']:
            b=bytes.fromhex(c['hex'])[:4];c.update(hex=b.hex(),bytes=4,sha256=hashlib.sha256(b).hexdigest())
        chunks.append(c)
    wanted=set(addresses)|{int(p,16) for p in d['smp_table']['pointers']}
    for c in chunks:
        a=int(c['address'],16);b=bytes.fromhex(c['hex'])
        for off in range(0,len(b)-3,4):
            w=struct.unpack_from('<I',b,off)[0];wanted.add(w)
            if w&0x0e000000==0x0a000000:
                v=w&0xffffff;v=v-(1<<24) if v&(1<<23) else v
                wanted.add((a+off+8+4*v)&0xffffffff)
    result=dict(d)
    result['symbols']=[s for s in d['symbols'] if int(s['address'],16) in wanted or any(int(c['address'],16)<=int(s['address'],16)<int(c['address'],16)+c['bytes'] for c in chunks)]
    result['chunks']=chunks
    result['retention']='Focused code/data snippets and their symbol/literal targets; full Image never retained.'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--inventory',type=Path,default=HERE/'snapshot.json');p.add_argument('--output',type=Path)
    a=p.parse_args();report=evaluate(json.loads(a.inventory.read_text()))
    text=json.dumps(report,indent=2)+'\n'
    if a.output:
        require(a.output.resolve().parent==HERE,'output must stay in isolated evidence directory')
        with a.output.open('x') as f:f.write(text)
    print(text,end='')

if __name__=='__main__':main()
