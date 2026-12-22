#!/usr/bin/python3
"""Bounded host-only inventory of pinned stock Linux secondary paths; never executes ARM."""
import argparse, bisect, json, re, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'cpu-stock-boot-id'))
import check as stock
BASE = 0xc0008000
IMAGE_SHA = 'd835a07d366086f078769d61760605c899bb4c102484a2192d47201d92e2cfc7'

def align(n): return (n + 15) & -16

def symbols(raw):
    words = struct.unpack_from('<%dI' % (len(raw)//4), raw)
    runs, start = [], None
    for i, w in enumerate(words):
        if 0xc0000000 <= w <= 0xc4000000 and (start is None or words[i-1] <= w):
            if start is None: start = i
        else:
            if start is not None and i - start > 10000: runs.append((start*4, i*4))
            start = i if 0xc0000000 <= w <= 0xc4000000 else None
    stock.require(len(runs) == 1, 'unique large sorted address array')
    a, end = runs[0]
    hits=[]
    for addr in range(a, a+32, 4):
        if addr % 16: continue
        for count in range(end, end+32, 4):
            n=words[count//4]
            if 10000 < n < 200000 and align(addr+4*n)==count:
                hits.append((addr,count,n))
    stock.require(len(hits)==1, 'unique symbol count and table')
    addr,count,n=hits[0]
    addresses=words[addr//4:addr//4+n]
    names=align(count+4); i=names; packed=[]; markers=[]
    for j in range(n):
        if j%256==0: markers.append(i-names)
        size=raw[i]; packed.append(raw[i+1:i+1+size]); i+=size+1
    mark=align(i)
    stock.require(tuple(markers)==struct.unpack_from('<%dI'%len(markers),raw,mark), 'kallsyms markers')
    tok=i=align(mark+4*len(markers)); offsets=[]; tokens=[]
    for _ in range(256):
        end=raw.index(0,i); offsets.append(i-tok); tokens.append(raw[i:end]); i=end+1
    index=align(i)
    stock.require(tuple(offsets)==struct.unpack_from('<256H',raw,index), 'kallsyms index')
    expanded=[b''.join(tokens[k] for k in s).decode('ascii') for s in packed]
    rows=[(a,s[0],s[1:]) for a,s in zip(addresses,expanded)]
    return rows,dict(addresses_offset=addr,count_offset=count,count=n,names_offset=names,markers_offset=mark,tokens_offset=tok,index_offset=index)

def inventory(boot):
    ident=stock.authenticate(boot,stock.TARGET)
    raw, image=stock.linux_image(stock.kernel_sections(boot)[0])
    stock.require(stock.sha(raw)==IMAGE_SHA, 'Image identity')
    flags=stock.selectors(stock.embedded_config(raw))
    desc=stock.machine_identity(raw,flags['PAGE_OFFSET'])
    rows,layout=symbols(raw)
    byname={}; byaddr={}
    for addr,kind,name in rows:
        byname.setdefault(name,[]).append((addr,kind))
        byaddr.setdefault(addr,[]).append(name)
    ordered=sorted(byaddr)
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    roots=set('tegra_smp_ops tegra_smp_init_cpus tegra_smp_prepare_cpus tegra_secondary_init tegra_boot_secondary tegra11x_power_up_cpu tegra_cpu_reset_handler_init tegra_cpu_reset_handler_enable tegra_sm_generic tegra_secondary_startup secondary_startup __invalidate_cpu_state __tegra_cpu_reset_handler_start __tegra_cpu_reset_handler __tegra_cpu_reset_handler_data __tegra_cpu_reset_handler_end flowctrl_write_cpu_csr flowctrl_write_cpu_halt tegra_cpu_is_dsim tegra_get_chip_id tegra_get_chipid __cpu_logical_map cpu_present_bits __cpu_present_mask tegra_cpu_power_mask tegra_cpu_power_up_by_fc tegra_cpu_init_bits tegra_all_cpus_booted'.split())
    roots.update('flowctrl_offset_cpu_csr flowctrl_offset_halt_cpu cpu_present_mask __enable_i_cache_branch_pred __is_not_lp1 __is_not_lp2 __die tegra_io_desc'.split())
    roots.update(name for name in byname if re.search(r'(tlk|smc|tegra_sm|reset_handler)',name))
    selected=set(a for name in roots for a,k in byname.get(name,[]) if BASE<=a<BASE+len(raw))
    # Two direct-call layers only; metadata + snippets, no bootable output.
    for _ in range(2):
        extra=set()
        for a in selected:
            nxt=ordered[bisect.bisect_right(ordered,a)]
            if nxt-a > 8192: continue
            for ins in md.disasm(raw[a-BASE:nxt-BASE],a):
                if ins.mnemonic in ('bl','b') and ins.op_str.startswith('#0x'):
                    dst=int(ins.op_str[1:],16)
                    if dst in byaddr and BASE<=dst<BASE+len(raw): extra.add(dst)
        selected.update(extra)
    chunks=[]
    for a in sorted(selected):
        nxt=ordered[bisect.bisect_right(ordered,a)]
        extent=min(nxt-a,8192)
        data=raw[a-BASE:a-BASE+extent]
        chunks.append(dict(address=hex(a),names=byaddr[a],bytes=len(data),full_extent=nxt-a,sha256=stock.sha(data),hex=data.hex()))
    d=desc['descriptor_Image_offset']; ops=struct.unpack_from('<I',raw,d+32)[0]
    return dict(boot=ident,image=image,flags=flags,machine=desc,kallsyms=layout,smp_table=dict(address=hex(ops),pointers=[hex(w) for w in struct.unpack_from('<7I',raw,ops-BASE)]),symbols=[dict(address=hex(a),kind=k,name=n) for a,k,n in rows],chunks=chunks)

def main():
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--boot-img',type=Path); g.add_argument('--fetch-oem',action='store_true')
    p.add_argument('--output',type=Path)
    p.add_argument('--verify',action='store_true',help='check exact linked secondary evidence after authentication')
    a=p.parse_args()
    if a.fetch_oem: boot,transport=stock.fetch_boot(stock.TARGET)
    else: boot=stock.load_member(a.boot_img); transport=None
    import verify
    report=verify.focus(inventory(boot))
    report['transport']=transport
    if a.verify:
        import verify
        report['secondary_verification']=verify.evaluate(report)
    if a.output:
        stock.require(a.output.resolve().parent==HERE,'output must stay in isolated evidence directory')
        with a.output.open('x') as f: json.dump(report,f,indent=2); f.write('\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('symbols','chunks','transport')},indent=2))
    print('Selected',len(report['chunks']),'bounded snippets; no raw image retained')

if __name__=='__main__': main()
