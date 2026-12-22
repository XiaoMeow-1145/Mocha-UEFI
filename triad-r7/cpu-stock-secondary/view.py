#!/usr/bin/python3
"""Render authenticated inventory snippets; listings include data and are not execution traces."""
import argparse, bisect, hashlib, json, struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
HERE = Path(__file__).resolve().parent
DEFAULT = '''tegra_smp_ops tegra_smp_prepare_cpus tegra_boot_secondary tegra11x_power_up_cpu tegra_cpu_reset_handler_init tegra_cpu_reset_handler_enable tegra_sm_generic __generic_smc tegra_secondary_startup __tegra_cpu_reset_handler_start __tegra_cpu_reset_handler __tegra_cpu_reset_handler_data __is_not_lp1 __is_not_lp2 __die __invalidate_cpu_state __enable_i_cache_branch_pred secondary_startup flowctrl_write_cpu_csr flowctrl_write_cpu_halt flowctrl_offset_cpu_csr flowctrl_offset_halt_cpu tegra_io_desc'''.split()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--name',action='append'); p.add_argument('--output',type=Path)
    args=p.parse_args()
    report=json.loads((HERE/'snapshot.json').read_text())
    rows=report['symbols']; names={s['name']:int(s['address'],16) for s in rows}
    byaddr={}
    for s in rows: byaddr.setdefault(int(s['address'],16),[]).append(s['name'])
    ordered=sorted(byaddr)
    chunks={int(c['address'],16):c for c in report['chunks']}
    for c in chunks.values():
        b=bytes.fromhex(c['hex'])
        assert len(b)==c['bytes'] and hashlib.sha256(b).hexdigest()==c['sha256']
    def symbol(a):
        i=bisect.bisect_right(ordered,a)-1
        if i<0: return ''
        base=ordered[i]
        return '/'.join(byaddr[base])+(f'+0x{a-base:x}' if a!=base else '')
    def word(a):
        for base,c in chunks.items():
            if base<=a and a+4<=base+c['bytes']:
                return struct.unpack_from('<I',bytes.fromhex(c['hex']),a-base)[0]
        return None
    out=['# Linear ARM listing of bounded stock snippets; literal/data words may decode as instructions.', '# No ARM instruction is executed. Reachability must be classified separately.']
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    for name in args.name or DEFAULT:
        a=names.get(name)
        out.append('\n'+name+' '+(hex(a) if a else 'ABSENT'))
        c=chunks.get(a)
        if not c:
            out.append('  No retained snippet.');continue
        out.append('  extent='+str(c['full_extent'])+' bytes, sha256='+c['sha256'])
        data=bytes.fromhex(c['hex'])
        isdata=name in {'tegra_smp_ops','__tegra_cpu_reset_handler_data','flowctrl_offset_cpu_csr','flowctrl_offset_halt_cpu','tegra_io_desc','tegra_cpu_power_mask','cpu_present_mask','__cpu_logical_map'}
        literals=set()
        for ins in md.disasm(data,a):
            import re
            if ins.mnemonic.startswith('ldr'):
                m=re.search(r'\[pc(?:, #(-?(?:0x[0-9a-f]+|[0-9]+)))?\]',ins.op_str)
                if m: literals.add(ins.address+8+(int(m.group(1),0) if m.group(1) else 0))
        for off in range(0,len(data)-3,4):
            addr=a+off; b=data[off:off+4]
            if isdata or addr in literals:
                value=int.from_bytes(b,'little')
                out.append(f'{addr:08x}: {b.hex()} .word    0x{value:08x} ; data '+('/'.join(byaddr[value]) if value in byaddr else ''));continue
            inst=list(md.disasm(b,addr,count=1))
            if not inst:
                out.append(f'{addr:08x}: {b.hex()} .word 0x{int.from_bytes(b,"little"):08x}');continue
            ins=inst[0]; note=''
            if ins.mnemonic.startswith('b') and ins.op_str.startswith('#0x'):
                note=symbol(int(ins.op_str[1:],16))
            if ins.mnemonic.startswith('ldr') and '[pc' in ins.op_str:
                import re
                m=re.search(r'\[pc(?:, #(-?(?:0x[0-9a-f]+|[0-9]+)))?\]',ins.op_str)
                if m:
                    at=addr+8+(int(m.group(1),0) if m.group(1) else 0); w=word(at)
                    note=f'literal@{at:08x}'+(f'={w:08x} '+symbol(w) if w is not None else ' unavailable')
            out.append(f'{addr:08x}: {b.hex()} {ins.mnemonic:8} {ins.op_str}'+(' ; '+note if note else ''))
    text='\n'.join(out)+'\n'
    if args.output:
        assert args.output.resolve().parent==HERE
        with args.output.open('x') as f:f.write(text)
    else:print(text,end='')

if __name__=='__main__':main()
