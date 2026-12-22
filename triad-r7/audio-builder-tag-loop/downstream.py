"""ARMNT 15035: immediately after host selection; no endpoint service or state setter is run."""
import json
from pathlib import Path
import re
import runpy
import struct
from uuid import UUID

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_R1 as R1, UC_ARM_REG_R2 as R2, UC_ARM_REG_R3 as R3

TRIAD = Path(__file__).resolve().parents[1]
ABI = runpy.run_path(str(TRIAD / 'audio-host-decision/inputs.py'))
eq, machine, put, execute = (ABI[k] for k in ('eq', 'machine', 'put', 'execute'))
R0, R5, R7, SP, DATA = (ABI[k] for k in ('R0', 'R5', 'R7', 'SP', 'DATA'))
LOOP = '8f42c0b2-91ce-4bcf-9ccd-0e599037ab35'
KEYWORD = '3817e0b8-df58-4375-b669-c49634331f9d'
KEY = 'b3f8fa53-0004-438e-9003-51a46e139bfc'
NOT_FOUND, FAIL = 0x80070490, 0x80004005


def check(builder):
    """Accept the Image from the hash-checking inputs.dll('AudioEndpointBuilder.dll') loader."""
    d = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def seq(rva, expected):
        want = expected.split('; ')
        got = d.disasm(builder.image[rva:rva+len(want)*4], rva, count=len(want))
        eq([i.mnemonic+' '+i.op_str for i in got], want, 'post-loop '+hex(rva))

    # Reconstruct actual ARM32 arguments at both BLs; only helper HRESULTs in these caller
    # controls are supplied. The first case starts at the already-finished loop's false gate.
    def caller(found, hrs):
        cpu = machine(builder)
        host, store, frame = DATA+0x200, DATA+0x400, DATA+0x800
        cpu.reg_write(R7, frame)
        for offset, value in ((8, store), (0x10, host if found else 0), (0x1c, int(found))):
            put(cpu, frame+offset, value)
        def run(lo, hi):
            execute(cpu, builder.base+lo, builder.base+hi)
        def args(subtype, need_path, pid):
            stack = cpu.reg_read(SP)
            packed = struct.pack('<3I', *(cpu.reg_read(r) for r in (R1,R2,R3))) + bytes(cpu.mem_read(stack,4))
            key = bytes(cpu.mem_read(stack+12,20))
            eq((cpu.reg_read(R0),str(UUID(bytes_le=packed)),ABI['words'](cpu,stack+4,2),
                str(UUID(bytes_le=key[:16])),int.from_bytes(key[16:],'little')),
               (host,subtype,(need_path,store),KEY,pid),'retained host, subtype, path flag, store, property')
        calls = []
        run(0x1b87c, 0x1b8c6 if found else 0x1cbba)
        if not found:
            eq(cpu.reg_read(R5), NOT_FOUND, 'no host: NOT_FOUND at cleanup')
            return calls, 'cleanup/0x80070490'
        for i, (subtype, need_path, pid, resume, next_rva) in enumerate((
                (LOOP, 1, 20, 0x1b8ca, 0x1b90c), (KEYWORD, 0, 29, 0x1b910, 0x1b91c))):
            args(subtype, need_path, pid)
            calls.append(pid)
            hr = hrs[i]
            cpu.reg_write(R0, hr)
            fatal = hr >= 0x80000000 and hr != NOT_FOUND
            run(resume, 0x1cbba if fatal else next_rva)
            if fatal:
                eq(cpu.reg_read(R5), hr, 'unexpected negative HRESULT at cleanup')
                return calls, 'cleanup/0x%08x'%hr
        return calls, 'continue-after-both-searches'

    fixtures = []
    for found, hrs, calls, dest in ((False,(),[],'cleanup/0x80070490'),
            (True,(0,0),[20,29],'continue-after-both-searches'),
            (True,(NOT_FOUND,NOT_FOUND),[20,29],'continue-after-both-searches'),
            (True,(1,1),[20,29],'continue-after-both-searches'),
            (True,(FAIL,),[20],'cleanup/0x80004005'),
            (True,(NOT_FOUND,FAIL),[20,29],'cleanup/0x80004005')):
        result = caller(found, hrs)
        eq(result, (calls,dest), 'post-loop caller continuation')
        fixtures.append(dict(found=found, supplied_hrs=['0x%08x'%v for v in hrs], pids=calls, stop=dest))

    topo = (TRIAD.parent/'build/windows-avwifi-15035/check/sdk/usr/share/mingw-w64/include')
    hdr = (topo/'devicetopology.h').read_text()
    prop = (topo/'propsys.h').read_text()
    ks = (TRIAD.parent/'.deps/wdk-rs5/Include/10.0.17763.0/shared/ksmedia.h').read_text()
    for guid, name in ((LOOP,'KSNODETYPE_AUDIO_LOOPBACK'),(KEYWORD,'KSNODETYPE_AUDIO_KEYWORDDETECTOR')):
        eq('DEFINE_GUIDSTRUCT("'+guid.upper()+'", '+name+');' in ks,True,'public '+name)
    for iface, text, slots in (('IPart',hdr,{4:'GetLocalId',7:'GetSubType',12:'GetTopologyObjects',13:'Activate'}),
            ('IDeviceTopology',hdr,{3:'GetConnectorCount',4:'GetConnector',9:'GetSignalPath'}),
            ('IPropertyStore',prop,{6:'SetValue'}), ('IKsJackDescription',hdr,{4:'GetJackDescription'}),
            ('IKsJackDescription2',hdr,{4:'GetJackDescription2'})):
        vt = text.split('typedef struct '+iface+'Vtbl {',1)[1].split('} '+iface+'Vtbl;',1)[0]
        methods = re.findall(r'STDMETHODCALLTYPE +[*]([A-Za-z0-9_]+)[)]', vt)
        eq([methods[k] for k in slots], list(slots.values()), iface+' ARM32 slots')

    # Static dataflow inside the companion searches: compare connector subtype, exclude the
    # original host ID, optionally require a non-mixed-rejecting path, publish the other ID.
    seq(0x1e9ec,'mov sl, r0')
    for load, ins, call, reg in ((0x1ea3e,'ldr r4, [r3, #0x10]',0x1ea4c,'r4'),
            (0x1ea5a,'ldr r4, [r3, #0x30]',0x1ea68,'r4'), (0x1ea78,'ldr r4, [r3, #0xc]',0x1ea84,'r4'),
            (0x1eab0,'ldr r5, [r3, #0x10]',0x1eabc,'r5'), (0x1eacc,'ldr r5, [r3]',0x1eade,'r5'),
            (0x1eaec,'ldr r4, [r3, #0x1c]',0x1eafa,'r4'), (0x1eb48,'ldr r4, [r3, #0x10]',0x1eb54,'r4'),
            (0x1eba6,'ldr r5, [r2, #0x24]',0x1ebb4,'r5'), (0x1ecc8,'ldr r4, [r3, #0x10]',0x1ecd6,'r4'),
            (0x1ecec,'ldr r4, [r3, #0x18]',0x1ecfe,'r4')):
        seq(load,ins); seq(call,'blx '+reg)
    seq(0x1ead2,'movw r1, #0x2cdc; movt r1, #0x1000')
    eq(str(UUID(bytes_le=builder.image[0x2cdc:0x2cec])), 'ae2de0e4-5bca-4f2d-aa46-5d13f8fdb3a9','IID_IPart')
    seq(0x1eb04,'movs r2, #0x10; adds.w r1, r7, #0x40; adds.w r0, r7, #0x68; bl #0x2bbc0; cbz r0, #0x1eb40')
    seq(0x2bbc0,'movw ip, #0x9344; movt ip, #0x1006; ldr.w pc, [ip]')
    eq(builder.imports[b'memcmp'],builder.base+0x69344,'GUID comparison target')
    seq(0x1eb5e,'ldrd r2, r3, [r7, #0x18]; cmp r3, r2; bne #0x1eb90')
    seq(0x1eb90,'ldr.w r3, [r7, #0xb4]; cmp r3, #0; beq #0x1ec5e')
    seq(0x1ebac,'ldr r2, [r7]; mov r0, r4; mov r1, sl; movs r3, #0; blx r5; mov r5, r0; cmp r5, sb; bne #0x1ec08')
    seq(0x1ea90,'ldr.w sb, [pc, #0x410]; mov.w r8, #0; cmp r3, #0; beq.w #0x1ee4e')
    eq(builder.words(0x1eea4),(NOT_FOUND,),'not found constant')
    seq(0x1ebf2,'ldr r3, [r7, #0x10]; add.w r8, r8, #1; cmp r8, r3; mov.w r3, #0; mov r2, r3; mov r1, r3; blo.w #0x1eaa4; b #0x1ee4e')
    seq(0x1ee4e,'mov r5, sb')
    seq(0x1ece0,'movs r3, #0x13; strh r3, [r7, #0x28]; ldrd r3, r5, [r7, #0x20]; str r3, [r7, #0x30]')
    seq(0x1ecf4,'mov r0, r5; adds.w r1, r7, #0x50; adds.w r2, r7, #0x28; blx r4; mov r5, r0; cmp r5, #0; blt.w #0x1ee50; movs r5, #0')

    # Before the tag loop: jack description, not description2 capability, sets disconnected.
    seq(0x1b1f0,'movs r3, #0; movs r6, #0; strd r6, r3, [r7, #0x30]')
    seq(0x1b24c,'mov r2, r0; str r2, [r7, #0x14]; cmp r2, #0; blt #0x1b2ee')
    seq(0x1b266,'movs r1, #0; adds.w r2, r7, #0x2a0; blx r5; mov r2, r0; str r2, [r7, #0x14]; cmp r2, #0; blt #0x1b2ee; ldr.w r3, [r7, #0x2b8]; cbnz r3, #0x1b282; movs r2, #1; str r2, [r7, #0x34]')
    seq(0x1b2d8,'ldr.w r3, [r7, #0x204]; tst.w r3, #1; beq #0x1b2e8; movs r3, #1; str r3, [r7, #0x20]')
    seq(0x1b358,'ldr r3, [r7, #0x14]; cmp r3, #0; blt #0x1b390; ldr r3, [r7, #0x34]; cbz r3, #0x1b390')
    seq(0x1b376,'movs r2, #8; mov r1, r6; blx r4; mov r5, r0; cmp r5, #0; blt.w #0x1cbba; bl #0x2b25c; cmp r0, #0; beq.w #0x1cbba')
    seq(0x2b25c,'movw ip, #0xc0cc; movt ip, #0x1006; ldr.w pc, [ip]')
    eq(builder.imports[b'PerformEndpointDiscoveryForUnpluggedEndpoints'],builder.base+0x6c0cc,'unplugged discovery predicate')
    seq(0x1c80e,'bl #0x192ec; mov r5, r0; cmp r5, #0; blt.w #0x1cbba; ldr r3, [r7, #0x34]; cbnz r3, #0x1c866')
    seq(0x1c85a,'movs r2, #1; blx r4; mov r5, r0; cmp r5, #0; blt.w #0x1cbba')
    return dict(caller_controls=fixtures, subtype_searches=['KSNODETYPE_AUDIO_LOOPBACK','KSNODETYPE_AUDIO_KEYWORDDETECTOR'],
                property_fmtid=KEY, search_and_jack_bodies='static checks only; no state setter executed')


if __name__ == '__main__':
    print(json.dumps(check(ABI['dll']('AudioEndpointBuilder.dll')), indent=2))
