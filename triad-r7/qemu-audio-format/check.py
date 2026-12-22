#!/usr/bin/python3
"""Same format bytes through build-15035 Windows predicates and signed MochaAud in QEMU."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
R7 = HERE.parent
ROOT = R7.parent
sys.path[:0] = [str(R7/'audio-provider-audit'), str(R7/'audio-contract'), str(R7/'cpu-wake-test')]
from verify import Image, INPUTS, PE
from compare import map_address
from formats import AUDIO, BASIC, NO_MATCH, OVERFLOW, PCM, SET, SPEC, binding, ks_format
from route_linked import INTERSECTION, OLD_MAP, OLD_MAP_SHA
from oem_format import OUT as OEM_OUT, decode, read_default
from replay import Frozen, INVALID_DEVICE_REQUEST, SYS_SHA, require
from run import QEMU, QROOT, Qmp, TOOLS, environment

DLL_SHA = '0bdcec6adf59e367db2fcd578c7db91e93972cde4493b86334c798c8a8e67f48'
ENTRY, INBOX, RESULT = 0x40800000, 0x40400000, 0x40100000
SKIP, BAD = 0xfaceface, 0x80070057


def u32(blob, off, n):
    b = bytearray(blob)
    struct.pack_into('<I', b, off, n)
    return bytes(b)


def u16(blob, off, n):
    b = bytearray(blob)
    struct.pack_into('<H', b, off, n)
    return bytes(b)


def matrix():
    wfx = decode(read_default((OEM_OUT/'unsigned/MochaAud.inf').read_bytes()))
    packet = ks_format()
    require(packet[64:] == wfx, 'candidate INF is not the signed host format')
    pcm18 = ks_format(legacy=True) + bytes(2)
    pcm18 = u32(pcm18, 0, len(pcm18))
    ieee = UUID('00000003-0000-0010-8000-00aa00389b71').bytes_le
    floating = bytearray(ks_format(bits=32)); floating[32:48] = floating[88:104] = ieee
    result = []
    def case(label, ks=packet, vt=65, size=None, pin=0, *, env=1, os_hr=0, drv=0, cmp=2):
        if size is None: size = len(ks)-64
        require(64 <= len(ks) <= 104, 'out-of-range lab packet')
        raw = struct.pack('<4I104s', vt, size, len(ks), pin, ks)
        result.append((label, raw, [env, os_hr, drv, len(ks), cmp]))
    case('board OEM stereo 48k S16')
    case('PCM WAVEFORMATEX stereo 48k', pcm18, cmp=0)
    case('stereo 44.1k', ks_format(rate=44100), drv=NO_MATCH)
    case('mono with center mask', u32(ks_format(channels=1),84,4), drv=NO_MATCH)
    case('stereo 24-bit', ks_format(bits=24), drv=NO_MATCH)
    case('32-bit IEEE float', bytes(floating), cmp=3, drv=NO_MATCH)
    case('unsupported speaker mask', u32(packet,84,4), drv=NO_MATCH)
    case('wrong bytes per second', u32(packet,72,191999), os_hr=BAD, drv=NO_MATCH)
    case('wrong block alignment', u16(packet,76,2), os_hr=BAD, drv=NO_MATCH)
    case('valid bits exceed container', u16(packet,82,17), os_hr=BAD, drv=NO_MATCH)
    case('valid format on bridge 1', pin=1, drv=INVALID_DEVICE_REQUEST)
    case('property VT_EMPTY', vt=0, env=0, os_hr=SKIP, cmp=0)
    case('property size smaller than WFX+cbSize', size=39, env=0, os_hr=SKIP, cmp=0)
    case('property size larger than WFX+cbSize', size=41, env=0, os_hr=SKIP, cmp=0)
    return result


def inputs(w, cases):
    with (ROOT/PE).open('rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == dict(INPUTS)[PE], 'wrong WinPE input')
    img = Image(PE)
    with img.pe('audioendpointbuilder.dll') as p:
        base = p.OPTIONAL_HEADER.ImageBase
        require(img.digests['audioendpointbuilder.dll']==DLL_SHA and base==0x10000000, 'wrong service DLL')
        require(p.OPTIONAL_HEADER.SizeOfImage < 0x100000, 'DLL exceeds guest section')
        # The named GetDefaultFormat overload reads PKEY_AudioEngine_OEMFormat, PID 3.
        k = p.get_dword_at_rva(0x3ceac)-base
        require(UUID(bytes_le=p.get_data(k,16)) == UUID('e4870e26-3cc5-4cd2-ba46-ca0a9a70ed04') and
                p.get_dword_at_rva(k+16)==3 and p.get_data(p.get_dword_at_rva(0x3cea4)-base,42).split(bytes(1))[0]
                == b'CEndpointCharacteristics::GetDefaultFormat', 'wrong property reader')
        p.parse_data_directories(directories=[1]); iat, = [i.address for dll in p.DIRECTORY_ENTRY_IMPORT
            for i in dll.imports if i.name==b'memcmp']
        require(iat==base+0x69344, 'wrong normal CRT import')
        # 0x1b812 reads these tags; 0x19bd8..0x19be2 passes the header, 64, and 0.
        require(struct.unpack('<3H',p.get_data(0xe47c,6))==(1,0x92,0x164),'wrong path query tags')
        require(p.get_data(0xe558,16)==AUDIO.bytes_le and p.get_data(0xe548,16)==SPEC.bytes_le and
                p.get_data(0xe0e8,16)==bytes(4)+PCM.bytes_le[4:], 'wrong path query anchors')
        # Position-independent instructions with absolute pointers to the mapped image.
        (w/'header.thumb').write_bytes(p.get_data(0x19b5e,0x19b96-0x19b5e))
        (w/'service.bin').write_bytes(p.get_memory_mapped_image())
    old = Frozen()
    require(old.base==0x400000 and len(old.image)<0x100000, 'wrong native SYS')
    item, target = binding(old, old.base+0x8000, old.base+0x22a0, BASIC | SET)
    (w/'driver.bin').write_bytes(old.image)
    linkmap = OLD_MAP.read_bytes()
    require(hashlib.sha256(linkmap).hexdigest()==OLD_MAP_SHA,'wrong signed companion map')
    match = map_address(linkmap.decode('ascii').replace('\r\n','\n'),INTERSECTION,old) | 1
    wave = old.words(old.base+0x8000,12)
    ranges = [old.words(old.words(wave[4]+pin*wave[2],16)[9],1)[0] for pin in (0,1)]
    header = struct.pack('<12I',len(cases),base+0x4119d,base+0x42035,target,item,iat,match,
                         *ranges,base+0xe47c,0,0)
    (w/'inbox.bin').write_bytes(header + b''.join(c[1] for c in cases))


def compile_guest(w):
    tools = ROOT/'desktop/.build/tools/usr'
    env = environment(w,tools)
    clang = tools/'bin/clang-18'
    args = ['--target=arm-none-eabi','-mcpu=cortex-a15','-mfloat-abi=soft','-marm','-ffreestanding',
            '-fno-builtin','-fno-stack-protector','-fno-exceptions','-fno-unwind-tables','-fno-asynchronous-unwind-tables']
    for fn in ['entry.S','fixture.c']:
        subprocess.run([clang,*args,'-Wall','-Wextra','-Werror','-O2','-c',HERE/fn,'-o',fn+'.o'],
                       cwd=w,env=env,check=True,timeout=15)
    prefix = str(TOOLS/'bin/arm-linux-gnueabihf-')
    subprocess.run([prefix+'ld.bfd','--fatal-warnings','--no-undefined','-e','_start','-Ttext',hex(ENTRY),
                    'entry.S.o','fixture.c.o','-o','lab.elf'],cwd=w,env=environment(w,TOOLS),check=True,timeout=15)
    subprocess.run([prefix+'objcopy','-O','binary','-j','.text','lab.elf','entry.bin'],
                   cwd=w,env=environment(w,TOOLS),check=True,timeout=15)


def guest(w, cases):
    env = environment(w,QROOT)
    args = [QEMU,'-no-user-config','-nodefaults','-machine','virt,gic-version=2,virtualization=off,highmem=off',
            '-accel','tcg','-cpu','cortex-a15','-smp','1','-m','64M','-display','none','-nic','none',
            '-monitor','none','-serial','none','-no-reboot','-S','-qmp','stdio']
    for name,addr in [('entry',ENTRY),('service',0x41000000),('driver',0x42000000),('inbox',INBOX)]:
        args += ['-device','loader,file='+str(w/(name+'.bin'))+',addr='+hex(addr)+',force-raw=on'+
                 (',cpu-num=0' if name=='entry' else '')]
    with (w/'console.log').open('wb') as err:
        p = subprocess.Popen(args,cwd=w,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,bufsize=0)
        try:
            q = Qmp(p,None)
            version = q.cmd('query-version')['qemu']
            format_rows, path_rows = [], []
            require(not q.cmd('query-block') and len(q.cmd('query-cpus-fast'))==1, 'expected one CPU and no disk')
            require(q.pc(0)==ENTRY and q.words(RESULT,4)==[0]*4,'unexpected initial state')
            q.cmd('cont'); until=time.monotonic()+5
            while True:
                head = q.words(RESULT,4)
                exc = q.words(RESULT+0x1000,5)
                if exc[0]:
                    raise ValueError('guest exception vector=%d lr=%#x spsr=%#x dfsr=%#x dfar=%#x; stage=%d; first path=%r' %
                                     (exc[0]-1,*exc[1:],head[3],q.words(RESULT+0x2000,8)))
                if head[0]==0x57415645: break
                if time.monotonic()>=until:
                    raise ValueError('guest timed out at PC=%#x counters=%r' % (q.pc(0),head))
                time.sleep(.015)
            q.cmd('stop')
            require(head[1]==len(cases) and head[2]==sum(row[4] for _,_,row in cases),'incomplete guest result')
            for i,(label,_,expected) in enumerate(cases):
                got = q.words(RESULT+16+i*20,5)
                require(got==expected,label+': got '+str([hex(x) for x in got])+' expected '+str([hex(x) for x in expected]))
                format_rows.append(dict(case=label, envelope=got[0],
                                        wfx_hresult=None if got[1]==SKIP else f'0x{got[1]:08x}',
                                        set_status=f'0x{got[2]:08x}', value_bytes=got[3],
                                        guid_comparisons=got[4]))
                print('%-44s envelope=%u WFX=%s driver=0x%08x' %(label,got[0],
                      'skipped' if got[1]==SKIP else '0x%08x'%got[1],got[2]))
            for i in range(12):
                words = q.words(0x40102000 + i*200, 50)
                tag, pin, seed = (1,0x92,0x164)[i//2%3], i%2, (0xa5 if i>=6 else 0)
                ok = not pin and tag==1
                failure = 0xc0000002 if pin else NO_MATCH
                require(words[:8]==[tag,pin,seed,OVERFLOW if ok else failure,104 if ok else 0,
                                    0 if ok else failure,104 if ok else 0,1], 'path status: '+str(words[:8]))
                # The actual builder writes the GUIDs and length, not the next three DWORDs
                # in this slice. Test two initial fills; neither is claimed to be a live capture.
                hdr = struct.pack('<I',64)+bytes([seed])*12+AUDIO.bytes_le+struct.pack('<I',tag)+PCM.bytes_le[4:]+SPEC.bytes_le
                query, reply = struct.pack('<16I',*words[8:24]), struct.pack('<26I',*words[24:])
                require(query==hdr,'unexpected Windows query header')
                require(reply==(ks_format() if ok else bytes([0xa5])*104), 'unexpected signed SYS result data')
                path_rows.append(dict(tag=f'0x{words[0]:04x}', pin=words[1], initial_fill=words[2],
                                      size_status=f'0x{words[3]:08x}', required_bytes=words[4],
                                      read_status=f'0x{words[5]:08x}', returned_bytes=words[6],
                                      query_sha256=hashlib.sha256(query).hexdigest(),
                                      reply_sha256=hashlib.sha256(reply).hexdigest() if words[5]==0 else None))
            print('12 paired path probes: three 15035 builder tags x host/bridge x two initial fills; only host PCM returned 104 bytes')
            q.cmd('quit'); require(p.wait(timeout=4)==0,'QEMU did not exit normally')
            return dict(qemu=version, cpu='cortex-a15', vcpus=1, block_devices=0,
                        formats=format_rows, paths=path_rows)
        except BaseException:
            err.flush(); log=(w/'console.log').read_text(errors='replace')[-1600:]
            if log: print(log,file=sys.stderr)
            raise
        finally:
            if p.poll() is None: p.kill()
            p.wait(timeout=4); p.stdin.close(); p.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--record-new', type=Path, help='write a new readback receipt; never replace one')
    mode.add_argument('--verify', type=Path, help='repeat the run and compare every readback with a receipt')
    args = parser.parse_args()
    cases = matrix()
    with tempfile.TemporaryDirectory(prefix='mocha-qemu-format-') as tmp:
        w = Path(tmp).resolve(); inputs(w,cases); compile_guest(w); receipt = guest(w,cases)
    require(not w.exists(), 'scratch retained')
    summary = dict(cases=len(cases),path_probe_pairs=len(receipt['paths']),dll_sha256=DLL_SHA,
                   signed_sys_sha256=SYS_SHA,windows_booted=False,whole_builder_run=False,
                   endpoint_activated=False,board_tested=False)
    receipt.update(summary, source_wim_sha256=dict(INPUTS)[PE])
    if args.record_new:
        with args.record_new.open('x', encoding='utf-8') as f:
            json.dump(receipt,f,indent=2); f.write('\n')
    if args.verify:
        require(receipt==json.loads(args.verify.read_text(encoding='utf-8')), 'saved readback differs')
        print('Fresh QEMU run matches every saved readback.')
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
