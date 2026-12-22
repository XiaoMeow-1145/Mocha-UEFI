"""Win32 API fixtures for the linked inspect_cpu, including exact affinity restoration."""
import struct


def scenarios(binary, machine, apic, gicc, check):
    evidence = {}
    cases = [
        ('inventory-no-affinity-writes',0,0), ('four-active',1,0), ('one-active',1,0),
        ('restricted-process',1,2), ('more-than-one-group',1,2), ('zero-allowed',1,2),
        ('query-mask-error',1,4), ('pin-fails',1,4), ('restore-fails',1,4),
        ('processor-number-mismatch',1,4), ('changed-processor-group',1,4),
        ('malformed-core-record',1,4), ('inventory-firmware-unavailable',0,0),
    ]
    for label,exercise,want in cases:
        m=machine(binary); api=m.api
        n=1 if label=='one-active' else 4; system=(1<<n)-1
        allowed=0 if label=='zero-allowed' else 5 if label=='restricted-process' else system
        active=allowed; groups=2 if label=='more-than-one-group' else 1
        # The modeled thread starts with the full process mask. SetThreadAffinityMask returns that previous mask.
        requests=[]; observations=[]; allocated=set(); error=0; hw=apic(*(gicc(i) for i in range(n)))
        records=bytearray()
        for i in range(n):
            raw=bytearray(44); struct.pack_into('<II',raw,0,0,44)
            struct.pack_into('<H',raw,30,1); struct.pack_into('<I',raw,32,1<<i); records.extend(raw)
        if label=='malformed-core-record': struct.pack_into('<I',records,4,0)
        def native(out):
            raw=bytearray(36); struct.pack_into('<H',raw,0,5); struct.pack_into('<I',raw,20,n)
            struct.pack_into('<HH', raw, 32, 7, 0x1234)
            m.write(out,raw)
        api('GetNativeSystemInfo',1,native)
        if not exercise:
            def registry(root, key, value, flags, kind, output, size):
                check(root == 0x80000002 and flags == 2 and kind == 0 and m.word(size) == 256,
                      label + ': wrong registry query flags or buffer')
                check(m.string(key, True) == r'HARDWARE\DESCRIPTION\System\CentralProcessor\0' and
                      m.string(value, True) == 'ProcessorNameString', label + ': wrong registry source')
                if label == 'inventory-firmware-unavailable':
                    return 2
                raw = 'ARM\r\nFixture\0'.encode('utf-16-le')
                m.write(output, raw); m.setword(size, len(raw)); return 0
            api('RegGetValueW', 7, registry)
        api('GetActiveProcessorGroupCount',0,lambda: groups)
        def active_count(group):
            check(group==65535,label+': wrong processor-group selector'); return n
        api('GetActiveProcessorCount',1,active_count)
        api('GetCurrentProcess',0,lambda:0xffffffff); api('GetCurrentThread',0,lambda:0xfffffffe)
        def masks(process,pa,sa):
            check(process==0xffffffff,label+': non-current process')
            if label=='query-mask-error': return 0
            m.setword(pa,allowed); m.setword(sa,system); return 1
        api('GetProcessAffinityMask',3,masks); api('GetProcessHeap',0,lambda:0xa00)
        def alloc(heap,flags,count):
            check(heap==0xa00 and flags==0 and count in (len(hw),len(records)),label+': unexpected allocation')
            p=m.alloc(count); allocated.add(p); return p
        def free(heap,flags,p):
            check(heap==0xa00 and flags==0 and p in allocated,label+': wrong free'); allocated.remove(p); return 1
        api('HeapAlloc',3,alloc); api('HeapFree',3,free); api('GetLastError',0,lambda:error)
        def query(rel,p,num):
            nonlocal error
            check(rel==0,label+': not asking for core records')
            if not p:
                check(m.word(num)==0,label+': wrong initial capacity'); m.setword(num,len(records)); error=122; return 0
            check(m.word(num)==len(records) and p in allocated,label+': wrong query capacity')
            m.write(p,records); return 1
        api('GetLogicalProcessorInformationEx',3,query)
        def firmware(provider,table,p,length):
            check(provider==0x41435049 and table==0x43495041,label+': wrong ACPI APIC request')
            if label=='inventory-firmware-unavailable': return 0
            if p:
                check(p in allocated and length==len(hw),label+': wrong firmware buffer'); m.write(p,hw)
            else: check(length==0,label+': wrong firmware query')
            return len(hw)
        api('GetSystemFirmwareTable',4,firmware)
        def set_affinity(thread,mask):
            nonlocal active,error
            check(thread==0xfffffffe and mask!=0 and not mask & ~allowed,label+': attempted another thread/disallowed CPU')
            requests.append(mask); old=active
            if (label=='pin-fails' and len(requests)==1) or (label=='restore-fails' and len(requests)==2):
                error=5; return 0
            active=mask; return old
        api('SetThreadAffinityMask',2,set_affinity)
        def number(p):
            bit=active.bit_length()-1; group=0
            check((1<<bit)==active,label+': execution sample outside one-bit interval')
            if observations and label=='processor-number-mismatch': bit^=1
            if observations and label=='changed-processor-group': group=1
            observations.append([group,bit]); m.write(p,struct.pack('<HBB',group,bit,0))
        api('GetCurrentProcessorNumberEx',1,number)
        got=m.call('inspect_cpu',exercise); check(got==want,f'{label}: returned {got}, expected {want} (lines {m.lines})')
        identity = [line for line in m.lines if line.startswith('cpu.native_level=')]
        check(identity == ([] if exercise else ['cpu.native_level=7 native_revision=0x1234']),
              label + ': wrong identity fields or changed cores transcript')
        names = [line for line in m.lines if line.startswith('cpu.windows_name')]
        expected = 'cpu.windows_name_status=2' if label == 'inventory-firmware-unavailable' else 'cpu.windows_name=ARM  Fixture'
        check(names == ([] if exercise else [expected]), label + ': incorrect registry name report')
        tested_bits=[1<<i for i in range(n) if allowed&(1<<i)]
        if label in ('four-active','one-active','restricted-process'):
            desired=[v for b in tested_bits for v in (b,allowed)]
            check(requests==desired and active==allowed and len(observations)==2*len(tested_bits),label+': affinity lifecycle')
            coverage='no' if label=='restricted-process' else 'yes'
            check(f'cpu.scheduled_logical={len(tested_bits)} all_windows_active={coverage}' in m.lines,label+': coverage not correctly qualified')
            for b in tested_bits:
                i=b.bit_length()-1
                check(f'cpu.schedule.request={i} before=0:{i} after=0:{i} checksum=0x9c693a41 ok=1' in m.lines,
                      label+': missing matching integer-work sample')
        elif label=='pin-fails': check(requests==[1] and active==allowed and not observations,label+': failed pin behavior')
        elif label in ('restore-fails','changed-processor-group','processor-number-mismatch'):
            check(requests==[1,allowed] and len(observations)==2,label+': wrong recovery sequence')
            check(label=='restore-fails' or active==allowed,label+': did not restore after mismatch')
        else: check(not requests and not observations,label+': unexpectedly attempted to pin')
        check(not allocated,label+': unreleased heap allocation')
        if label=='inventory-firmware-unavailable': check(any(l.startswith('madt.unavailable') for l in m.lines),label)
        else: check(f'madt.gicc_count={n} enabled={n}' in m.lines,label+': MADT result missing')
        evidence[label]=dict(rc=got,affinity_requests=requests,sampled_processors=observations)
    return evidence
