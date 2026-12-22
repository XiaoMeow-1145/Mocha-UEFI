"""Host-only structural replay of the candidate table writer; no target execution."""
import re
import struct
import subprocess
import sys

from build import EXPECTED, PINS, TRIAD, body, fw, require, run, sha
from board_namespace import IASL

sys.path.insert(0, str(TRIAD))
import host_gates as host
from checks import AUDIO_MEM, resources


# No simulated APs. Host-native code only formats tables in one bounded buffer.
MAIN = '''
static int emit(const void *p) {
    const struct acpi_table_header *h = p;
    return h->length <= 4096 && fwrite(p, 1, h->length, stdout) == h->length;
}
int main(void) {
    static struct winacpi_tables t;
    struct winacpi_resources r = { .mpidr = 0, .gicd = 0x50041000, .gicc = 0x50042000,
        .pmu_gsiv = 176, .timer_gsiv = {29,30,27,26}, .timer_flags = {2,2,2,2} };
    _Static_assert(sizeof(t) <= EFI_PAGE_SIZE && sizeof(struct acpi_table_header) == 36 &&
        sizeof(t.madt.gicc) == 76 && sizeof(t.madt) == 144, "unexpected fixed topology");
    origin = (uintptr_t)&t;
    winacpi_fill(&t, &r, 0x80800000);
    if (t.rsdp.rsdt_address != nomap_to_sysmem(&t.rsdt) || t.rsdp.xsdt_address != nomap_to_sysmem(&t.xsdt) ||
        t.rsdp.length != 36 || table_compute_checksum(&t.rsdp,20) || table_compute_checksum(&t.rsdp,36) ||
        t.rsdt.header.length != 52 || t.xsdt.header.length != 68 || t.fadt.dsdt != nomap_to_sysmem(&t.dsdt) ||
        t.fadt.x_dsdt != t.fadt.dsdt || t.fadt.flags != ACPI_FADT_HW_REDUCED_ACPI) return 2;
    const void *entries[] = { &t.fadt, &t.madt, &t.gtdt, t.gpu_table };
    for (unsigned i=0; i<4; ++i) if (t.rsdt.entry[i] != nomap_to_sysmem(entries[i]) ||
        t.xsdt.entry[i] != t.rsdt.entry[i]) return 3;
    return !(emit(&t.dsdt) && emit(&t.madt) && emit(&t.gtdt) && emit(t.gpu_table) &&
             emit(&t.fadt) && emit(&t.rsdt) && emit(&t.xsdt));
}
'''


def native_tables(work, text):
    require(sys.byteorder == 'little', 'Native table fixture needs little endian')
    hdr = (fw.SOURCE/'include/acpi/acpi_table.h').read_text()
    pp = (fw.SOURCE/'arch/arm/include/asm/acpi_table.h').read_text()
    parts = [host.ENV.replace('#define CONFIG_MOCHA_R7 1','')]
    for d in ('RSDP_SIG','OEM_ID','ACPI_RSDP_REV_ACPI_2_0','ACPI_FADT_HW_REDUCED_ACPI','ACPI_FADT_REV_ACPI_5_0','ACPI_MADT_REV_ACPI_5_0'):
        parts.append(host.match(hdr,r'^#define '+d+r'[ \t]+[^\n]+'))
    parts.append(host.match(pp,r'^#define ACPI_PP_VERSION[ \t]+[^\n]+'))
    for name in ('acpi_rsdp','acpi_table_header','acpi_gen_regaddr','acpi_fadt','acpi_madt','acpi_madt_gicc','acpi_madt_gicd','acpi_gtdt'):
        parts.append(host.record(hdr,name))
    for name in ('acpi_pm_profile','acpi_apic_types'):
        parts.append(host.match(hdr,r'^enum '+name+r' \{.*?^\};'))
    parts.extend([host.match(hdr,r'^enum \{\n\s*ACPI_MADTF_ENABLED.*?^\};'),
        text[text.index('#define GICC_V51_SIZE'):text.index('#define GTDT_VIRTUAL_TIMER')]])
    for name in ('cpu_aml','gpu_ssdt'):
        parts.append(host.match(text,r'^static const u8 '+name+r'\[\] = \{.*?^\};'))
    parts.extend([host.record(text,'winacpi_tables'),host.record(text,'winacpi_resources'),
        host.match((fw.SOURCE/'lib/tables_csum.c').read_text(),r'^u8 table_compute_checksum\(.*?^\}'),
        'static uintptr_t origin;\n#define nomap_to_sysmem(p) (0x84000000u + (u32)((uintptr_t)(p)-origin))',
        host.function(text,'winacpi_header'),host.function(text,'winacpi_fill'),MAIN])
    exe = host.native(work,'native-passive-fill','\n'.join(parts))
    blob = subprocess.check_output([exe],timeout=3)
    result = {}
    for name in ('DSDT','APIC','GTDT','SSDT','FACP','RSDT','XSDT'):
        n = int.from_bytes(blob[4:8],'little')
        require(36 <= n <= len(blob) and blob[:4] == name.encode('ascii') and sum(blob[:n])%256==0,'Invalid native table '+name)
        result[name],blob = blob[:n],blob[n:]
    require(not blob,'Unexpected trailing native table')
    return result


def decode(work, table, name):
    prefix = work/('passive-decode-'+name)
    run([IASL,'-d','-p',prefix,table])
    return re.sub(r'//[^\n]*|/\*.*?\*/','',prefix.with_suffix('.dsl').read_text(),flags=re.S)


def check_tables(work, out):
    tables = native_tables(work,(out/'passive-acpi.c').read_text())
    file, gpu = out/'dsdt-1cpu.aml',out/'gpu.aml'
    file.write_bytes(tables['DSDT']); gpu.write_bytes(tables['SSDT'])
    require(sha(file)==PINS[EXPECTED/file.name] and file.read_bytes()==(EXPECTED/file.name).read_bytes() and
        sha(gpu)==PINS[EXPECTED/gpu.name] and gpu.read_bytes()==(EXPECTED/gpu.name).read_bytes(),'Compiled publisher table identity mismatch')
    dsl = decode(work,file,'dsdt'); g = decode(work,gpu,'gpu')
    names = re.findall(r'\bDevice\s*\((\w+)\)',dsl)
    require(names==['CPU0','SDC3','MTCH','AUD0'] and dsl.count('"ACPI0007"')==1 and
        'Name (_HID, "MCHA0001")' in dsl and 'Name (XCID, 0x400DD041)' in dsl,'Wrong RAM namespace')
    for name in ('CPU0','AUD0','MTCH'):
        part = dsl.split('Device ('+name+')',1)[1].split('Device (',1)[0]
        require('Name (_UID, Zero)' in part,'Nonzero UID for '+name)
        if name!='CPU0': require('Name (_STA, 0x0F)' in part,'Unexpected status for '+name)
    audio = resources(dsl,'AUD0',AUDIO_MEM,136,'MOCH0002')
    sd = resources(dsl,'SDC3',[(0x700b0400,0x200)],51,'MOCH0003')
    aud = dsl.split('Device (AUD0)',1)[1]
    require('Name (_CCA, Zero)' in aud and not re.search(r'\b(?:OperationRegion|Method|Store)\s*\(',aud+'\n'+g),'Active audio/GPU AML')
    require(re.findall(r'\bDevice\s*\((\w+)\)',g)==['G20A'] and all(s in g for s in ('Name (_HID, "MOCH0016")','Name (_UID, Zero)','Name (_STA, 0x0F)')),'GPU PnP identity changed')
    regs = [(int(a,16),int(b,16)) for a,b in re.findall(r'Memory32Fixed\s*\(ReadWrite,\s*(0x[\da-f]+),\s*(0x[\da-f]+)',g,re.I)]
    irqs = [int(x,16) for x in re.findall(r'Interrupt\s*\(ResourceConsumer,\s*Level,\s*ActiveHigh,\s*Exclusive[^)]*\)\s*\{\s*(0x[\da-f]+)',g,re.I)]
    require(regs==[(0x57000000,0x1000000),(0x58000000,0x1000000)] and irqs==[189,190],'GPU descriptors changed')
    m=tables['APIC']; require(len(m)==144 and m[44:46]==bytes([11,76]) and struct.unpack_from('<5IQQ',m,48)==(0,0,1,1,176,0x80800000,0x50042000) and
        struct.unpack_from('<Q',m,112)[0]==0 and m[120:122]==bytes([12,24]) and struct.unpack_from('<Q',m,128)[0]==0x50041000 and m[140]==2,'Wrong GICC/GICD topology')
    return dict(host_fixture='Unmodified fill/header definitions extracted from the exact candidate C, production packed records and checksum; native host only. GIC, PMU and addresses here are synthetic.',
        checksummed={k:dict(bytes=len(v),sha256=fw.digest(v)) for k,v in tables.items()},devices=names,gicc_count=1,gicd_count=1,
        gicc=dict(interface=0,uid=0,mpidr=0,enabled=1,parking_version=1,fixture_pmu_gsi=176),
        roots=['FACP','APIC','GTDT','SSDT'],roots_and_rsdp_checksums_valid=True,physical_sd=sd,speaker=audio,
        gpu=dict(device='G20A',hid='MOCH0016',uid=0,sta=15,mmio=[[hex(a),hex(b)] for a,b in regs],gsi=irqs,driver_bound=None,hardware_executed=None))
