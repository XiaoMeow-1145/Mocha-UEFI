"""Join the current CPU/SD DSDT and the firmware-owned touch namespace."""
import hashlib
import re
import struct

from build_sd_diagnostic import BOARD_DSDT_SHA, ROOT, require, run

IASL = ROOT / '.deps/acpica/usr/bin/iasl'
TOUCH_ASL = ROOT / 'touch-efi/overlay/mocha_touch_source.asl'


def body(aml, signature):
    require(aml[:4] == signature and struct.unpack_from('<I', aml, 4)[0] == len(aml)
            and sum(aml) % 256 == 0, 'Invalid AML header or checksum')
    return aml[36:]


def join(work, baseline, mode, touch, *, publisher=None):
    """The real installer copies cpu_aml into its DSDT and computes a fresh header."""
    require(hashlib.sha256(baseline).hexdigest() == BOARD_DSDT_SHA, 'SD DSDT baseline changed')
    original_body = body(baseline, b'DSDT')
    joined = original_body
    if mode == 'winpe':
        # This is the sole board AML difference in the tested 0.2.0.10 image.
        require(joined.count(b'_CID') == 1, 'Ambiguous SDC3 _CID')
        joined = joined.replace(b'_CID', b'XCID')
    if touch:
        run([IASL, '-we', '-p', work / 'touch-scope', TOUCH_ASL])
        scope = body((work / 'touch-scope.aml').read_bytes(), b'SSDT')
        require(scope.startswith(b'\x10') and scope.count(b'MCHA0001') == 1, 'Wrong touch AML scope')
        # Both objects carry their own Scope (\_SB). No table header or length
        # from the SSDT is inserted inside the board's original scope.
        joined += scope
    header = bytearray(baseline[:36])
    struct.pack_into('<I', header, 4, 36 + len(joined))
    header[9] = 0
    header[9] = -(sum(header) + sum(joined)) & 255
    table = bytes(header) + joined
    body(table, b'DSDT')
    (work / 'SDC3.aml').write_bytes(table)
    run([IASL, '-d', '-p', work / 'namespace', work / 'SDC3.aml'])
    dsl = (work / 'namespace.dsl').read_text()
    require(re.findall(r'\bDevice\s*\((\w+)\)', dsl) == ['CPU0','SDC3'] + (['MTCH'] if touch else []),
            'Unexpected devices in joined DSDT')
    cid = 'Name (XCID, 0x400DD041)' if mode == 'winpe' else 'Name (_CID, EisaId ("PNP0D40")'
    require(cid in dsl, 'Incorrect SD compatible ID policy')
    if touch:
        require('Name (_HID, "MCHA0001")' in dsl and dsl.count('Name (_STA, 0x0F)') == 2,
                'Persistent MTCH or SDC3 status missing')
    def declaration(code):
        return 'static const u8 cpu_aml[] = {\n' + ','.join(hex(b) for b in code) + '\n};'
    if publisher is None:
        c = (work / 'acpi.c').read_text()
        require(c.count(declaration(original_body)) == 1, 'Generated board source does not match DSDT')
        c = c.replace(declaration(original_body), declaration(joined))
    else:
        # A cached R6 publisher would silently discard changes to the R7 firmware.
        c = publisher.read_text()
        array = r'^static const u8 cpu_aml\[\] = \{\n[^{}]*\n\};$'
        c, n = re.subn(array, lambda _: declaration(joined), c, flags=re.MULTILINE)
        require(n == 1, 'Expected one cpu_aml initializer in the current publisher')
        oem = 'memcpy(header->oem_table_id, "MOCHAWPE", sizeof(header->oem_table_id));'
        require(c.count(oem) == 1, 'Board OEM table ID overlay differs from the publisher')
        c = c.replace(oem, oem.replace('MOCHAWPE', 'MOCHASD3'))
    (work / 'board-namespace.c').write_text(c)
    return table
