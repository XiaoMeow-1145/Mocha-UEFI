"""Read only the stock OS member of the pinned OEM ZIP through the configured HTTPS proxy."""
import hashlib
import ssl
import struct
import urllib.request as http
import zlib

URL = 'https://cdnorg.d.miui.com/V9.2.4.0.KXFCNEK/miui_MIPAD_V9.2.4.0.KXFCNEK_97354839c6_4.4.zip'
HOST = 'cdnorg.d.miui.com'
TOTAL = 399040856
EOCD_OFFSET = 399039096
DIRECTORY_HASH = 'd4d895f4c9faef787eca1f2f42233ab1db85f83ac8651c444575c9ef51f74e8b'
NAME = b'boot.img'
CHUNK = 1 << 20


class NoRedirect(http.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check(condition, message):
    if not condition:
        raise ValueError(message)


def boot_entry(directory):
    fmt = struct.Struct('<4s6H3I5H2I')
    pos = 0
    entries = 0
    matches = []
    while pos < len(directory):
        fields = fmt.unpack_from(directory, pos)
        check(fields[0] == b'PK\x01\x02', 'invalid central directory header')
        name_len, extra_len, comment_len = fields[10:13]
        name = pos + fmt.size
        next_pos = name + name_len + extra_len + comment_len
        check(next_pos <= len(directory), 'central directory bounds')
        if directory[name:name+name_len] == NAME:
            check(fields[13] == 0, 'multi-disk boot entry')
            matches.append((fields[3], fields[4], *fields[7:10], fields[16]))
        pos = next_pos
        entries += 1
    check(entries == 1979 and len(matches) == 1, 'expected one root boot.img in pinned directory')
    return matches[0]


def fetch_boot(target):
    check(http.getproxies().get('https') and not http.proxy_bypass(HOST), 'configured HTTPS proxy required for this host')
    opener = http.build_opener(NoRedirect, http.HTTPSHandler(context=ssl.create_default_context()))
    ranges = []

    def part(start, size):
        end = start + size - 1
        check(0 < size <= CHUNK and 0 <= start <= end < TOTAL, 'invalid requested range')
        req = http.Request(URL, headers={'Range': f'bytes={start}-{end}', 'Accept-Encoding': 'identity'})
        with opener.open(req, timeout=30) as resp:
            check(resp.url == URL and resp.status == 206, 'expected 206 on the named OEM URL')
            check(resp.headers.get('Content-Range') == f'bytes {start}-{end}/{TOTAL}', 'wrong Content-Range')
            check(resp.headers.get('Content-Encoding', 'identity') == 'identity', 'unexpected HTTP encoding')
            check(resp.headers.get('Content-Length') == str(size), 'wrong HTTP Content-Length')
            data = resp.read(size + 1)
            check(len(data) == size, 'short or excessive range body')
        ranges.append([start, end])
        return data

    eocd = struct.unpack('<4s4H2IH', part(EOCD_OFFSET, 22))
    sig, disk, central_disk, per_disk, entries, central_len, central_at, comment_len = eocd
    check((sig, disk, central_disk, per_disk, entries) == (b'PK\x05\x06', 0, 0, 1979, 1979), 'unexpected ZIP EOCD')
    check((central_len, central_at) == (165288, 398873808) and central_at + central_len == EOCD_OFFSET, 'wrong directory extent')
    check(EOCD_OFFSET + 22 + comment_len == TOTAL, 'wrong ZIP envelope length')
    central = part(central_at, central_len)
    check(hashlib.sha256(central).hexdigest() == DIRECTORY_HASH, 'central directory digest mismatch')
    flag, codec, crc, packed_len, plain_len, local = boot_entry(central)
    check((flag, codec, packed_len, local) == (8, 8, 8807893, 1109510), 'boot entry differs from pinned directory measurement')
    check(plain_len == target['bytes'] and f'{crc:08x}' == target['crc32'], 'boot entry differs from prior receipt')
    lhdr = struct.unpack('<4s5H3I2H', part(local, 30))
    check((lhdr[0], lhdr[2], lhdr[3]) == (b'PK\x03\x04', flag, codec), 'local ZIP method or flags differ')
    check(all(v in (0, expected) for v, expected in zip(lhdr[6:9], (crc, packed_len, plain_len))), 'local ZIP sizes or CRC differ')
    check(lhdr[9] == len(NAME) and part(local+30, len(NAME)) == NAME, 'local ZIP member name differs')
    data_at = local + 30 + len(NAME) + lhdr[10]
    check(data_at + packed_len <= central_at, 'boot payload outside local ZIP data')
    packed = bytearray()
    for offset in range(0, packed_len, CHUNK):
        packed.extend(part(data_at + offset, min(CHUNK, packed_len - offset)))
    inflater = zlib.decompressobj(-15)
    boot = inflater.decompress(packed, plain_len + 1)
    check(inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail and len(boot) == plain_len,
          'incomplete or excessive boot ZIP stream')
    return boot, {'url': URL, 'archive_bytes': TOTAL, 'entries': entries, 'central_directory_sha256': DIRECTORY_HASH,
                  'local_header_offset': local, 'compressed_offset': data_at, 'compressed_bytes': packed_len,
                  'compressed_sha256': hashlib.sha256(packed).hexdigest(), 'compression': 'ZIP DEFLATE',
                  'ranges_inclusive': ranges, 'response_body_bytes': sum(end-start+1 for start,end in ranges)}
