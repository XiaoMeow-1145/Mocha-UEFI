"""Read the frozen pre-EFI controller tag path. Does not execute firmware or touch a device."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess

TRI = Path(__file__).resolve().parent.parent
ROOT = TRI.parent
CLAIMS = '8c3910afadc8ece9a5c2c9198e2e3af6176fa2ae5fe76c9a45c3abdc0621401b'
PACKED = '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891'
FDTGET = '02067b9a02fa8408bacc412e0185c75623e6d63e6b000f106a3bc9adecd1cc81'


def need(check, message):
    if not check:
        raise ValueError(message)


def pinned(path, digest):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == digest, 'changed field input: '+str(path))
    return raw


def measure(workdir):
    f = json.loads(pinned(TRI/'gpu-controller-claims/receipt.json', CLAIMS))['field']
    helper = TRI/'cpu-mp-field/replay.py'
    pinned(helper, PACKED)
    image = ROOT/f['image_path']
    p = runpy.run_path(str(helper))['Packed'](image,image.parent/'firmware.nm')
    need((p.digest,p.map_hash) == (f['image_sha256'],f['map_sha256']), 'wrong RAM image or symbols')
    pos = 2048+p.end-p.base
    with image.open('rb') as src:
        src.seek(pos); head = src.read(8); magic, length = struct.unpack('>II',head)
        need(pos == f['dtb_file_offset'] and (magic,length) == (0xd00dfeed,28861), 'wrong packed DT')
        tree = head+src.read(length-8)
    need(sha256(tree).hexdigest() == f['dtb_sha256'], 'wrong DT identity')
    dt = workdir/'firmware-alias.dtb'; dt.write_bytes(tree)
    tool = ROOT/'.deps/sysroot/usr/bin/fdtget'; pinned(tool,FDTGET)
    def prop(node, key, ty):
        return subprocess.check_output([tool,'-t',ty,dt,node,key],text=True).strip()
    node = prop('/aliases','i2c0','s')
    need(node == '/i2c@7000d000' and [int(x,16) for x in prop(node,'reg','x').split()] == [0x7000d000,256],
         'pre-EFI alias does not select I2C5')

    fragments = []
    def expect(sym, offset, encoded):
        a = p.sym(sym)+offset
        data = bytes.fromhex(encoded)
        need(p.base <= a <= p.lo-len(data) and p.head[a-p.base:a-p.base+len(data)] == data,
             'review changed A32 fragment: '+sym+'+'+hex(offset))
        fragments.append({'symbol':sym,'site':hex(a),'bytes_le':data.hex()})
    branches = []
    def call(sym, offset, callee):
        addr = p.sym(sym)+offset; word, = struct.unpack_from('<I',p.head,addr-p.base)
        disp = (word & 0x7fffff)-(word & 0x800000)
        need(word >> 24 == 0xeb and addr+8+4*disp == p.sym(callee), 'wrong field call: '+sym+' -> '+callee)
        branches.append({'site':hex(addr),'caller':sym,'callee':callee})

    # Board asks for (seq=0, addr=0x58, offset_len=1); find compares seq with udevice+0x48.
    expect('pin_mux_mmc',4,'0120a0e3 5810a0e3 0000a0e3 04308de2')
    call('pin_mux_mmc',20,'i2c_get_chip_for_busnum')
    expect('i2c_get_chip_for_busnum',12,'0010a0e1 04208de2 3700a0e3 0360a0e1')
    call('i2c_get_chip_for_busnum',28,'uclass_get_device_by_seq')
    call('uclass_get_device_by_seq',20,'uclass_find_device_by_seq')
    expect('uclass_find_device_by_seq',0x20,'0140a0e1')
    expect('uclass_find_device_by_seq',0x50,'481093e5 040051e1 00308505 edffff0a')
    # Probe copies that same field to the start of private storage.
    probe, xfer, send = 'tegra_i2c_probe','tegra_i2c_xfer','send_recv_packets.constprop.0'
    expect(probe,4,'0060a0e1'); call(probe,8,'dev_get_priv')
    expect('dev_get_priv',0,'000050e3 1c009015 1eff2fe1')
    expect(probe,12,'483096e5 0050a0e1 003080e5')
    call(xfer,0x10,'dev_get_priv'); expect(xfer,0x18,'0060a0e1')
    expect(xfer,0x78,'0600a0e1 04108de2 14808de5'); call(xfer,0x84,send)
    # The linked sender ORs private->id << 12 into a PC-relative first-header constant.
    expect(send,0x28,'000090e5 b4319fe5 042002e2 003683e1 5ff07ff5 400095e5 003080e5')
    load = p.sym(send)+0x2c
    literal, = struct.unpack_from('<I',p.head,load+8+0x1b4-p.base)
    need(literal == 0x10010, 'unexpected first packet-header literal')
    # Unlike the queued Linux path, pre-EFI xfer also ORs bit 0 into the read address.
    expect(xfer,0x1c,'fe7100e3'); expect(xfer,0x5c,'833007e0 0d00000a 013083e3 08308de5')
    expect(send,0x58,'090091e8 010010e3 02378303 000052e3 01388313')
    return {'image_sha256':p.digest,'map_sha256':p.map_hash,'dtb_sha256':f['dtb_sha256'],
            'alias':'i2c0','node':node,'requested_sequence':0,'conditional_firmware_tag':0,'header_base':literal,
            'seq_offset':0x48,'bus_id_offset':0,'tag_shift':12,'read_address_bit0':1,
            'direct_calls':branches,'checked_fragments':fragments,'executed':False,'actual_fifo_words_observed':False,
            'windows_tag_established':False}
