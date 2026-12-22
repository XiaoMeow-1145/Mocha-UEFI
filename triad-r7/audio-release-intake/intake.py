#!/usr/bin/python3
"""Offline same-publisher review of the guarded Mocha speaker repair; no Windows load or playback."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import subprocess
import sys
import tempfile

import pefile
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD, ROOT = HERE.parent, HERE.parents[1]
sys.path.insert(0, str(TRIAD/'audio-field-proposal'))
import field
from catalog_sig import verify_catalog_signature

CAT, INF, SYS = NAMES = ('MochaAud.cat', 'MochaAud.inf', 'MochaAud.sys')
CAP = 2 << 20  # also the field launcher's hash buffer capacity
IMAGE = ROOT/'build/windows-triad-r7/ram-passive-audio-host-path-2/mocha-triad-passive-audio-host-path-2.img'
IMAGE_SHA = '79aba4c268166f93c5be8091edf71b562d126641827d1041c29a4df8a653e3ff'
WIM_SHA = '2d438ddbc45588db811ded12252c5c5f40806c37a7ed8ce62e6b422304388d48'
MENU_SHA = '8ea27c65155b4517de37223b5f7db3f7ea9b431d7b57208c0b75cc78175810b0'
LEAF = 'd01c12e2fad150e85fe6c481fa55a37ee5bab5382ad11a2fc3fa73041e65f437'
CANDIDATE_SHA = 'f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede'
CANDIDATE_SIP = '54336c2e7fd204aac7392b789307a97caf1cbc1bf7462555c977751d6ea50797'
GUARDED_SHA = 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4'
GUARDED_SIP = 'df794270d3d9977878c83640221dfa06cc41d9759fdcdb8c7d060a82c356f5cd'
GUARDED_DIR = ROOT/'build/windows-triad-r7/audio-host-proposal-1/candidate/unsigned'
PINS = {CAT:'c4062af6104a2d5475a626c6ce83bd78b415f6070c7c5f6ffe5567f802746cf9', INF:field.INF, SYS:field.SIGNED}
VERIFIER = ROOT/'.deps/windows-tools/sysroot/usr/bin/osslsigncode'


def sha(data): return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok: raise ValueError(message)


def file_sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()


def flat(folder, *, strict=True):
    # Never take an incoming certificate as a trust anchor. No archive extraction.
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        names = os.listdir(fd)
        expected = {n.casefold() for n in NAMES}
        selected = [n for n in names if n.casefold() in expected]
        require(sorted(n.casefold() for n in selected) == sorted(expected), 'expected one of each named audio member')
        require(not strict or len(names) == 3, 'return directory must contain only the three audio members')
        data = {}
        for name in NAMES:
            actual, = [n for n in selected if n.casefold() == name.casefold()]
            pre = os.stat(actual, dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISREG(pre.st_mode) and 0 < pre.st_size <= CAP, 'expected bounded regular member: '+name)
            fh = os.open(actual, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(fh, 'rb') as f:
                post = os.fstat(f.fileno()); require(os.path.samestat(pre, post), 'member changed: '+name)
                data[name] = f.read(CAP+1)
            require(len(data[name]) == post.st_size == pre.st_size, 'member size changed: '+name)
        return data
    finally: os.close(fd)


def same_link(final, original):
    """Allow only Authenticode's two header changes and a trailing certificate table."""
    signed, plain = field.pe_info(final), field.pe_info(original)
    require(plain['cert'] == (0, 0), 'reference link must be unsigned')
    if final == original: return True
    off, size = signed['cert']; n = len(original)
    if not size or n % 8 or off != n or n+size != len(final): return False
    if (signed['fields'], signed['sip']) != (plain['fields'], plain['sip']): return False
    c, t = plain['fields']; require(0 < c+4 <= t and t+8 <= n, 'unexpected PE header fields')
    return all(final[a:b] == original[a:b] for a,b in ((0,c),(c+4,t),(t+8,n)))


def menu_pins(raw, blobs):
    require(sha(raw) == MENU_SHA, 'unexpected console-v2 executable')
    rows = {}
    with pefile.PE(data=raw, fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        for name, blob in blobs.items():
            group = 11 if name == 'Trust/audio.cer' else 1
            path = ('X:/MochaTriad/'+name).replace('/', chr(92)).encode('utf-16le')+bytes(2)
            hashed = sha(blob).encode('ascii')+bytes(1)
            require(raw.count(path) == raw.count(hashed) == 1, 'unexpected pin string occurrence: '+name)
            pointers = [base+pe.get_rva_from_offset(raw.index(s)) for s in (path, hashed)]
            row = struct.pack('<III', *pointers, group)
            require(raw.count(row) == 1, 'missing compiled path/hash/group row: '+name)
            offset = raw.index(row); rva = pe.get_rva_from_offset(offset)
            require(pe.get_section_by_rva(rva).Name.rstrip(bytes(1)) == b'.rdata', 'pin outside read-only data')
            rows[name] = dict(rva=hex(rva), group=group, sha256=sha(blob))
    return rows


def baseline():
    media = runpy.run_path(str(ROOT/'windows-desktop/touch-pe/media.py'))
    require(file_sha(IMAGE) == IMAGE_SHA, 'unexpected RAM release')
    with tempfile.TemporaryDirectory(prefix='mocha-audio-readback-') as s:
        wim = Path(s)/'boot.wim'; media['copy_wim'](media['fat_volume'](IMAGE, 968704), wim)
        require(file_sha(wim) == WIM_SHA, 'unexpected boot WIM')
        read = lambda n: media['wim_file'](wim, 'MochaTriad/'+n)
        files = {n:read('Drivers/Audio/'+n) for n in NAMES}
        der, menu = read('Trust/audio.cer'), read('TRIAD.EXE')
    require({n:sha(b) for n,b in files.items()} == PINS and sha(der) == LEAF, 'unexpected field release identity')
    rows = menu_pins(menu, {'Drivers/Audio/'+n:b for n,b in files.items()} | {'Trust/audio.cer':der})
    candidate = (field.OUT/'candidate'/SYS).read_bytes(); control = (field.OUT/'control'/SYS).read_bytes()
    require((sha(candidate), field.pe_info(candidate)['sip'], sha(control)) == (CANDIDATE_SHA,CANDIDATE_SIP,field.LINKED), 'unexpected reference links')
    require(same_link(files[SYS], control) and not same_link(files[SYS], candidate), 'field link control failed')
    return files, der, rows, control, candidate


def guarded_reference():
    raw = (GUARDED_DIR/SYS).read_bytes()
    info = field.pe_info(raw)
    require((sha(raw), info['sip'], info['cert']) == (GUARDED_SHA, GUARDED_SIP, (0, 0)), 'unexpected guarded reference')
    require(file_sha(GUARDED_DIR/INF) == field.INF, 'guarded reference INF differs from field INF')
    return raw


def anchor_verify(files, der):
    """Host check against the field leaf only, not Windows CI or revocation policy."""
    require(sha(der) == LEAF, 'anchor does not match field DER')
    cert = x509.load_der_x509_certificate(der)
    results = {}
    with tempfile.TemporaryDirectory(prefix='mocha-audio-public-verify-') as s:
        d = Path(s); pem = d/'field.pem'; pem.write_bytes(cert.public_bytes(Encoding.PEM))
        cat, image = d/'public.cat', d/'public.sys'
        cat.write_bytes(files[CAT]); image.write_bytes(files[SYS])  # no INF; no package or installation entry
        base = [str(VERIFIER),'verify','-ignore-cdp','-CAfile',str(pem),'-require-leaf-hash','SHA256:'+LEAF]
        for name, args in [('catalog',['-in',cat]),('embedded_sys',['-in',image]),('catalog_for_sys',['-catalog',cat,'-in',image])]:
            p = subprocess.run(base+args, capture_output=True, timeout=20)
            results[name] = p.returncode == 0
    return results


def review(files, der, control, candidate):
    require(set(files) == set(NAMES) and all(0 < len(b) <= CAP for b in files.values()), 'invalid audio triplet')
    hashes = {n:sha(files[n]) for n in NAMES}
    meta = field.pe_info(files[SYS])
    sig = verify_catalog_signature(files[CAT])
    require(sig['status'] == 'verified', 'catalog primary signature: '+sig['status']+': '+str(sig['reason']))
    certs = [s['certificate_sha256'] for s in sig['verified_signers']]
    try:
        members = field.ctl.catalog_members(files[CAT], {n:files[n] for n in (INF,SYS)}, local_names=True)['members']
        named = field.named_audio_members(files[CAT]); require(set(named) == {INF,SYS}, 'not exactly the expected named members')
        require(named == {n:r['digest'] for n,r in members.items()}, 'named CTL entries disagree')
        covered, coverage_error = True, None
    except ValueError as e: covered, coverage_error = False, str(e)
    leaf_ok = certs == [LEAF]
    unchanged_inf = hashes[INF] == field.INF
    reference = sha(candidate)
    require(reference in (CANDIDATE_SHA, GUARDED_SHA), 'not a reviewed repair reference')
    is_guarded = reference == GUARDED_SHA
    fixed = same_link(files[SYS], candidate)
    embedded = bool(meta['cert'][1])
    # The PINNED anchor, never a package-supplied leaf, for the stricter same-publisher return profile.
    anchor = anchor_verify(files, der) if leaf_ok and covered and embedded else None
    eligible = bool(is_guarded and fixed and unchanged_inf and covered and leaf_ok and embedded and anchor and all(anchor.values()))
    inf_lines = files[INF].decode('utf-16').splitlines() if files[INF].startswith(b'\xff\xfe') else []
    versions = [s.split('=',1)[1] for s in inf_lines if s.startswith('DriverVer=')]
    return dict(reference_profile='guarded-discovery' if is_guarded else 'discovery-only-diagnostic',
                reference_sys_sha256=reference, files=hashes, sip_sha256=meta['sip'], driver_ver=versions[0] if len(versions)==1 else None,
                arm_15035_board_model_lines=('[Mocha.NTarm.10.0...15035]' in inf_lines and ('%Device%=Render,'+field.HWID) in inf_lines),
                catalog_primary_signature_verified=True, catalog_ctl_content_sha256=sig['ctl_content_sha256'],
                catalog_signer_sha256=certs,
                catalog_covers_exact_named_pair=covered, coverage_error=coverage_error,
                same_audio_leaf_as_console=leaf_ok, same_inf_as_field=unchanged_inf, has_embedded_signature_table=embedded,
                field_anchor_offline_verification=anchor, exact_field_link=same_link(files[SYS],control), exact_repaired_link=fixed,
                field_menu_file_hashes_match={n:(hashes[n]==PINS[n]) for n in NAMES},
                eligible_for_separate_ram_review=eligible, guest_code_integrity_evaluated=False)


def main():
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('directory', type=Path, help='only three final signed audio members')
    args = p.parse_args()
    try:
        _, der, _, control, _ = baseline()
        result = review(flat(args.directory), der, control, guarded_reference())
    except (ValueError, OSError, IndexError, KeyError, AttributeError, pefile.PEFormatError,
            subprocess.SubprocessError, struct.error) as e:
        print(json.dumps(dict(status='no clearance',reason=str(e),guest_code_integrity_evaluated=False), indent=2)); return 2
    print(json.dumps(result, indent=2)); return 0 if result['eligible_for_separate_ram_review'] else 2

if __name__ == '__main__': sys.exit(main())
