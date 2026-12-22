#!/usr/bin/python3
"""Check whether the published audio catalog covers the private candidate; never sign or install."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import ZipFile

sys.dont_write_bytecode = True
from make_pair import DEST, ROOT, require
sys.path.insert(0, str(ROOT / 'windows-desktop/avwifi-package'))
from catalogs import catalog_members, pe_image, sip_hash

ARCHIVE = ROOT / 'build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip'
RELEASE_SHA = 'c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886'
LEAF_SHA = 'd01c12e2fad150e85fe6c481fa55a37ee5bab5382ad11a2fc3fa73041e65f437'
SIGNED_SHA = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
CANDIDATE_SHA = 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4'
SYS, INF, CAT = 'MochaAud.sys', 'MochaAud.inf', 'MochaAud.cat'


def digest(data):
    return sha256(data).hexdigest()


def main():
    archive = ARCHIVE.read_bytes()
    require(digest(archive) == RELEASE_SHA, 'Unexpected field release')
    with ZipFile(BytesIO(archive)) as z:
        require(digest(z.read('release.cer')) == LEAF_SHA, 'Unexpected release certificate')
        signed, inf, cat = (z.read('drivers/audio/' + n) for n in (SYS, INF, CAT))
    proposal = (DEST / 'candidate/unsigned' / SYS).read_bytes()
    require((digest(signed), digest(proposal)) == (SIGNED_SHA, CANDIDATE_SHA), 'Unexpected driver inputs')
    positive = catalog_members(cat, {INF: inf, SYS: signed}, local_names=True)
    require([s['certificate_sha256'] for s in positive['signers']] == [LEAF_SHA], 'Unexpected catalog signer')
    with pe_image(SYS, proposal) as pe:
        certdir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        require(not (certdir.Size or certdir.VirtualAddress), 'Candidate is no longer unsigned')
        candidate_sip = sip_hash(proposal, pe, 'sha256').hex()
    original_sip = positive['members'][SYS]
    require(original_sip['algorithm'] == 'sha256' and candidate_sip != original_sip['digest'],
            'Expected distinct Authenticode image digests')
    # Keep the original INF and CAT fixed; change only the SYS bytes being checked.
    try:
        catalog_members(cat, {INF: inf, SYS: proposal}, local_names=True)
    except ValueError as exc:
        if str(exc) != 'CAT does not cover final bytes: ' + SYS:
            raise
    else:
        raise ValueError('The published catalog unexpectedly covers the private driver')
    print(json.dumps(dict(catalog_sha256=digest(cat), signer_der_sha256=LEAF_SHA,
                          signed_sys_sha256=SIGNED_SHA, signed_sip_sha256=original_sip['digest'],
                          candidate_sys_sha256=CANDIDATE_SHA, candidate_sip_sha256=candidate_sip,
                          published_catalog_covers_original=True, published_catalog_covers_candidate=False,
                          guest_trust_evaluated=False), indent=2))


if __name__ == '__main__':
    main()
