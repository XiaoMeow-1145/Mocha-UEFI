#!/usr/bin/python3 -B
"""Host-only, same-publisher return check for the fault-latching Mocha speaker link."""
import argparse
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
HISTORY = HERE.parent / 'audio-release-intake'
LATCH = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'
GUARD = 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4'
COMPARISON = 'e5da48db27900192d4c41fc7848032eb10e4693b9e2105a65a95e250cdbe081b'
LIFECYCLE = '9043b1ca908aac7a73fbe7bae5f5773d9733df01f6a9fb84ed041a21425cb3aa'


def _pinned(path, expected):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Unexpected reference: ' + str(path))
    return raw


_pinned(HISTORY / 'intake.py', '40670bb1d2cdfc72b2b42e6168f587f91e04bd06cbe61656f478178827c5e2d9')
_pinned(HISTORY / 'catalog_sig.py', '18097aedfdd6acaf8004e400000eb6312431034b2ce737f4451df3e2281b4119')
sys.path.insert(0, str(HISTORY))
import intake as history


@lru_cache(maxsize=1)
def _references():
    comparison = json.loads(_pinned(HERE / 'comparison.json', COMPARISON))['links']
    lifecycle = json.loads(_pinned(HERE / 'lifecycle.json', LIFECYCLE))['arms']
    for h, a, b in [(LATCH, comparison['fixed'], lifecycle['candidate']),
                    (GUARD, comparison['prior'], lifecycle['baseline'])]:
        history.require(a['sys_sha256'] == h == b['sys_sha256'] and a['map_sha256'] == b['map_sha256'],
                        'Replay references disagree')
    source = history.ROOT / 'build/windows-triad-r7/audio-buffer-latch-1/unsigned' / history.SYS
    latch = _pinned(source, LATCH)
    guard = history.guarded_reference()
    history.require(history.sha(guard) == GUARD and history.field.pe_info(latch)['cert'] == (0, 0),
                    'Unexpected unsigned comparison programs')
    _, anchor, _, control, _ = history.baseline()
    return anchor, control, guard, latch


def review(files):
    """Evaluate final bytes only. Callers cannot pick a repair or supply an anchor."""
    history.require(isinstance(files, dict) and set(files) == set(history.NAMES), 'invalid audio triplet')
    files = {n: files[n] for n in history.NAMES}
    history.require(all(isinstance(x, bytes) and 0 < len(x) <= history.CAP for x in files.values()),
                    'invalid audio member')
    anchor, control, guard, latch = _references()
    # Reuse the verified catalog, member and signer checks. Its old promotion decision is not evidence.
    old = history.review(files, anchor, control, guard)
    anchor_checks = old['field_anchor_offline_verification']
    exact = history.same_link(files[history.SYS], latch)
    retired = old['exact_repaired_link']
    gates = {'matches_latch_repair': exact, 'not_retired_guard': not retired,
             'field_inf': old['same_inf_as_field'], 'target_arm_model': old['arm_15035_board_model_lines'],
             'verified_catalog': old['catalog_primary_signature_verified'], 'field_leaf': old['same_audio_leaf_as_console'],
             'named_inf_and_sys': old['catalog_covers_exact_named_pair'], 'embedded_sys': old['has_embedded_signature_table'],
             'public_anchor_checks': anchor_checks == {'catalog': True, 'embedded_sys': True, 'catalog_for_sys': True}}
    result = {k: old[k] for k in ('files', 'sip_sha256', 'driver_ver', 'exact_field_link', 'same_inf_as_field',
                                  'arm_15035_board_model_lines', 'catalog_primary_signature_verified',
                                  'catalog_ctl_content_sha256', 'catalog_signer_sha256', 'same_audio_leaf_as_console',
                                  'catalog_covers_exact_named_pair', 'coverage_error', 'has_embedded_signature_table',
                                  'field_anchor_offline_verification', 'field_menu_file_hashes_match')}
    failed = [k for k, value in gates.items() if value is not True]
    return dict(result, reference_profile='speaker-buffer-fault-latch', reference_sys_sha256=LATCH,
                exact_latch_link=exact, exact_retired_guard_link=retired, failed_checks=failed,
                preflight_ok=not failed, guest_code_integrity_evaluated=False, ready_for_device=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='flat directory containing only the final public CAT, INF and SYS')
    args = parser.parse_args()
    try:
        result = review(history.flat(args.directory))
    except (ValueError, OSError, KeyError, IndexError, AttributeError, struct.error,
            history.pefile.PEFormatError, subprocess.SubprocessError) as exc:
        result = dict(preflight_ok=False, reason=str(exc), guest_code_integrity_evaluated=False, ready_for_device=False)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['preflight_ok'] else 2


if __name__ == '__main__':
    sys.exit(main())
