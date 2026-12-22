#!/usr/bin/python3
"""Compare pristine endpoint hives in the published RAM image with the field transcription."""
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
from check_versions import IMAGE_SHA, b, field_wim, media, r, require

AUDIO = r'Microsoft\Windows\CurrentVersion\MMDevices\Audio'
PHOTO = Path(__file__).resolve().parent.parent / '2026-12-03-passive-audio-presence.json'
PHOTO_RECORD_SHA = 'a8facf9a579288199fe34521a1eeb56a89f3030bc468b246b3e775e4df370539'


def open_hive(work, wim, names, proof, name):
    key = 'Windows/System32/config/' + name
    blob = media.ref.file_in(wim, names, key)
    digest = b['digest'](blob)
    require(digest == proof['wim_delta']['protected_os_sha256'][key], 'Wrong hive: ' + name)
    a, z = struct.unpack_from('<II', blob, 4)
    require(blob[:4] == b'regf' and a == z, 'Not a clean base hive: ' + name)
    path = work / name
    path.write_bytes(blob)
    return media.hivex_module().Hivex(str(path), write=False), digest


def children(hive, path):
    node = media.hive_node(hive, path)
    require(bool(node), 'Missing positive control: ' + path)
    return sorted(hive.node_name(child) for child in hive.node_children(node))


def main():
    with field_wim() as (work, wim, names, proof):
        sw, sw_hash = open_hive(work, wim, names, proof, 'SOFTWARE')
        sy, sy_hash = open_hive(work, wim, names, proof, 'SYSTEM')
        build = media.hive_value(sw, r'Microsoft\Windows NT\CurrentVersion', 'CurrentBuildNumber')
        require(build == '15035', 'Wrong SOFTWARE build')
        audio_children = children(sw, AUDIO)
        require(audio_children == ['RemoteCapture', 'RemoteRender'], 'Unexpected local or missing remote audio branch')
        require(not media.hive_node(sw, AUDIO + r'\Render'), 'Local Render is pre-populated')
        select = {s: media.hive_value(sy, 'Select', s) for s in ('Current', 'Default', 'LastKnownGood')}
        require(set(select.values()) == {1}, 'Unexpected active control sets')
        cs = 'ControlSet%03d' % select['Current']
        enum_children = children(sy, cs + r'\Enum')
        require(enum_children == ['ROOT'], 'Unexpected pre-populated Enum tree')
        for key in (r'Enum\SWD\MMDEVAPI', r'Enum\ACPI\MOCH0002',
                    r'Control\DeviceClasses\{e6327cad-dcec-4949-ae8a-991e976a79d2}'):
            require(not media.hive_node(sy, cs + '\\' + key), 'Pre-populated device path: ' + key)
        for service in ('Audiosrv', 'AudioEndpointBuilder'):
            require(bool(media.hive_node(sy, cs + '\\Services\\' + service)), 'Missing service: ' + service)
        del sw, sy
    require(not work.exists(), 'Temporary image extraction retained')

    recorded = r.pinned_json(PHOTO, PHOTO_RECORD_SHA)
    p, diag = recorded['presence'], recorded['preflight_snapshot']
    require(recorded['image']['host_sha256'] == IMAGE_SHA and p['target']['instance'] == r'ACPI\MOCH0002\0' and
            p['render_row']['owner'] == 'board' and p['render_row']['basis'] == 'TOPOLOGY' and
            p['system_render']['total'] == p['system_render']['not_present'] == 1 and p['system_render']['active'] == 0,
            'Unexpected field image reference, owner or counts')
    require(p['get_state'] == p['raw_state']['value'] == '0x00000004' and p['raw_state']['type'] == 'DWORD' and
            p['native_exit'] == 20 and diag['check']['step'] == 'NO_ACTIVE' and diag['playback_reached'] is False,
            'Unexpected field state or playback result')
    print(json.dumps(dict(image_sha256=IMAGE_SHA, wim_sha256=proof['wim_sha256'], index=proof['index']['index'],
                          software_sha256=sw_hash, system_sha256=sy_hash, mmdevices_audio_children=audio_children,
                          local_render_key=False, enum_children=enum_children, control_sets=select,
                          field_record_sha256=PHOTO_RECORD_SHA, observed_board_raw_dword=p['raw_state']['value'],
                          observed_public_state=p['get_state'], playback_reached=False, writer_identified=False,
                          guest_image_digest_observed=False), sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
