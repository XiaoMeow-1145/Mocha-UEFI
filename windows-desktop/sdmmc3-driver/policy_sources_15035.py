#!/usr/bin/env python3
"""Compare actual REG_BINARY rows in three hash-pinned host INFs. Read only."""
import hashlib
import json

from package_review import CANDIDATE, INF, ROOT, V2_INF_SHA256, require

SOURCES = {
    '15035 inbox sdbus.inf': (ROOT / 'build/qemu-winre80.lWcTJjJ6/wp15035-woev7gcd/sdbus.inf',
                             'SDBUSServiceReg', '58179b7cc1c7c38fc96cfa9acab86c723f728b038ec4222884b91f4cc236f8fa'),
    'Microsoft 1607 sdhc.inx': (CANDIDATE / 'sdport-audit/inputs/microsoft-1607/sdhc.inx',
                                'SDHCServiceReg', '6945624ca5e54a44b2caff116a42f6162205a8ef973c0fc8a9141ccc74ce8be4'),
    'v2 packaged mochasd3.inf': (CANDIDATE / 'cmd-policy-v2/driver' / INF, 'BootFromSd', V2_INF_SHA256),
}
TABLES = {'SdCmdFlags': (54, '4198cc100903c92a9acb2ac3b92d75817541ee82d6eeb60890b2f9e640cdc557'),
          'SdAppCmdFlags': (32, 'c5431733400cd2cf0578653aac21bc0b988e83f16782f69ee50a4501f7161948')}


def extract(raw, section):
    # Only for the three immutable UTF-16LE inputs above; not a general Windows INF parser.
    text = raw.decode('utf-16').replace(chr(13), '').replace(chr(92) + chr(10), '')
    active, values = False, {}
    for line in text.splitlines():
        line = line.partition(';')[0].strip()
        if line.startswith('[') and line.endswith(']'):
            active = line.casefold() == ('[' + section + ']').casefold()
        elif active:
            row = [c.strip() for c in line.split(',')]
            if len(row) >= 3 and row[:2] == ['HKR', 'Parameters']:
                name = row[2]
                require(name in TABLES and name not in values and row[3:4] == ['1'], 'unexpected service parameter')
                values[name] = bytes.fromhex(' '.join(row[4:]))
    require(values.keys() == TABLES.keys(), 'missing command policy')
    return values


def run():
    inputs, expected = {}, None
    for name, (path, section, sha) in SOURCES.items():
        raw = path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == sha, 'unexpected input: ' + name)
        values = extract(raw, section)
        require(all((len(v), hashlib.sha256(v).hexdigest()) == TABLES[n] for n, v in values.items()), 'unexpected table')
        if expected is None:
            expected = values
        require(values == expected, 'table order or bytes differ: ' + name)
        inputs[name] = {'section': section, 'bytes': len(raw), 'sha256': sha}
    return {'status': 'three_INF_tables_match', 'scope': 'Only the two ordered REG_BINARY payloads match; not entire INFs or BootFlags AddReg semantics.',
            'inputs': inputs, 'tables': {n: {'pairs': size // 2, 'bytes': size, 'sha256': sha} for n, (size, sha) in TABLES.items()}}


if __name__ == '__main__':
    print(json.dumps(run(), indent=2))
