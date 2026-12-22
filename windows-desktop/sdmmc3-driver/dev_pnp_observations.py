"""Replay ARM32 drvload, SetupAPI inventory, published INF and DriverStore evidence."""
import hashlib
import re

from dev_load_observations import module_snapshot

HARDWARE_ID = r'ACPI\MOCH0003'
SERVICE = 'mochasd3'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def field(lines, key):
    values = [line[len(key)+1:] for line in lines if line.startswith(key+'=')]
    require(len(values) == 1, 'expected exactly one '+key)
    return values[0]


def section(lines, tag):
    start, end = 'BEGIN_'+tag, 'END_'+tag
    require(lines.count(start) == lines.count(end) == 1, 'missing/duplicate section '+tag)
    lo, hi = lines.index(start), lines.index(end)
    require(lo < hi, 'unordered '+tag)
    return lines[lo+1:hi]


def fields(line):
    # Values with quoted Windows paths may contain spaces. Backslashes are literal.
    pairs = re.findall(r'\b(\w+)=(?:"([^"]*)"|([^\s"]+))', line)
    out = {k: a or b for k, a, b in pairs}
    require(len(out) == len(pairs), 'duplicate row key: '+line)
    return out


def text_value(value):
    return re.sub(r'%([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), value)


def inventory(lines):
    require(lines and lines[0] == 'inventory=1 machine=ARMNT' and lines[-1] == 'inventory=complete', 'incomplete SetupAPI enumeration')
    require(lines[-2].startswith('summary '), 'missing SetupAPI summary')
    summary = fields(lines[-2])
    require(summary['enum_end'].lower() == '0x00000103' and int(summary['errors']) == 0, 'SetupAPI enumeration did not finish cleanly')
    nodes, target_details = {}, {}
    for line in lines[1:-2]:
        row = fields(line)
        index = int(row['index'])
        if line.startswith('device '):
            require(index == len(nodes), 'non-sequential present device')
            nodes[index] = row
        elif line.startswith('target '):
            require(index not in target_details, 'duplicate target details')
            target_details[index] = row
        else:
            raise ValueError('unknown inventory row')
    require(len(nodes) == int(summary['total']) > 0, 'present device total disagrees')
    counts = dict.fromkeys(('target_matches', 'service_matches', 'usb_controls', 'usbstor_controls', 'hub_controls', 'control_matches'), 0)
    targets, services, controls = [], [], []
    for index, row in nodes.items():
        require(all(row[k] in ('0', '1') for k in ('target', 'service_match', 'usb', 'usbstor', 'hub')), 'unknown device match')
        require(row['instance_state'] == 'ok', 'unreadable device instance')
        instance = text_value(row['instance'])
        for key in ('hardware_state', 'service_state'):
            require(row[key] in ('ok', 'missing'), 'unreadable device property '+key)
        ids = [text_value(x).upper() for x in row['hardware_ids'].split(',')] if row['hardware_state'] == 'ok' else []
        svc = text_value(row['service']) if row['service_state'] == 'ok' else None
        target = HARDWARE_ID in ids
        service = svc is not None and svc.casefold() == SERVICE
        require(target == (row['target']=='1') and service == (row['service_match']=='1'), 'device match disagrees with raw properties')
        require(target == (index in target_details), 'target detail coverage disagrees')
        counts['target_matches'] += target
        counts['service_matches'] += service
        if target:
            detail = target_details[index]
            require(text_value(detail['instance']) == instance, 'target detail instance differs')
            targets.append({'instance': instance, 'service': svc, 'selected_inf': text_value(detail['inf']) if detail['inf_state']=='ok' else None,
                            'cm_status': detail['status'], 'cm_problem': detail['problem']})
        if service:
            services.append(instance)
        device_id = instance.casefold()
        hub = (device_id.startswith(('usb\\root_hub\\', 'usb\\root_hub20\\', 'usb\\root_hub30\\'))
               or (svc or '').casefold() in ('usbhub', 'usbhub3'))
        usb = (device_id.startswith('usb\\'), device_id.startswith('usbstor\\'), hub)
        require(usb == tuple(row[k]=='1' for k in ('usb', 'usbstor', 'hub')), 'USB control disagrees with instance or service')
        for k, yes in zip(('usb_controls','usbstor_controls','hub_controls'), usb):
            counts[k] += yes
        if any(usb):
            counts['control_matches'] += 1
            controls.append(instance)
    require(set(target_details) <= set(nodes), 'orphan target detail')
    require(all(int(summary[k]) == n for k, n in counts.items()) and controls, 'PnP controls or summary disagree')
    return {'present_devices': len(nodes), **counts, 'control_instances': controls, 'target_instances': targets, 'service_instances': services}


def captured(name, arm, archive):
    expected = arm['artifacts']
    prefix = name+'/'
    paths = [p[len(prefix):] for p in archive.namelist() if p.startswith(prefix)]
    require(len(paths) == len(set(paths)) and set(paths) == set(expected), 'raw archive index differs')
    data = {}
    for p in paths:
        raw = archive.read(prefix+p)
        require(len(raw) == expected[p]['bytes'] and hashlib.sha256(raw).hexdigest()==expected[p]['sha256'], 'raw evidence changed: '+p)
        data[p] = raw
    return data


def package_files(lines, phase, data, samples):
    require(field(lines, phase+'_SCAN_RC') == '0', 'incomplete package scan '+phase)
    oems, stores, files = [], [], {}
    origins = set()
    for l in lines:
        if not l.startswith(('oem ', 'store ', 'store_file ')):
            continue
        r = fields(l)
        if r['phase'] != phase:
            continue
        idx = int(r['index'])
        path = r['path'].lower()
        if l.startswith('store '):
            require(idx == len(stores)+1 and re.fullmatch(r'x:\\windows\\system32\\driverstore\\filerepository\\mochasd3\.inf_[^\\]+', path), 'bad store origin')
            require(path not in origins, 'duplicate store path')
            origins.add(path)
            stores.append(path)
            continue
        if l.startswith('oem '):
            require(idx == len(oems)+1 and re.fullmatch(r'x:\\windows\\inf\\oem\d+\.inf', path), 'bad published INF origin')
            require(path not in origins, 'duplicate OEM path')
            origins.add(path)
            key = phase+'/O'+str(idx)+'.INF'
        else:
            ext = r['kind']
            require(ext in ('INF','SYS','CAT') and 0 < idx <= len(stores) and (idx, ext) not in files, 'bad store file identity')
            require(path == stores[idx-1]+'\\mochasd3.'+ext.lower(), 'copied store path disagrees')
            key = phase+'/S'+str(idx)+'.'+ext
            if r['present'] == '0':
                require(key not in data, 'unexpected missing store copy')
                files[idx, ext] = None
                continue
            require(r['present']=='1', 'unknown presence for '+key)
        require(r['file'].replace('\\','/').upper()==key and key in data, 'missing capture '+key)
        raw = data[key]
        require(r['copy_rc']=='0' and len(raw)==int(r['bytes'])==int(r['saved_bytes']), 'incomplete package copy '+key)
        sha = hashlib.sha256(raw).hexdigest()
        if l.startswith('oem '):
            match = sha == samples['MOCHASD3.INF']
            require(sha == r['sha256'].lower().replace(' ', '') and r['exact']==str(int(match)), 'OEM hash verdict disagrees')
            oems.append((path, match))
        else:
            files[idx, ext] = sha
    require(int(field(lines, phase+'_OEM_TOTAL')) == len(oems) and int(field(lines, phase+'_STORE_COUNT')) == len(stores), 'scan totals disagree')
    matching = [p for p, match in oems if match]
    require(len(matching) == int(field(lines, phase+'_OEM_MATCH')), 'published match count differs')
    verified = []
    for i, path in enumerate(stores, 1):
        require(all((i, ext) in files for ext in ('INF','SYS','CAT')), 'missing store file observations')
        if all(files[i, ext]==samples['MOCHASD3.'+ext] for ext in ('INF','SYS','CAT')):
            verified.append(path)
    for ext in ('INF','SYS','CAT'):
        require(int(field(lines, phase+'_STORE_'+ext+'_COUNT'))==sum(v is not None for (i,k),v in files.items() if k==ext), 'store file count differs: '+ext)
    if phase == 'POST':
        if matching:
            require('PUB.INF' in data and hashlib.sha256(data['PUB.INF']).hexdigest()==samples['MOCHASD3.INF'], 'first exact publication copy differs')
        for ext in ('INF','SYS','CAT'):
            if files.get((1,ext)) is not None:
                require(data['STORE.'+ext] == data['POST/S1.'+ext], 'store alias differs')
    extras = {}
    for tag, tail in (('named_inf', r'windows\inf\mochasd3.inf'), ('live_sys', r'windows\system32\drivers\mochasd3.sys')):
        rows = [fields(l) for l in lines if l.startswith(tag+' ') and fields(l).get('phase')==phase]
        require(len(rows)==1, 'missing '+phase+' '+tag)
        row = rows[0]
        key = phase+('/NAMED.INF' if tag=='named_inf' else '/LIVE.SYS')
        require(row['path'].casefold()=='x:\\'+tail and row['file'].replace('\\','/').upper()==key, 'unexpected '+tag+' origin')
        raw = data.get(key)
        require(row['present']==str(int(raw is not None)), 'inconsistent '+tag+' capture')
        if raw is not None:
            require(row['copy_rc']=='0' and len(raw)==int(row['bytes'])==int(row['saved_bytes']), 'incomplete '+tag)
        extras[tag+'_sha256'] = hashlib.sha256(raw).hexdigest() if raw is not None else None
    return {'oem_inf_count': len(oems), 'exact_published_inf': matching, 'store_directories': stores,
            'exact_store_directories': verified, **extras}


def log_text(raw):
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        return raw.decode('utf-16').splitlines()
    if raw[1:32:2].count(0) >= 8:
        return raw.decode('utf-16-le').splitlines()
    try:
        return raw.decode('utf-8-sig').splitlines()
    except UnicodeDecodeError:
        return raw.decode('cp1252', errors='replace').splitlines()


def setup_logs(lines, data):
    output = {}
    for kind in ('DEV', 'OFF', 'APP'):
        parts = []
        for number, phase in enumerate(('PRE','POST')):
            rows = [fields(l) for l in lines if l.startswith('log ') and fields(l).get('phase')==phase and fields(l).get('kind')==kind]
            require(len(rows)==1, 'missing log manifest '+phase+' '+kind)
            row = rows[0]
            key = kind+str(number)+'.LOG'
            raw = data.get(key)
            require(row['file'].upper()==key and row['present']==str(int(raw is not None)), 'log manifest differs: '+key)
            if raw is not None:
                require(row['copy_rc']=='0' and len(raw)==int(row['bytes'])==int(row['saved_bytes']), 'incomplete log '+key)
            parts.append(raw)
        old, new = parts
        if new is None:
            output[kind] = {'change': 'not_captured_after'}
            continue
        old_lines = log_text(old) if old is not None else []
        new_lines = log_text(new)
        if new_lines[:len(old_lines)] != old_lines:
            output[kind] = {'change':'log_rewritten', 'post_lines':len(new_lines)}
            continue
        appended = new_lines[len(old_lines):]
        mentions = [i for i,s in enumerate(appended) if SERVICE in s.casefold()]
        take = sorted({j for i in mentions for j in range(max(0,i-2), min(len(appended),i+4))})
        output[kind] = {'change':'created' if old is None else 'appended' if appended else 'unchanged', 'new_lines':len(appended),
                        'candidate_mentions':len(mentions), 'excerpt':[{'line':len(old_lines)+i+1, 'text':appended[i]} for i in take[:80]]}
    return output


def assess(name, arm, inputs, archive):
    data = captured(name, arm, archive)
    lines = data['NATIVE.TXT'].decode('utf-8', errors='replace').splitlines()
    require(lines == arm['guest']['probe_output'], 'raw guest transcript disagrees')
    for key in ('ROOT_RC','PUBLISHER_RC','ROOT_LOOKUP_RC','PUBLISHER_LOOKUP_RC','PRE_OBS_RC','POST_OBS_RC','PRE_INVENT_RC','POST_INVENT_RC','WITNESS_RC'):
        require(field(lines,key)=='0', key+' failed')
    require(field(lines,'WPEINIT_RC')=='0' and field(lines,'PRE_PACKAGE_ABSENT')=='1', 'unverified clean WinPE baseline')
    require(field(lines,'DRVLOAD_ATTEMPTED')=='1' and field(lines,'DRVLOAD_PATH').casefold()==r'x:\windows\system32\drvload.exe', 'normal drvload did not run')
    require(re.fullmatch(r'[A-WYZ]:\\MOCHASD3\.INF', field(lines,'DRVLOAD_INPUT'), re.I), 'wrong drvload source')
    require(field(lines,'PRE_SC_QUERY_RC')=='1060', 'board service pre-existed')
    section(lines, 'DRVLOAD')
    require(field(lines,'INPUT_INF_SHA256').lower().replace(' ','') == inputs['sample_sha256']['MOCHASD3.INF'], 'input INF hash differs')
    rc = int(field(lines,'DRVLOAD_RC'))
    before, after = [module_snapshot(section(lines,p),p) for p in ('BEFORE','AFTER')]
    require(before.flags==after.flags==int(arm['whole_file_witness']['ci_options'], 16) and before.control==after.control, 'module controls or CI disagree')
    ib, ia = [inventory(section(lines,'INVENT_'+p)) for p in ('BEFORE','AFTER')]
    pb, pa = [package_files(lines, p, data, inputs['sample_sha256']) for p in ('PRE','POST')]
    require(not (before.targets or pb['exact_published_inf'] or pb['store_directories'] or pb['named_inf_sha256'] or pb['live_sys_sha256']), 'board image or package pre-existed')
    published, stored = pa['exact_published_inf'], pa['exact_store_directories']
    staging = ('published_and_stored' if published and stored else 'no_matching_publication_or_store'
               if not published and not pa['store_directories'] else 'partial_package_evidence')
    require(field(lines,'PRE_LOG_RC')==field(lines,'POST_LOG_RC')=='0', 'incomplete SetupAPI capture')
    return {'drvload_rc':rc, 'drvload_hex':f'0x{rc & 0xffffffff:08X}', 'staging':staging, 'before_files':pb, 'after_files':pa,
            'post_service_query_rc':int(field(lines,'POST_SC_QUERY_RC')),
            'before_devices':ib, 'after_devices':ia, 'modules_before':len(before.targets), 'modules_after':len(after.targets),
            'ci_options':arm['whole_file_witness']['ci_options'], 'setupapi_logs':setup_logs(lines, data)}



def verify_saved(path):
    """Check the ZIP hash and regenerate each saved conclusion from guest bytes."""
    import json
    import zipfile

    report = json.loads(path.read_bytes())
    require(report.get('status')=='complete_paired_observation' and report.get('test_policy_effective') is True,
            'no complete stock/test pair to replay')
    raw = report['raw_evidence']
    require(raw['name'] == path.with_suffix('.zip').name, 'unexpected evidence ZIP name')
    archive_path = path.with_suffix('.zip')
    require(hashlib.sha256(archive_path.read_bytes()).hexdigest()==raw['sha256'], 'evidence ZIP digest differs')
    require(set(report['arms'])=={'stock','test_request'}, 'missing or unexpected boot')
    recovered = {}
    with zipfile.ZipFile(archive_path) as archive:
        for name, ci in (('stock', '0x00000301'), ('test_request', '0x00000303')):
            arm = report['arms'][name]
            result = assess(name, arm, report['inputs'], archive)
            require(result['ci_options']==ci and result==arm['pnp_observation'], 'saved verdict differs for '+name)
            recovered[name] = result
    return recovered


if __name__ == '__main__':
    import argparse
    from pathlib import Path

    cli = argparse.ArgumentParser(description='Verify and replay the saved PnP pair and its adjacent raw ZIP.')
    cli.add_argument('report', type=Path)
    for arm_name, result in verify_saved(cli.parse_args().report).items():
        print(f"{arm_name}: {result['drvload_hex']}, {result['staging']}, "
              f"{result['after_devices']['target_matches']} hardware matches, {result['modules_after']} resident module matches")
