"""Project four-byte CAR words onto pinned, compiled resource evidence. No MMIO."""
import hashlib
import json
from pathlib import Path
import runpy


ROOT = Path(__file__).resolve().parents[2]
TRI = Path('triad-r7')
BOARD = Path('build/windows-triad-r7/passive-board')
PINS = {
    TRI/'gpu-controller-claims/claims.py': '17ec1ad6dc8e9c0ddb41828e27330292be4ed12d4f0869411a694ba740e890fc',
    TRI/'gpu-controller-claims/receipt.json': '8c3910afadc8ece9a5c2c9198e2e3af6176fa2ae5fe76c9a45c3abdc0621401b',
    TRI/'gpu-i2c5-handoff/receipt.json': '7ff7e276c59a642156a3548996de1aa1dd51c68cd2fe55c7032429f87dbea49d',
    TRI/'audio-car-split/table-pair.json': 'cf32d81da97602397b9d489e96f550da9ede4b5dc92510c99488a266152716b4',
    TRI/'2026-12-05-passive-state-origin-gpu.json': '7b2ccdd3a7f376e6350a16ce506480fb221e33fc6d3f2d213c2ba8446a915724',
    TRI/'2026-12-05-passive-cpu-mp-channel-history.json': '2f42a3b46052c879bb339924cc7be00bedc551ba0c1be95588e9c117ecf73706',
    BOARD/'dsdt-1cpu.aml': 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5',
    BOARD/'gpu.aml': 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc',
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path):
    p = ROOT/path
    need(p.is_file() and not p.is_symlink(), 'Expected regular evidence: ' + str(path))
    raw = p.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == PINS[path], 'Evidence hash mismatch: ' + str(path))
    return raw


def run() -> dict:
    """Return JSON-safe evidence; no live resource lists, compiler, or device required."""
    inp = {p: pinned(p) for p in PINS}
    def receipt(name):
        return json.loads(inp[TRI/name])
    lib = runpy.run_path(str(ROOT/TRI/'gpu-controller-claims/claims.py'))
    Span, Claim, review = (lib[k] for k in ('Span', 'Claim', 'review'))
    source = receipt('gpu-controller-claims/receipt.json')
    field = source['field']
    board = receipt('gpu-i2c5-handoff/receipt.json')['binding']['field_board']
    ns = board['field_namespace']
    pair = receipt('audio-car-split/table-pair.json')
    tables = pair['tables']
    early = receipt('2026-12-05-passive-state-origin-gpu.json')
    history = receipt('2026-12-05-passive-cpu-mp-channel-history.json')
    dsdt, gpu = (inp[BOARD/p] for p in ('dsdt-1cpu.aml', 'gpu.aml'))
    for name, raw in [('dsdt_template_body', dsdt[36:]), ('gpu_ssdt', gpu)]:
        a, b = field['aml'][name], board['aml'][name]
        need(a['sha256'] == b['sha256'] == hashlib.sha256(raw).hexdigest() and
             a['bytes'] == b['length'] == len(raw) and a['file_offset'] == b['file_offset'], 'Field AML: '+name)
    need(field['image_sha256'] == board['image_sha256'] == history['same_session']['host_image_sha256'] and
         field['boot_receipt_sha256'] == history['same_session']['boot_receipt_sha256'], 'Mixed field images')
    need(pair['field_audio_body_matches'] and pair['unchanged_dsdt_body_prefix_bytes'] == 384 and
         pair['distinct_gpu_table_sha256'] == pair['input_sha256']['gpu'] == PINS[BOARD/'gpu.aml'] and
         tables['original']['reference_dsdt_fixture_sha256'] == pair['input_sha256']['dsdt'] == PINS[BOARD/'dsdt-1cpu.aml'] and
         tables['split']['reference_dsdt_fixture_sha256'] == '75e2728bbcc02daf8019c5203f3eff4fb771ddddc5f224100f5a5e5c1f396ebd',
         'Compiled fixture identity')
    need(tables['original']['spans'] == ns['AUD0']['fixed_rw_base_length'] and
         tables['split']['spans'][2:] == tables['original']['spans'][1:] and
         [tables[k]['gsi'] for k in ('original','split')] == [136,136], 'AUD0 descriptor delta')
    g = ns['G20A']
    need(g['fixed_rw_base_length'] == [['0x57000000','0x1000000'],['0x58000000','0x1000000']] and
         g['level_high_exclusive_gsi'] == [189,190] and g['hid'] == 'MOCH0016', 'GPU SSDT changed')

    native = source['native']
    base = native['car_base']
    six = dict(sorted(native['car_words'].items(), key=lambda kv: kv[1]))
    need(base == 0x60006000 and list(six.values()) == list(range(0x280,0x298,4)), 'GPU word identities')
    offsets = {'pll_p_out5': 0x67c, 'pll_p_base': 0xa0, **six}
    page = Span(base, lib['PAGE'])
    def claims(label):
        # Same DSDT prefix, distinct unchanged GPU SSDT. Only AUD0 is substituted.
        result = []
        for dev in ('CPU0','SDC3','MTCH','AUD0','G20A'):
            d = ns[dev]
            spans = tables[label]['spans'] if dev == 'AUD0' else d['fixed_rw_base_length']
            for i, (b,n) in enumerate(spans):
                result.append(Claim(f'{dev}._CRS[{i}]', 'ACPI FixedMemory32', Span(int(b,16),int(n,16))))
            for tag,space,b,n in d['operation_regions']:
                need(space == 'SystemMemory', 'Unrecognized OpRegion')
                result.append(Claim(dev+'.'+tag, 'AML SystemMemory OpRegion', Span(int(b,16),int(n,16))))
        for r in field['runtime_mapping_requests']:
            result.append(Claim('touch.'+r['label'], 'EFI conditional runtime mapping request', Span(r['start'],r['length'])))
        return result

    result = {}
    for label, coverage in [('original',1280), ('split',1256)]:
        items = claims(label)
        car = review(page, items)
        need(car['covered_unique_bytes'] == coverage, 'CAR page coverage: '+label)
        words = {}
        for name, off in offsets.items():
            row = review(Span(base+off, 4), items)
            by = [r['source'] for r in row['byte_overlaps']]
            peers = [r['source'] for r in row['same_page_only']]
            covered = name == 'pll_p_base' or (name in six and label == 'original')
            same_page = {'AUD0._CRS[0]','SDC3.CARS','touch.CAR'}
            if label == 'split':
                same_page.add('AUD0._CRS[1]')
            need(by == (['AUD0._CRS[0]'] if covered else []) and set(peers) == same_page-set(by) and
                 row['covered_unique_bytes'] == (4 if covered else 0), f'{label}: {name}')
            if label == 'original' and name in six:
                need(row == source['projections'][name], 'Prior word replay: '+name)
            words[name] = dict(half_open=row['requested'], classification=row['classification'],
                               byte_overlaps=by, same_page_only=peers, covered_unique_bytes=row['covered_unique_bytes'])
        if label == 'original':
            need(car == source['projections']['CAR'], 'Prior CAR projection')
        result[label] = dict(dsdt_sha256=tables[label]['reference_dsdt_fixture_sha256'],
                             dsdt_bytes=tables[label]['reference_dsdt_fixture_bytes'], car_page=car, words=words,
                             gpu_six_covered_bytes=sum(words[k]['covered_unique_bytes'] for k in six))

    # A compiled near-miss claims the first GPU word. Matching the other five is insufficient.
    control = 'low_claims_one_gpu_word'
    hits = [hex(o) for o in six.values() if review(Span(base+o,4), claims(control))['byte_overlaps']]
    parser = pair['linked_parser_matrix']['split'][control]
    need(hits == tables[control]['gpu_words_in_audio'] == ['0x280'] and
         (parser['parser_status'], parser['attempted_maps']) == ('0xc0000182',0), 'One-word intrusion control')
    off_page = review(Span(page.end,4), claims('original'))
    need(off_page['classification'] == 'no_listed_intersection', 'Adjacent page negative control')
    obs = early['observed']
    need(early['same_session']['host_image_sha256'] != field['image_sha256'] and
         source['field']['earlier_physical_gpu_observation']['image'] == early['same_session']['host_image_sha256'] and
         (obs['target'],obs['present_exact_nodes'],int(obs['problem_code'],16),obs['allocated'],obs['started']) ==
         (r'ACPI\MOCH0016',1,28,'none','no') and history['observed']['selection'] == '4 Details > 8 Audio state origin',
         'Physical observation scope')
    return dict(schema='mocha-gpu-parent-clock-claims/1', inputs_sha256={str(p):v for p,v in PINS.items()},
                car_page_half_open=page.pair(), fixtures=result,
                unchanged_gpu_ssdt=dict(hid=g['hid'], sha256=PINS[BOARD/'gpu.aml'], bytes=len(gpu),
                                        fixed_rw_base_length=g['fixed_rw_base_length'], gsi=g['level_high_exclusive_gsi']),
                controls=dict(**lib['controls'](), one_word_intrusion_offsets=hits,
                              split_parser_intrusion_status=parser['parser_status'], adjacent_page=off_page['classification']),
                windows_gpu_allocations=dict(earlier=dict(image_sha256=early['same_session']['host_image_sha256'],
                    problem_code=int(obs['problem_code'],16), allocated=obs['allocated'], started=obs['started']),
                    original=dict(image_sha256=field['image_sha256'], observed=False),
                    split=dict(host_fixture_only=True, observed=False)),
                access_granted=False, hardware_accessed=False,
                scope='Half-open byte ranges and disjoint bytes on the same 4 KiB page. AUD0 is a static _CRS, '
                      'SDC3.CARS an AML OpRegion, and touch.CAR a conditional field EFI mapping request. '
                      'The split comparison holds SD/EFI/GPU evidence fixed; it uses the compiled fixture receipt, '
                      'not installed firmware. Neither a shared page, a descriptor, an uncovered word, nor a '
                      'synthetic parser map is a Windows GPU grant, an observation of clock state, or permission for MMIO.')


if __name__ == '__main__':
    print(json.dumps(run(), indent=2, sort_keys=True))
