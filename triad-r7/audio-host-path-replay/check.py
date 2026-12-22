#!/usr/bin/python3
"""Run the unmodified ARMNT console reader with public topology inputs and actual format decisions."""
import argparse
import json
import runpy
import sys

sys.dont_write_bytecode = True
from platform_fixture import EXE_SHA, HERE, READER, digest, eq, executable
from topology_fixture import Reader, slots

FIELD = runpy.run_path(str(HERE.parent/'audio-field-decision/check.py'))
SHORT, FULL = 'PCM-capability-64', 'PCM-stereo-48000-104'
NAMES = {20:'FORMAT_PAIR_SAMPLED', 21:'INCOMPLETE', 22:'REFUSED', 23:'TIMEOUT'}
CASES = [(label,'connected',20) for label in ('signed','control','candidate')] + [
    ('candidate','active',20), ('signed','short-error',21), ('signed','full-error',21),
    ('signed','no-bridge',21), ('signed','ambiguous',21), ('signed','state-changed',21),
    ('signed','board-changed',22), ('signed','wrong-build',22), ('signed','timeout',23)]


def provider(mm, crt, dos, port):
    def run(data):
        host = FIELD['CoupledReplay'](mm, crt, dos, data, port)
        hr, yes = host.run()
        eq(len(host.calls),1,'one linked proposal'); eq(host.calls[0]['format_sha256'],digest(data),'exact bytes at driver')
        return hr,yes,{'provider':'15035 MMDevAPI + linked miniport', 'proposal_ntstatus':host.calls[0]['ntstatus'],
                       'ks_requests':host.io, 'range_guid_comparisons':host.compares}
    return run


def one(image, case, expected, binary, meta, layouts, reply, observe_stdout=None):
    machine = Reader(binary,case,layouts,reply)
    text = machine.run(); lines = text.split('\r\n'); eq(lines.pop(),'','terminal CRLF')
    eq((machine.rc,lines[-1]), (expected,f'AUPATH {NAMES[expected]} rc={expected}'),'native process exit and footer')
    if case=='timeout': eq(machine.worker_rc,None,'wait timed out, no worker completion')
    else: eq(machine.worker_rc,expected,'worker result')
    before_query=case in ('no-bridge','ambiguous','timeout','wrong-build')
    fmt_rows = [s for s in lines if s.startswith('  PCM-')]
    status_rows = [s.strip()[12:] for s in lines if s.startswith('  path_result=')]
    eq(machine.visited, {'no-bridge':['T1','T0'],'ambiguous':['T1','T0','W1','DAC'],
                         'timeout':[],'wrong-build':[]}.get(case,['T1','T0','W1','DAC','W0']),'verified parts')
    eq(machine.board_checks, 0 if case in ('wrong-build','timeout') else 2, 'before/after board guard')
    eq(machine.svcs, [] if not machine.board_checks else ['AudioEndpointBuilder','Audiosrv'], 'service queries')
    eq(machine.states, [] if not machine.board_checks else [1,1] if case=='active' else [4,1] if case=='state-changed' else [4,4], 'queried render states')
    if before_query:
        eq(machine.queries,[],'no format requests'); eq(fmt_rows,[],'no output for an unqueried host')
    else:
        eq([(q['size'],q['sha256']) for q in machine.queries],
           [(meta['formats'][k]['size'],meta['formats'][k]['sha256']) for k in ('short-pcm','stereo-48000')],
           'both actual reader calls, in order and byte-for-byte')
        expected_lines=[]
        for i,(q,label) in enumerate(zip(machine.queries,(SHORT,FULL))):
            failed=(i==0 and case=='short-error') or (i==1 and case=='full-error')
            if failed:
                eq((q['hresult'],q['supported'],q['provider']),('0x80004005',None,'ordinary failed HRESULT fixture'),'failed API')
                suffix='0x80004005 supported=NA'
            else:
                deferred=image=='candidate' and not i
                yes=bool(i or deferred)
                eq((q['hresult'],q['supported'],q['provider'],q['proposal_ntstatus'],q['ks_requests'],q['range_guid_comparisons']),
                   ('0x00000000',yes,'15035 MMDevAPI + linked miniport',
                    '0x00000000' if i else '0xc00000bb' if deferred else '0xc0000272',
                    ['propose.set','ranges.size','ranges.data'] if deferred else ['propose.set'],3 if deferred else 0),
                   'host and driver result')
                suffix='0x00000000 supported='+('TRUE' if yes else 'FALSE')
            expected_lines.append(f'  {label} HR={suffix}')
        eq(fmt_rows,[] if case in ('state-changed','board-changed') else expected_lines,'actual stdout format rows')
    path={'no-bridge':'NO_UPSTREAM_EDGE','ambiguous':'MULTIPLE_INCOMING','short-error':'QUERY_INCOMPLETE',
          'full-error':'QUERY_INCOMPLETE','active':'FORMAT_PAIR_SAMPLED','connected':'FORMAT_PAIR_SAMPLED'}.get(case)
    eq(status_rows,[path] if path else [],'actual path verdict')
    if case=='state-changed':
        # The independent board recheck runs after the reader discards its stale sample.
        eq(lines[:-1],['Endpoint state changed or unreadable; sample discarded. HR=0x00000000',
                      r'  target.instance=ACPI\MOCH0002\0','  target.version=0.2.0.0',
                      'target.cfgret=0 flags=0x00000008 problem=0'],
           'only the discard reason and the subsequent board recheck remain')
    if case=='board-changed':
        eq(lines[:-1],['Board guard changed; sample discarded.'],'no stale board or format evidence')
    if observe_stdout is not None:
        observe_stdout(image,case,machine.rc,bytes(machine.stdout))
    return {'image':image,'case':case,'rc':machine.rc,'worker_rc':machine.worker_rc,
            'public_state_reads':machine.states,'visited_fixture_parts':machine.visited,
            'format_calls':machine.queries,'stdout_sha256':digest(bytes(machine.stdout)),'stdout_lines':lines}


def measure(observe_stdout=None):
    binary,meta=executable(); layouts=slots(); ports=FIELD['miniports']()
    mm,crt,nt=(FIELD['dll'](n) for n in ('MMDevAPI.dll','msvcrt.dll','ntdll.dll'))
    dos=FIELD['translate'](nt)
    rows=[one(image,case,expected,binary,meta,layouts,provider(mm,crt,dos,ports[image]),observe_stdout)
          for image,case,expected in CASES]
    return {'experiment':'linked ARMNT field reader from PE entry to process exit',
            'reader_sha256':EXE_SHA,'reader_build_sha256':digest((READER/'build.json').read_bytes()),
            'pe_entry_thumb_rva':hex(binary.entry-binary.base),'worker_thumb_rva':hex(_worker_address(binary)),
            'driver_sha256':{k:v.identity['sys_sha256'] for k,v in ports.items()},
            'windows_sha256':{k:v for k,v in FIELD['SHA'].items() if k in ('MMDevAPI.dll','msvcrt.dll','ntdll.dll')},
            'cases':rows,'win32_and_topology_modeled':True,'range_transport_modeled':True,
            'windows_guest_run':False,'physical_device_observed':False,'audio_played':False}


def _worker_address(binary):
    # Read the worker pointer the actual entry passes to CreateThread, independent of symbol maps.
    m=Reader(binary,'timeout',slots(),None);m.run();return m.worker-binary.base


def main():
    parser=argparse.ArgumentParser(description=__doc__); opts=parser.add_mutually_exclusive_group()
    opts.add_argument('--verify',action='store_true');opts.add_argument('--record-new',action='store_true');args=parser.parse_args()
    report=measure(); path=HERE/'receipt.json'; encoded=json.dumps(report,indent=2)+'\n'
    if args.verify: eq(encoded,path.read_text(),'saved receipt')
    elif args.record_new:
        with path.open('x') as f: f.write(encoded)
    else: print(encoded,end=''); return
    print(f'{len(report["cases"])} field reader runs matched; output, native exit and format callbacks checked. No hardware or playback.')

if __name__=='__main__': main()
