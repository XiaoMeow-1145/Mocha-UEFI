"""Feed evaluated AML resource data into the unmodified, hash-pinned stage-one ARMNT SYS."""
import configparser
from copy import deepcopy
import hashlib
import importlib.util


HASH = {'candidate/MochaGpuGate.sys':'3ea40b13b72eb8a596c8cf0999458454b89b9b133b33384a8c68d43631145224',
        'candidate/MochaGpuGate.inf':'488f498c8afd9937cd8171b0236e433cdb051c7298bc022b0f69dbd52adab24b',
        'candidate/MochaGpuGate.map':'29d59099c5893ccc9af7fdd0f065c566eb61aa0e0e8f5ca61159b11cf5861def',
        'candidate/arm-layout.json':'43df2a098e3d1447c0044d3e0f866561421952524f8f5af86804662177afebb7',
        'replay.py':'0a6433299506941ccb0669c2a686562e72b4237af53a95522b7cfe57e774ba28'}


def pinned_inputs(stage):
    for name,digest in HASH.items():
        if hashlib.sha256((stage/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('stage-one input changed: '+name)
    inf=configparser.ConfigParser(interpolation=None,allow_no_value=True)
    inf.read_string((stage/'candidate/MochaGpuGate.inf').read_text(encoding='utf-16'))
    model=inf['Models.NTarm.10.0']; entries=list(model.values())
    if (len(entries)!=1 or inf['Version']['Class']!='System' or inf['Gate.Service']['StartType']!='3' or
        any('logconfig' in n.lower() for section in inf.sections() for n in [section,*inf[section]])):
        raise ValueError('unexpected INF models/class/service/resource override')
    spec=importlib.util.spec_from_file_location('stage_one_arm_replay',stage/'replay.py')
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module,entries[0]


def cm_lists(desc):
    raw=[];translated=[];irqs=0
    for item in desc:
        if item['kind']=='memory':
            # FixedMemory32 has RW but no CM share value; explicit lab assumption.
            d=dict(type=3,share=1,flags=0 if item['read_write'] else 1,base=item['base'],length=item['length'])
            raw.append(d);translated.append(d.copy())
        else:
            if not item['consumer'] or item['active_low']:
                raise ValueError('not a representable contract interrupt; check polarity in ACPI, not the CM vector')
            share=3 if item['shared'] else 1
            flags=(1 if item['edge'] else 0)|(32 if item['wake'] else 0)
            gsi=item['gsi'];d=dict(type=2,share=share,flags=flags,vector=gsi,level=gsi,affinity=0)
            raw.append(d)
            translated.append(dict(d,vector=(0x54,0x58)[irqs],level=5,affinity=1<<irqs)); irqs+=1
    return raw,translated


def gate_replay(stage,hid,desc):
    m,model=pinned_inputs(stage)
    hwid='ACPI'+chr(92)+hid
    if model!='Gate,'+hwid: raise ValueError('INF model does not match _HID')
    machine=m.Machine(stage/'candidate')
    def add_id(s): machine.ids=m.utf(s+'\0\0')
    # _STA is intentionally zero. This call is a contract test, not enumeration.
    machine.case('load exact PE entry','FxDriverEntry',(m.DRIVER,m.PATH),m.OK)
    add_id('ACPI'+chr(92)+'MOCH0002')
    machine.case('real board audio HID not accepted','GateAdd',(m.DRIVER,m.INIT),m.WRONG_ID)
    add_id(hwid);machine.case('derived GPU hardware ID','GateAdd',(m.DRIVER,m.INIT),m.OK,m.IDLE)
    r,t=cm_lists(desc)
    def prepare(label,raw,translated,expected,after):
        machine.lists(raw,translated);machine.case(label,'GatePrepare',(m.DEV,m.RAW,m.TRANS),expected,after)
    def change(label,idx,fields):
        x=deepcopy(desc);x[idx].update(fields);a,b=cm_lists(x)
        prepare(label,a,b,m.CONFIG,m.IDLE)
    change('shared Extended Interrupt is not accepted',2,{'shared':True})
    change('edge-triggered Extended Interrupt is not accepted',3,{'edge':True})
    change('raw DTS SPI instead of ACPI GSI',2,{'gsi':desc[2]['gsi']-32})
    change('duplicate GSI is refused',3,{'gsi':desc[2]['gsi']})
    change('GPU window shifted into adjacent aperture',0,{'base':desc[1]['base']})
    change('window shortened by one byte',1,{'length':desc[1]['length']-1})
    a=deepcopy(t);a[1]['base']+=0x1000;prepare('mismatched translated memory',r,a,m.CONFIG,m.IDLE)
    a=deepcopy(t);a[2]['share']=3;prepare('shared translated interrupt',r,a,m.CONFIG,m.IDLE)
    a=deepcopy(t);a[3]['vector']=a[2]['vector'];prepare('duplicate translated vector',r,a,m.CONFIG,m.IDLE)
    prepare('interpreted AML contract with modeled HAL assignment',r,t,m.OK,m.PREPARED)
    machine.case('release the accepted resources','GateRelease',(m.DEV,m.TRANS),m.OK,m.IDLE)
    return {'pinned_inputs':HASH,'inf_model':model,'cm_raw_from_aml':r,'cm_translated_model':t,
            'outcomes':machine.results,'instruction_count':machine.instructions,'instructions_from':'final SYS in Unicorn',
            'executed_entries':dict(machine.executed),'mapped_hardware_regions':0,
            'model_assumptions':['Explicitly call registered callbacks even though firmware fixture _STA is 0; this is not Windows enumeration.',
                                 'ACPI FixedMemory32 has no CM share field: raw/translated device-exclusive identity-mapped memory is assumed.',
                                 'Raw IRQ level/vector use GSI; synthetic HAL vectors 0x54/0x58, DIRQL 5, affinities 1/2; no live allocation.',
                                 'Polarity is checked in AML and is not established by CM line interrupt flags.']}
