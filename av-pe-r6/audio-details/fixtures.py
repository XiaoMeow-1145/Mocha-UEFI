"""Mock only COM services and Win32 input; call the production ARMNT code."""
import struct, uuid

def endpoints(Model,DATA,W,check):
    board=r'ACPI\MOCH0002\0'
    tests=[('onboard',[{}],0,None),('none',[],13,None),('usb',[dict(inst='USB')],13,None),('virtual',[dict(inst='ROOT')],13,None),
           ('usb_plus_board',[dict(inst='USB'),{}],0,None),('duplicate',[{},{}],14,None),('other_instance',[dict(inst=r'ACPI\MOCH0002\1')],13,None),
           ('headphones',[dict(form=3)],13,None),('wrong_type',[dict(ft=3)],13,None),('two_connectors',[dict(cons=2)],13,None),
           ('wrong_id_type',[dict(it=8)],13,None),('no_jack',[dict(nojack=True)],13,None),('two_jacks',[dict(jacks=2)],13,None),('disconnected',[dict(on=0)],13,None),
           ('external',[dict(loc=0)],13,None),('pluggable',[dict(port=0)],13,None),('mono',[dict(mask=1)],13,None),('rebound_same',[{}],0,'render0'),('changed',[{}],13,'old')]
    form=uuid.UUID('1da5d803-d492-4edd-8c23-e0c0ffee7f0e').bytes_le+struct.pack('<I',0)
    inst=uuid.UUID('78c34fc8-104a-4aca-9ea4-524d52996e57').bytes_le+struct.pack('<I',256)
    for name,fixture,target,old in tests:
        m=Model();ctx=DATA+0x100; used=DATA+0x8000;items=[];adapters={}
        def obj(methods):
            nonlocal used
            p=used;vt=p+4;used+=128;m.p32(p,vt)
            for k,fn in {2:lambda a:1,**methods}.items():m.p32(vt+4*k,m.stub(str(p)+'.'+str(k),fn))
            return p
        def text(t):
            nonlocal used
            s=W(t);p=used;used+=(len(s)+7)&~7;m.u.mem_write(p,s);return p
        def put(i,val):return lambda a:m.p32(a[i],val)
        def variant(prop,val,typ):
            def get(a):
                check(bytes(m.u.mem_read(a[1],20))==prop,'wrong property key');m.u.mem_write(a[2],struct.pack('<HHHHII',typ,0,0,0,val,0))
            return get
        def item(i,s):
            ins=text(s.get('inst',board));eid=text('render'+str(i));fid=text('filter'+str(i))
            def desc(a):m.u.mem_write(a[2],struct.pack('<7I',s.get('mask',3),0,0,0,s.get('loc',1),s.get('port',1),s.get('on',1)))
            jack=obj({3:put(1,s.get('jacks',1)),4:desc});part=obj({13:(lambda a:0x80004002) if s.get('nojack') else put(3,jack)})
            peer=obj({0:put(2,part)});conn=obj({8:put(1,peer),10:put(1,fid)});top=obj({3:put(1,s.get('cons',1)),4:put(2,conn)})
            prop=obj({5:variant(inst,ins,s.get('it',31))});adapters[fid]=obj({4:put(2,prop)})
            ep=obj({5:variant(form,s.get('form',1),s.get('ft',19))});items.append(obj({3:put(4,top),4:put(2,ep),5:put(1,eid)}))
        for i,s in enumerate(fixture):item(i,s)
        col=obj({3:put(1,len(items)),4:lambda a:m.p32(a[2],items[a[1]])})
        def enum(a):check(a[1]==0 and a[2]==1,'not active eRender');m.p32(a[3],col)
        en=obj({3:enum,5:lambda a:m.p32(a[2],adapters[a[1]])});m.p32(ctx+408,en)
        if old:m.u.mem_write(ctx,W(board));m.p32(ctx+400,text(old))
        m.patch('board_id',lambda a:m.u.mem_write(a[0],W(board)));m.patch('stack_running',lambda a:0)
        for n in ('note','wide_note'):m.patch(n,lambda a:0)
        for n in ('PropVariantClear','CoTaskMemFree'):m.set(n,lambda a:0)
        rc=m.call('bind_speaker',ctx,int(old is not None));check(rc==target,(name,rc,target))
        if rc==0:
            i=1 if name=='usb_plus_board' else 0
            check(m.u32(ctx+404)==items[i] and m.wide(m.u32(ctx+400))=='render'+str(i),'wrong endpoint '+name)
    return [t[0] for t in tests]

def input_cases(Model,DATA,check):
    yes,no=0x301,0x302;cmd=0x111
    tests=[('untouched',0,0,0,1,101,-1),('not_armed',cmd,201,yes,0,101,-1),('wrong_button',cmd,201,no,1,101,-1),('no_button',cmd,201,0,1,101,-1),
           ('late_tap',cmd,201,yes,1,30100,-1),('tap_yes',cmd,201,yes,1,101,0),('tap_no',cmd,202,no,1,101,16),('close',0x10,0,0,1,101,16),('esc',0x100,27,0,1,101,16)]
    for label,msg,wp,lp,armed,now,want in tests:
        m=Model();p=DATA+0x400;m.u.mem_write(p,struct.pack('<8I',yes,no,0,0,100,30000,0xffffffff,armed))
        m.set('GetWindowLongW',lambda a:p);m.set('DefWindowProcW',lambda a:0);m.set('GetTickCount',lambda a:now)
        m.call('window_proc',0x300,msg,wp,lp);check(m.u32(p+24)==(want&0xffffffff),label)
    return [t[0] for t in tests]
