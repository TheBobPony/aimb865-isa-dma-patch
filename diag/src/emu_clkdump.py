import sys
from unicorn import *
from unicorn.x86_const import *
def run(com, hostc=0x01, hidden=False, stuck=False, good=None):
    SEG=0x1000; mu=Uc(UC_ARCH_X86,UC_MODE_16); mu.mem_map(0,0x100000); mu.mem_write(SEG*16+0x100,com)
    for r in (UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS): mu.reg_write(r,SEG)
    mu.reg_write(UC_X86_REG_SP,0xFFFE)
    BASE=0x0400
    cfg={0x00:0x24D38086,0x04:0x00000001,0x20:BASE|1,0x40:hostc}
    devs={0x50:bytes(range(0x80,0xA0)),0x2D:b'\x5a',0x69:bytes([0x41,0x00,0xff,0xff,0xff,0x00,0x00,0x55,0x0d,0x00,0x05,0x90,0x13,0x34,0x00,0x07,0x8a,0x80])}
    nack_recv={0x69}
    sm={'sts':0,'cnt':0,'cmd':0,'slv':0,'d0':0,'blk':b'','ptr':0,'aux':0,'cf8':0}
    st={'writes':[]}
    def hin(uc,port,size,ud):
        if port==0xCFC:
            a=sm['cf8']; bdf=(a>>8)&0xffff; r=a&0xfc
            if bdf==0x00fb and not hidden: return cfg.get(r,0)
            return 0xffffffff
        o=port-BASE
        if 0<=o<0x20:
            if not (cfg[0x40]&1 and cfg[0x04]&1): return 0xff
            if o==0: return (sm['sts']|1) if stuck else sm['sts']
            if o==2: sm['ptr']=0; return sm['cnt']&0x1f
            if o==5: return sm['d0']
            if o==7: v=sm['blk'][sm['ptr']] if sm['ptr']<len(sm['blk']) else 0; sm['ptr']+=1; return v
            if o==0xd: return sm['aux']
            if o==0xc: return 0
            return 0
        if port==0x61: return 0
        raise Exception('IN %x'%port)
    def hout(uc,port,size,val,ud):
        nonlocal stuck
        if port==0xCF8: sm['cf8']=val; return
        if port==0xCFC:
            a=sm['cf8']; r=a&0xfc; cfg[r]=val; st['writes'].append((hex(r),hex(val))); return
        o=port-BASE
        if o==0: sm['sts']&=~(val&0xfe); return
        if o==3: sm['cmd']=val; return
        if o==4: sm['slv']=val; return
        if o==0xd: sm['aux']=val; return
        if o==2:
            sm['cnt']=val
            if val&2: st.setdefault('kills',0); st['kills']+=1
            if val&0x40:
                st['n']=st.get('n',0)+1; st.setdefault('addrs',[]).append(sm['slv']>>1)
                if good is not None and st['n']>good: stuck=True
                addr=sm['slv']>>1; proto=(val>>2)&7; assert sm['slv']&1, 'write attempted!'
                if addr not in devs: sm['sts']=0x04; return
                if stuck: return
                if proto==2:
                    sm['d0']=devs[addr][sm['cmd']] if addr==0x50 else 0; sm['sts']=0x02
                elif proto==1:
                    if addr in nack_recv: sm['sts']=0x04; return
                    sm['d0']=devs[addr][0]; sm['sts']=0x02
                elif proto==5:
                    assert sm['aux']&2 and sm['cmd']==0
                    if addr==0x69: sm['d0']=len(devs[addr]); sm['blk']=devs[addr]; sm['sts']=0x02
                    else: sm['sts']=0x04
                else: raise Exception('proto %d'%proto)
            return
        raise Exception('OUT %x'%port)
    out=bytearray()
    def hint(uc,n,ud):
        ah=uc.reg_read(UC_X86_REG_AH)
        if ah==0x40:
            cx,dx=uc.reg_read(UC_X86_REG_CX),uc.reg_read(UC_X86_REG_DX); out.extend(uc.mem_read(SEG*16+dx,cx)); uc.reg_write(UC_X86_REG_AX,cx)
        elif ah==0x4C: uc.emu_stop()
    mu.hook_add(UC_HOOK_INSN,hin,None,1,0,UC_X86_INS_IN); mu.hook_add(UC_HOOK_INSN,hout,None,1,0,UC_X86_INS_OUT); mu.hook_add(UC_HOOK_INTR,hint)
    mu.emu_start(SEG*16+0x100,0,count=200_000_000)
    return out.decode(),cfg,st,sm,mu.reg_read(UC_X86_REG_SP)
com=open(sys.argv[1],'rb').read()
for kw in ({},{'good':1},{'good':3}):
    t,cfg,st,sm,sp=run(com,**kw); print('===',kw); print(t); print('cfg40',hex(cfg[0x40]),'cfg04',hex(cfg[0x04]),'aux',sm['aux'],'cfgwrites',st['writes'],'kills',st.get('kills',0),'addrs',[hex(a) for a in st.get('addrs',[])][:12],'SP',hex(sp))



