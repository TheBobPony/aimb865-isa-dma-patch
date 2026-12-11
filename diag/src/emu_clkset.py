import sys
from unicorn import *
from unicorn.x86_const import *
G={0x1c:24004009.32,0x1d:32005345.76}
TABLE={0x1c:100.0,0x1d:133.3,0x1e:200.0}
def freq(r):
    ov=r[14]&0x80; fs=(r[8] if ov else r[0])&0x1f
    if ov and r[14]&1:
        n=(r[12]<<1)|(r[13]>>7); m=r[13]&0x7f
        return G[fs]*n/m/1e6
    return TABLE[fs]
def run(com,args,init=None):
    SEG=0x1000; mu=Uc(UC_ARCH_X86,UC_MODE_16); mu.mem_map(0,0x100000); mu.mem_write(SEG*16+0x100,com)
    tail=(' '+args).encode() if args else b''; mu.mem_write(SEG*16+0x80,bytes([len(tail)])+tail+b'\r')
    for r in (UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS): mu.reg_write(r,SEG)
    mu.reg_write(UC_X86_REG_SP,0xFFFE)
    BASE=0x400
    regs=list(bytes.fromhex('5C7F00FF47DF0348601C0F00000040'))
    if init: 
        for k,v in init.items(): regs[k]=v
    cfg={0:0x24D38086,4:1,0x20:BASE|1,0x40:1}
    sm={'cf8':0,'sts':0,'cmd':0,'slv':0,'d0':0}
    st={'tick':0,'reads':0,'fl':[freq(regs)],'writes':[]}
    def hin(uc,port,size,ud):
        if port==0xCFC: return cfg.get(sm['cf8']&0xfc,0) if ((sm['cf8']>>8)&0xffff)==0xfb else 0xffffffff
        o=port-BASE
        if o==0: return sm['sts']
        if o==5: return sm['d0']
        raise Exception('IN %x'%port)
    def hout(uc,port,size,val,ud):
        if port==0xCF8: sm['cf8']=val; return
        if port==0xCFC: cfg[sm['cf8']&0xfc]=val; return
        o=port-BASE
        if o==0: sm['sts']&=~val; return
        if o==3: sm['cmd']=val; return
        if o==4: sm['slv']=val; return
        if o==5: sm['d0']=val; return
        if o==2:
            assert val==0x48, hex(val)
            assert sm['slv']>>1==0x69 and sm['cmd']&0x80
            off=sm['cmd']&0x7f
            if sm['slv']&1: sm['d0']=regs[off]
            else:
                assert off in (8,11,12,13,14), off
                regs[off]=sm['d0']; st['writes'].append((off,hex(sm['d0']))); st['fl'].append(round(freq(regs),2))
            sm['sts']=0x02; return
        raise Exception('OUT %x'%port)
    def memr(uc,acc,addr,size,val,ud):
        st['reads']+=1
        if st['reads']%40==0: st['tick']+=1; uc.mem_write(0x46c,(st['tick']&0xffff).to_bytes(2,'little'))
    out=bytearray()
    def hint(uc,n,ud):
        ah=uc.reg_read(UC_X86_REG_AH)
        if n==0x15: return
        if ah==0x40:
            cx,dx=uc.reg_read(UC_X86_REG_CX),uc.reg_read(UC_X86_REG_DX); out.extend(uc.mem_read(SEG*16+dx,cx)); uc.reg_write(UC_X86_REG_AX,cx)
        elif ah==0x4C: uc.emu_stop()
    code=com; rd=[i for i in range(len(code)-1) if code[i:i+2]==b'\x0f\x31']
    def hcode(uc,addr,size,ud):
        if addr-SEG*16-0x100 in rd:
            cyc=int(st['tick']*54925.4*freq(regs)*10)&0xffffffff
            uc.reg_write(UC_X86_REG_EAX,cyc); uc.reg_write(UC_X86_REG_EDX,0)
            uc.reg_write(UC_X86_REG_IP,uc.reg_read(UC_X86_REG_IP)+2)
    for a in rd: mu.hook_add(UC_HOOK_CODE,hcode,None,SEG*16+0x100+a,SEG*16+0x100+a)
    mu.hook_add(UC_HOOK_INSN,hin,None,1,0,UC_X86_INS_IN); mu.hook_add(UC_HOOK_INSN,hout,None,1,0,UC_X86_INS_OUT); mu.hook_add(UC_HOOK_INTR,hint)
    mu.hook_add(UC_HOOK_MEM_READ,memr,None,0x46c,0x46d)
    mu.emu_start(SEG*16+0x100,0,count=50_000_000)
    return out.decode(),regs,st
com=open(sys.argv[1],'rb').read()
dial120={8:0x7c,12:120,13:48,14:0xc1}
for args,init in (('110 k',None),('133 K',None),('100',{8:0x7d,11:0x40,14:0xc0}),('133',None)):
    t,r,st=run(com,args,init)
    jumps=[(a,b) for a,b in zip(st['fl'],st['fl'][1:]) if b-a>1.5]
    print('=== %r init %s'%(args,init)); print(t.strip()); print('freqs',st['fl'][:4],'...',st['fl'][-3:],'n',len(st['fl']),'up-jumps>1.5',jumps,'final b8/11/12/13/14',[hex(r[i]) for i in (8,11,12,13,14)])

