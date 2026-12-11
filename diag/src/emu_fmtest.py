import sys
from unicorn import *
from unicorn.x86_const import *
def run(com,args,opl_bases):
    SEG=0x1000; mu=Uc(UC_ARCH_X86,UC_MODE_16); mu.mem_map(0,0x100000); mu.mem_write(SEG*16+0x100,com)
    tail=(' '+args).encode() if args else b''; mu.mem_write(SEG*16+0x80,bytes([len(tail)])+tail+b'\r')
    for r in (UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS): mu.reg_write(r,SEG)
    mu.reg_write(UC_X86_REG_SP,0xFFFE)
    mix={i:0x10+i for i in range(0x30,0x48)}; st={'midx':0}; opl={b:{'addr':0,'st':0,'regs':{}} for b in opl_bases}
    def hin(uc,port,size,ud):
        if port==0x225: return mix.get(st['midx'],0)
        for b,o in opl.items():
            if port==b: return o['st']
        return 0xff
    def hout(uc,port,size,val,ud):
        if port==0x224: st['midx']=val; return
        if port==0x225: mix[st['midx']]=val; return
        for b,o in opl.items():
            if port==b: o['addr']=val; return
            if port==b+1:
                o['regs'][o['addr']]=val
                if o['addr']==4:
                    if val&0x80: o['st']=0
                    elif val&1: o['st']=0xC0
                return
    out=bytearray(); waits=[]
    def hint(uc,n,ud):
        ah=uc.reg_read(UC_X86_REG_AH)
        if n==0x15: waits.append((uc.reg_read(UC_X86_REG_CX),uc.reg_read(UC_X86_REG_DX))); return
        if ah==0x40:
            cx,dx=uc.reg_read(UC_X86_REG_CX),uc.reg_read(UC_X86_REG_DX); out.extend(uc.mem_read(SEG*16+dx,cx)); uc.reg_write(UC_X86_REG_AX,cx)
        elif ah==0x4C: uc.emu_stop()
    mu.hook_add(UC_HOOK_INSN,hin,None,1,0,UC_X86_INS_IN); mu.hook_add(UC_HOOK_INSN,hout,None,1,0,UC_X86_INS_OUT); mu.hook_add(UC_HOOK_INTR,hint)
    mu.emu_start(SEG*16+0x100,0,count=5_000_000)
    return out.decode(),opl,mix,waits,mu.reg_read(UC_X86_REG_SP)
com=open(sys.argv[1],'rb').read()
for args,bases in (('',[0x388,0x220]),('v',[0x220]),('',[])):
    t,opl,mix,w,sp=run(com,args,bases); print('=== args %r opl at %s'%(args,[hex(b) for b in bases])); print(t)
    print('note regs', {hex(b):{hex(k):hex(v) for k,v in o['regs'].items() if k in (0xa0,0xb0,0x20)} for b,o in opl.items()}, 'mix34/35',hex(mix[0x34]),hex(mix[0x35]),'waits',w,'SP',hex(sp))
