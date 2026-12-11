import sys, struct
from unicorn import *
from unicorn.x86_const import *
KEY = [0x6A,0xB5,0xDA,0xED,0xF6,0xFB,0x7D,0xBE,0xDF,0x6F,0x37,0x1B,0x0D,0x86,0xC3,0x61,0xB0,0x58,0x2C,0x16,0x8B,0x45,0xA2,0xD1,0xE8,0x74,0x3A,0x9D,0xCE,0xE7,0x73,0x39]
def run(com, args, card_csn=1):
    SEG=0x1000; mu=Uc(UC_ARCH_X86,UC_MODE_16); mu.mem_map(0,0x100000); mu.mem_write(SEG*16+0x100,com)
    tail=(' '+args).encode() if args else b''; mu.mem_write(SEG*16+0x80,bytes([len(tail)])+tail+b'\r')
    for r in (UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS): mu.reg_write(r,SEG)
    mu.reg_write(UC_X86_REG_SP,0xFFFE)
    c={'state':'wfk','seq':[],'addr':None,'ldn':None,'regs':{0x30:1,0x70:7,0x71:2,0x74:3,0x75:4},'midx':0,'log':[]}
    def mix81():
        if not c['regs'][0x30]: return 0
        v=0
        for r in (0x74,0x75):
            ch=c['regs'][r]
            if ch!=4: v|=1<<ch
        return v
    def hin(uc,port,size,ud):
        if port==0x225: return {0x80:{2:1,5:2,7:4,10:8}.get(c['regs'][0x70],0) if c['regs'][0x30] else 0, 0x81:mix81()}.get(c['midx'],0)
        if port==0x61: return 0
        raise Exception('IN %x'%port)
    def hout(uc,port,size,val,ud):
        if port==0x279:
            if c['state']=='wfk':
                c['seq']=(c['seq']+[val])[-34:]
                if c['seq']==[0,0]+KEY: c['state']='sleep'
            else: c['addr']=val
        elif port==0xA79:
            a=c['addr']
            if c['state']=='wfk': return
            if a==3: c['state']='config' if val==card_csn else 'sleep'
            elif a==2 and val&2: c['state']='wfk'; c['seq']=[]
            elif c['state']=='config':
                if a==7: c['ldn']=val
                else:
                    assert c['ldn']==0; c['regs'][a]=val; c['log'].append((hex(a),val))
        elif port==0x224: c['midx']=val
        elif port==0x226: pass
        else: raise Exception('OUT %x'%port)
    out=bytearray()
    def hint(uc,n,ud):
        ah=uc.reg_read(UC_X86_REG_AH)
        if ah==0x40:
            cx,dx=uc.reg_read(UC_X86_REG_CX),uc.reg_read(UC_X86_REG_DX); out.extend(uc.mem_read(SEG*16+dx,cx)); uc.reg_write(UC_X86_REG_AX,cx)
        elif ah==0x4C: uc.emu_stop()
    mu.hook_add(UC_HOOK_INSN,hin,None,1,0,UC_X86_INS_IN); mu.hook_add(UC_HOOK_INSN,hout,None,1,0,UC_X86_INS_OUT); mu.hook_add(UC_HOOK_INTR,hint)
    mu.emu_start(SEG*16+0x100,0,count=5_000_000)
    return out.decode(), c
com=open(sys.argv[1],'rb').read()
for args,csn in (('',1),('5',1),('5 1 5',1),('6',2),('6 3 7 2',2)):
    t,c=run(com,args,csn); print('=== args %r card csn %d'%(args,csn)); print(t); print('state',c['state'],'writes',c['log'],'regs',c['regs'])
