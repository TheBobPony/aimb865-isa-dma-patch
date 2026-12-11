import sys
from unicorn import *
from unicorn.x86_const import *
KEY=[0x6A,0xB5,0xDA,0xED,0xF6,0xFB,0x7D,0xBE,0xDF,0x6F,0x37,0x1B,0x0D,0x86,0xC3,0x61,0xB0,0x58,0x2C,0x16,0x8B,0x45,0xA2,0xD1,0xE8,0x74,0x3A,0x9D,0xCE,0xE7,0x73,0x39]
def run(com,args,card_csn,rport):
    SEG=0x1000; mu=Uc(UC_ARCH_X86,UC_MODE_16); mu.mem_map(0,0x100000); mu.mem_write(SEG*16+0x100,com)
    tail=(' '+args).encode() if args else b''; mu.mem_write(SEG*16+0x80,bytes([len(tail)])+tail+b'\r')
    for r in (UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS): mu.reg_write(r,SEG)
    mu.reg_write(UC_X86_REG_SP,0xFFFE)
    res=bytes([0x0e,0x8c,0x00,0x70,0x12,0x34,0x56,0x78,0x99])+bytes(i&0xff for i in range(0x0a,0x0a+600))
    c={'state':'wfk','seq':[],'addr':None,'ldn':0,'rp':0,'midx':0,
       'regs':{l:{0x30:1 if l==0 else 0,0x60:2,0x61:0x20,0x70:7,0x71:2,0x74:3,0x75:4} for l in range(4)}}
    def hin(uc,port,size,ud):
        if port==0x225: return {0x80:0xF4,0x81:(0x10 | (1<<c['regs'][0][0x74]) | ((1<<c['regs'][0][0x75]) if c['regs'][0][0x75]!=4 else 0)) & 0xff}.get(c['midx'],0)
        if port==rport and c['state']=='config':
            a=c['addr']
            if a==6: return card_csn
            if a==7: return c['ldn']
            if a==5: return 1
            if a==4: v=res[c['rp']]; c['rp']+=1; return v
            return c['regs'][c['ldn']].get(a,0)
        return 0xFF
    def hout(uc,port,size,val,ud):
        if port==0x279:
            if c['state']=='wfk':
                c['seq']=(c['seq']+[val])[-34:]
                if c['seq']==[0,0]+KEY: c['state']='sleep'
            else: c['addr']=val
        elif port==0xA79:
            a=c['addr']
            if c['state']=='wfk': return
            if a==3:
                if val==card_csn: c['state']='config'; c['rp']=0
                else: c['state']='sleep'
            elif a==2 and val&2: c['state']='wfk'; c['seq']=[]
            elif c['state']=='config':
                if a==7: c['ldn']=val
                else: c['regs'][c['ldn']][a]=val
        elif port==0x224: c['midx']=val
        else: raise Exception('OUT %x'%port)
    out=bytearray()
    def hint(uc,n,ud):
        ah=uc.reg_read(UC_X86_REG_AH)
        if ah==0x40:
            cx,dx=uc.reg_read(UC_X86_REG_CX),uc.reg_read(UC_X86_REG_DX); out.extend(uc.mem_read(SEG*16+dx,cx)); uc.reg_write(UC_X86_REG_AX,cx)
        elif ah==0x4C: uc.emu_stop()
    mu.hook_add(UC_HOOK_INSN,hin,None,1,0,UC_X86_INS_IN); mu.hook_add(UC_HOOK_INSN,hout,None,1,0,UC_X86_INS_OUT); mu.hook_add(UC_HOOK_INTR,hint)
    mu.emu_start(SEG*16+0x100,0,count=50_000_000)
    return out.decode(),c,mu.reg_read(UC_X86_REG_SP)
com=open(sys.argv[1],'rb').read()
for args,csn,rp in (('',1,0x20B),('5',2,0x273)):
    t,c,sp=run(com,args,csn,rp); print('=== args %r csn %d port %x'%(args,csn,rp))
    L=t.splitlines(); print('\n'.join(L[:5]+['...']+L[-9:])); print('state',c['state'],'ldn0',c['regs'][0],'SP',hex(sp))

