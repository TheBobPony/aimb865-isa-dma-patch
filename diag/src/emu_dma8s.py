import sys, struct
from unicorn import *
from unicorn.x86_const import *
def run(com, fault):
    pci={'cf8':0,'gen':0x01002187,'w40':0x4D,'w70':0x08,'hidden_w':0,'log':[]}
    SEG=0x1000; mu=Uc(UC_ARCH_X86,UC_MODE_16); mu.mem_map(0,0x100000); mu.mem_write(SEG*16+0x100,com)
    mu.mem_write(SEG*16+0x80,b'\x00\r')
    for r in (UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS): mu.reg_write(r,SEG)
    mu.reg_write(UC_X86_REG_SP,0xFFFE)
    mix={0x3D:0x15,0x3E:0x15}; sb={'out':[],'cmd':[],'midx':0,'irq':0}
    ch={n:{'addr':[],'cnt':[],'page':0,'mode':None,'masked':True,'ff':0,'moved':0} for n in range(4)}
    PAGE={0x87:0,0x83:1,0x81:2,0x82:3}
    def xfer(n, nbytes, record, data=None):
        c=ch[n]; assert not c['masked'] and c['mode']==(0x44 if record else 0x48)|n, (n,c)
        a=(c['page']<<16)|(c['addr'][0]|c['addr'][1]<<8); cnt=(c['cnt'][0]|c['cnt'][1]<<8)
        if record: mu.mem_write(a, data[:nbytes])
        c['moved']=nbytes
    def dsp(b):
        sb['cmd'].append(b); k=sb['cmd']
        if k[0] in (0x41,0x42) and len(k)==3: sb['cmd']=[]
        elif k[0] in (0xB8,0xB0,0xC0) and len(k)==4:
            n=(k[2]|k[3]<<8)+1
            if k[0]==0xB8:
                words=b''.join(struct.pack('<h',(i*3%7)-3) for i in range(n))
                if fault=='extra': words=b'\x00'+words
                xfer(1, 2*n+(fault=='extra')-(fault=='drop'), True, words); sb['irq']|=2
            elif k[0]==0xB0: xfer(3, n if (fault=='dup' and not (pci['w40']==0x7F and pci['gen']&4==0)) else 2*n, False); sb['irq']|=2
            else: xfer(3, n, False); sb['irq']|=1
            sb['cmd']=[]
        elif k[0] not in (0x41,0x42,0xB8,0xB0,0xC0): raise Exception('dsp %x'%k[0])
    def hin(uc,port,size,ud):
        if port==0x22E: sb['irq']&=~1; return 0x80 if sb['out'] else 0
        if port==0x22F: sb['irq']&=~2; return 0xff
        if port==0x22A: return sb['out'].pop(0) if sb['out'] else 0xff
        if port==0x22C: return 0
        if port==0x225: return (0x70|sb['irq']) if sb['midx']==0x82 else mix.get(sb['midx'],0)
        if port==0x61: return 0
        if port==0xCFC:
            a=pci['cf8']; bdf=(a>>8)&0xffff; r=a&0xfc
            if bdf==0x00f8 and r==0xd0: return pci['gen']
            if bdf==0x0130:
                if pci['gen']&0x01000000: return 0xffffffff
                return {0:0x06281050,0x40:0x4D4D4D00|pci['w40'],0x70:0x00000000|pci['w70']}.get(r,0)
            return 0xffffffff
        if port in (1,3,5,7):
            c=ch[port>>1]; v=((c['cnt'][0]|c['cnt'][1]<<8)-c['moved'])&0xffff
            r=(v>>8*c['ff'])&0xff; c['ff']^=1; return r
        raise Exception('IN %x'%port)
    def hout(uc,port,size,val,ud):
        if port==0x226:
            if val==0: sb['out']=[0xAA]; sb['cmd']=[]
        elif port==0x22C: dsp(val)
        elif port==0x224: sb['midx']=val
        elif port==0x225: mix[sb['midx']]=val
        elif port==0x0A: ch[val&3]['masked']=bool(val&4)
        elif port==0x0C:
            for c in ch.values(): c['ff']=0
        elif port==0x0B: ch[val&3]['mode']=val; ch[val&3]['moved']=0
        elif port in (0,2,4,6): ch[port>>1]['addr']=(ch[port>>1]['addr']+[val])[-2:]
        elif port in (1,3,5,7): ch[port>>1]['cnt']=(ch[port>>1]['cnt']+[val])[-2:]
        elif port==0xCF8: pci['cf8']=val
        elif port==0xCFC:
            a=pci['cf8']; bdf=(a>>8)&0xffff; r=a&0xfc
            if bdf==0x00f8 and r==0xd0: pci['gen']=val
            elif bdf==0x0130:
                if pci['gen']&0x01000000: pci['hidden_w']+=1
                elif r==0x40: pci['w40']=val&0xff; assert val>>8==0x4D4D4D
                elif r==0x70: pci['w70']=val&0xff; assert val>>8==0
            pci['log'].append((hex(bdf),hex(r),hex(val)))
        elif port in PAGE: ch[PAGE[port]]['page']=val
        else: raise Exception('OUT %x=%x'%(port,val))
    out=bytearray()
    def hint(uc,n,ud):
        ah=uc.reg_read(UC_X86_REG_AH); fl=uc.reg_read(UC_X86_REG_EFLAGS)&~1
        if ah==0x48: uc.reg_write(UC_X86_REG_AX,0x2345)
        elif ah==0x40:
            cx,dx=uc.reg_read(UC_X86_REG_CX),uc.reg_read(UC_X86_REG_DX); out.extend(uc.mem_read(SEG*16+dx,cx)); uc.reg_write(UC_X86_REG_AX,cx)
        elif ah==0x4C: uc.emu_stop()
        uc.reg_write(UC_X86_REG_EFLAGS,fl)
    mu.hook_add(UC_HOOK_INSN,hin,None,1,0,UC_X86_INS_IN); mu.hook_add(UC_HOOK_INSN,hout,None,1,0,UC_X86_INS_OUT); mu.hook_add(UC_HOOK_INTR,hint)
    mu.emu_start(SEG*16+0x100,0,count=50_000_000)
    return out.decode(), (mix,pci), mu.reg_read(UC_X86_REG_SP)
com=open(sys.argv[1],'rb').read()
for f in ('dup',):
    t,(mix,pci),sp=run(com,f); print('=========',f); print(t); print('mix',hex(mix[0x3D]),hex(mix[0x3E]),'gen',hex(pci['gen']),'w40',hex(pci['w40']),'w70',hex(pci['w70']),'hidden_w',pci['hidden_w'],'SP',hex(sp))

