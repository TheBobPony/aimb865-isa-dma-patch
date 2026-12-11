"""Emulate PCPCI.COM with a fake ICH5 (GEN_CNTL HIDE_ISA behaviour) and W83628 at bus1 dev6."""
import sys, struct
from unicorn import *
from unicorn.x86_const import *

def run(com, args, w628_71=0x04):
    SEG = 0x1000
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    mu.mem_write(SEG * 16 + 0x100, com)
    tail = (' ' + args).encode() if args else b''
    mu.mem_write(SEG * 16 + 0x80, bytes([len(tail)]) + tail + b'\r')
    for r in (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS):
        mu.reg_write(r, SEG)
    mu.reg_write(UC_X86_REG_SP, 0xFFFE)
    lpc = bytearray(256); struct.pack_into('<HH', lpc, 0, 0x8086, 0x24D0)
    struct.pack_into('<I', lpc, 0xD0, 0x01002187); struct.pack_into('<I', lpc, 0x90, 0xF4F7)
    struct.pack_into('<I', lpc, 0x58, 0x481)
    w = bytearray(256); struct.pack_into('<HH', w, 0, 0x1050, 0x0628); w[0x70] = 0x05; w[0x71] = w628_71; w[0x73] = 0x11
    nic = bytearray(256); struct.pack_into('<HH', nic, 0, 0x8086, 0x1209)
    st = {'cf8': 0, 'hidden_reads': 0, 'visible_reads': 0, 'if_off_when_unhidden': True}
    def space(a):
        b, d, f, r = (a >> 16) & 0xFF, (a >> 11) & 0x1F, (a >> 8) & 7, a & 0xFC
        if (b, d, f) == (0, 31, 0): return lpc, r
        if (b, d, f) == (1, 8, 0): return nic, r
        if (b, d, f) == (1, 6, 0):
            hidden = lpc[0xD3] & 1
            if hidden: st['hidden_reads'] += 1; return None, r
            st['visible_reads'] += 1
            if mu.reg_read(UC_X86_REG_EFLAGS) & 0x200: st['if_off_when_unhidden'] = False
            return w, r
        return None, r
    def hin(uc, port, size, ud):
        if port == 0xCFC:
            c, r = space(st['cf8'])
            return struct.unpack_from('<I', c, r)[0] if c else 0xFFFFFFFF
        if port == 0x480: return 0x1A003180
        raise Exception('IN %x' % port)
    def hout(uc, port, size, val, ud):
        if port == 0xCF8: st['cf8'] = val; return
        if port == 0xCFC:
            c, r = space(st['cf8']); assert c is not None, hex(st['cf8'])
            struct.pack_into('<I', c, r, val); return
        raise Exception('OUT %x' % port)
    out = bytearray()
    def hint(uc, n, ud):
        ah = uc.reg_read(UC_X86_REG_AH)
        if ah == 0x40:
            assert uc.reg_read(UC_X86_REG_BX) == 1
            cx, dx = uc.reg_read(UC_X86_REG_CX), uc.reg_read(UC_X86_REG_DX)
            out.extend(uc.mem_read(SEG * 16 + dx, cx)); uc.reg_write(UC_X86_REG_AX, cx)
        elif ah == 0x4C: uc.emu_stop()
        else: raise Exception('int21 %x' % ah)
    mu.hook_add(UC_HOOK_INSN, hin, None, 1, 0, UC_X86_INS_IN)
    mu.hook_add(UC_HOOK_INSN, hout, None, 1, 0, UC_X86_INS_OUT)
    mu.hook_add(UC_HOOK_INTR, hint)
    mu.emu_start(SEG * 16 + 0x100, 0, count=5_000_000)
    return out.decode(), lpc, w, st, mu.reg_read(UC_X86_REG_SP)

com = open(sys.argv[1], 'rb').read()
for args in ('', 'b', 'B E', 'a'):
    txt, lpc, w, st, sp = run(com, args)
    print('=== args %r' % args)
    print(txt)
    print('GEN_CNTL now %08x  W83628 70h-73h %s  %s SP=%x' % (struct.unpack_from('<I', lpc, 0xD0)[0], w[0x70:0x74].hex(), st, sp))
