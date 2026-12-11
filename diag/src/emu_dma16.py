"""Emulate DMA16.COM with a fake SB16 + 8237 pair; 16-bit fault modes: ok, lowlane, swap, unshifted, none."""
import sys, struct
from unicorn import *
from unicorn.x86_const import *


def run(com, mode16, alloc_seg=0x2345):
    SEG = 0x1000
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    mu.mem_write(SEG * 16 + 0x100, com)
    for r in (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS):
        mu.reg_write(r, SEG)
    mu.reg_write(UC_X86_REG_SP, 0xFFFE)
    mix = {0x80: 0xF2, 0x81: 0x22, 0x82: 0x70, 0x3D: 0x15, 0x3E: 0x15}
    sb = {'out': [], 'cmd': [], 'midx': 0, 'irq': 0}
    d16 = {'ff': 0, 'addr': [], 'cnt': [], 'page': 0, 'mode': None, 'mask': 0xF}
    d8 = {'ff': 0, 'addr': [], 'cnt': [], 'page': 0, 'mode': None, 'mask': 0xF}
    st = {'d0': 0, '08': 0, 'done16': False, 'done8': False, 'rate': None}
    samples16 = [(i * 3 % 7) - 3 for i in range(256)]           # small signed noise around 0

    def do16():
        if mode16 == 'none':
            return
        a = d16['addr'][0] | d16['addr'][1] << 8
        n = (d16['cnt'][0] | d16['cnt'][1] << 8) + 1
        if mode16 == 'unshifted':
            base = (d16['page'] << 16) | a
        else:
            base = ((d16['page'] & 0xFE) << 16) | (a << 1)
        for i in range(n):
            w = samples16[i] & 0xFFFF
            if mode16 == 'lowlane': w = (w & 0xFF) | ((w & 0xFF) << 8)
            if mode16 == 'swap': w = ((w & 0xFF) << 8) | (w >> 8)
            mu.mem_write(base + 2 * i, struct.pack('<H', w))
        st['done16'] = True; st['d0'] |= 1 << 1; sb['irq'] |= 2

    def do8():
        a = d8['addr'][0] | d8['addr'][1] << 8
        n = (d8['cnt'][0] | d8['cnt'][1] << 8) + 1
        base = (d8['page'] << 16) | a
        mu.mem_write(base, bytes(0x80 + ((i % 3) - 1) for i in range(n)))
        st['done8'] = True; st['08'] |= 1 << 1; sb['irq'] |= 1

    def dsp(b):
        sb['cmd'].append(b); c = sb['cmd']
        if c[0] == 0x42 and len(c) == 3: st['rate'] = c[1] << 8 | c[2]; sb['cmd'] = []
        elif c[0] == 0xB8 and len(c) == 4:
            assert c[1] == 0x10 and d16['mode'] == 0x45 and not d16['mask'] & 2, (c, d16)
            do16(); sb['cmd'] = []
        elif c[0] == 0xC8 and len(c) == 4:
            assert d8['mode'] == 0x45 and not d8['mask'] & 2
            do8(); sb['cmd'] = []
        elif c[0] not in (0x42, 0xB8, 0xC8): raise Exception('dsp %x' % c[0])

    def hin(uc, port, size, ud):
        if port == 0x22E:
            sb['irq'] &= ~1; return 0x80 if sb['out'] else 0
        if port == 0x22F: sb['irq'] &= ~2; return 0xFF
        if port == 0x22A: return sb['out'].pop(0) if sb['out'] else 0xFF
        if port == 0x22C: return 0
        if port == 0x225: return (0x70 | sb['irq']) if sb['midx'] == 0x82 else mix.get(sb['midx'], 0)
        if port == 0x61: return 0
        if port == 0xD0: v = st['d0']; st['d0'] &= 0xF0; return v
        if port == 0x08: v = st['08']; st['08'] &= 0xF0; return v
        if port == 0xC6:
            v = 0xFFFF if st['done16'] else (d16['cnt'][0] | d16['cnt'][1] << 8)
            r = (v >> 8 * d16['ff']) & 0xFF; d16['ff'] ^= 1; return r
        if port == 0x03:
            v = 0xFFFF if st['done8'] else (d8['cnt'][0] | d8['cnt'][1] << 8)
            r = (v >> 8 * d8['ff']) & 0xFF; d8['ff'] ^= 1; return r
        raise Exception('IN %x' % port)

    def hout(uc, port, size, val, ud):
        if port == 0x226:
            if val == 0: sb['out'] = [0xAA]; sb['cmd'] = []
        elif port == 0x22C: dsp(val)
        elif port == 0x224: sb['midx'] = val
        elif port == 0x225: mix[sb['midx']] = val
        elif port == 0xD4: d16['mask'] = d16['mask'] | (1 << (val & 3)) if val & 4 else d16['mask'] & ~(1 << (val & 3))
        elif port == 0xD8: d16['ff'] = 0
        elif port == 0xD6: d16['mode'] = val
        elif port == 0xC4: d16['addr'] = (d16['addr'] + [val])[-2:]
        elif port == 0xC6: d16['cnt'] = (d16['cnt'] + [val])[-2:]
        elif port == 0x8B: d16['page'] = val
        elif port == 0x0A: d8['mask'] = d8['mask'] | (1 << (val & 3)) if val & 4 else d8['mask'] & ~(1 << (val & 3))
        elif port == 0x0C: d8['ff'] = 0
        elif port == 0x0B: d8['mode'] = val
        elif port == 0x02: d8['addr'] = (d8['addr'] + [val])[-2:]
        elif port == 0x03: d8['cnt'] = (d8['cnt'] + [val])[-2:]
        elif port == 0x83: d8['page'] = val
        else: raise Exception('OUT %x=%x' % (port, val))

    out = bytearray(); dos = {}
    def hint(uc, n, ud):
        ah = uc.reg_read(UC_X86_REG_AH); fl = uc.reg_read(UC_X86_REG_EFLAGS) & ~1
        if ah == 0x4A: dos['shrink'] = (uc.reg_read(UC_X86_REG_ES), uc.reg_read(UC_X86_REG_BX))
        elif ah == 0x48: assert uc.reg_read(UC_X86_REG_BX) == 0x3000; uc.reg_write(UC_X86_REG_AX, alloc_seg)
        elif ah == 0x40:
            cx, dx = uc.reg_read(UC_X86_REG_CX), uc.reg_read(UC_X86_REG_DX)
            out.extend(uc.mem_read(SEG * 16 + dx, cx)); uc.reg_write(UC_X86_REG_AX, cx)
        elif ah == 0x4C: uc.emu_stop()
        else: raise Exception('int21 %x' % ah)
        uc.reg_write(UC_X86_REG_EFLAGS, fl)
    mu.hook_add(UC_HOOK_INSN, hin, None, 1, 0, UC_X86_INS_IN)
    mu.hook_add(UC_HOOK_INSN, hout, None, 1, 0, UC_X86_INS_OUT)
    mu.hook_add(UC_HOOK_INTR, hint)
    mu.emu_start(SEG * 16 + 0x100, 0, count=80_000_000)
    return out.decode(), mix, d16, d8, dos, st, mu.reg_read(UC_X86_REG_SP)


com = open(sys.argv[1], 'rb').read()
for m in ('ok', 'lowlane', 'swap', 'unshifted', 'none'):
    txt, mix, d16, d8, dos, st, sp = run(com, m)
    print('=================', m)
    print(txt)
    print('mixer 3D/3E restored:', hex(mix[0x3D]), hex(mix[0x3E]), 'masks', hex(d16['mask']), hex(d8['mask']),
          'rate', st['rate'], 'dos', dos, 'SP', hex(sp))
