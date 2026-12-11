"""Emulate SBTEST.COM against a fake SB16 + 8237 + 8259, with the IRQ/DMA path working or broken."""
import sys, struct
from unicorn import *
from unicorn.x86_const import *


def run(com, irq_ok, dma_ok, seg=0x1000, args=''):
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    mu.mem_write(seg * 16 + 0x100, com)
    tail = (' ' + args).encode() if args else b''
    mu.mem_write(seg * 16 + 0x80, bytes([len(tail)]) + tail + b'\r')
    mix = {0x80: 0xF4, 0x81: 0x1C}
    for r in (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS):
        mu.reg_write(r, seg)
    mu.reg_write(UC_X86_REG_SP, 0xFFFE)
    sb = {'out': [], 'cmd': [], 'irq': 0, 'mixidx': 0, 'reset': 0}
    dma = {'ff': 0, 'addr': [], 'count': [], 'page': None, 'mode': None, 'mask': 0x0F, 'status': 0,
           'remain': None, 'polls': 0, 'running': False}
    pic = {'irr1': 0, 'irr2': 0, 'ocw3': {0x20: 0, 0xA0: 0}}
    log = {}

    def raise_irq():
        sb['irq'] = 1
        if irq_ok:
            pic['irr1'] |= {2: 0x20, 4: 0x80}.get(mix[0x80] & 0x0F, 0)

    def dsp_cmd(b):
        sb['cmd'].append(b)
        c = sb['cmd']
        if c[0] == 0xE1:
            sb['out'] += [4, 16]; sb['cmd'] = []
        elif c[0] == 0xF2:
            raise_irq(); sb['cmd'] = []
        elif c[0] == 0x40 and len(c) == 2:
            sb['cmd'] = []
        elif c[0] == 0x14 and len(c) == 3:
            n = c[1] | c[2] << 8
            log['len'] = n + 1
            m = mix[0x81]; ch = 0 if m & 1 else 1 if m & 2 else 3
            log['ch'] = ch
            if dma_ok and not (dma['mask'] >> ch) & 1:
                dma['running'] = True
                dma['status'] |= 1 << (4 + ch)
            sb['cmd'] = []

    def hin(uc, port, size, ud):
        if port == 0x226: return 0xFF
        if port == 0x22E:
            if sb['irq']:
                sb['irq'] = 0; pic['irr1'] = 0
            return 0x80 if sb['out'] else 0x00
        if port == 0x22A: return sb['out'].pop(0) if sb['out'] else 0xFF
        if port == 0x22C: return 0x00
        if port == 0x225: return {0x80: mix[0x80], 0x81: mix[0x81], 0x82: sb['irq'] | 0x70}.get(sb['mixidx'], 0)
        if port == 0x61: return 0x20
        if port == 0x08:
            dma['polls'] += 1
            if dma['running'] and dma['polls'] > 1000:
                # perform transfer: verify buffer content
                ph = (dma['page'] << 16) | dma['addr'][0] | dma['addr'][1] << 8
                n = (dma['count'][0] | dma['count'][1] << 8) + 1
                log['data_ok'] = bytes(uc.mem_read(ph, n)) == b'\x80' * n
                log['phys'] = ph
                dma['running'] = False; ch = log['ch']; dma['status'] = (dma['status'] & ~(0x10 << ch)) | (1 << ch); dma['remain'] = 0xFFFF
                raise_irq() if irq_ok else None
            s = dma['status']; dma['status'] &= 0xF0
            return s
        if port in (0x01, 0x03, 0x07):
            v = 0xFFFF if dma['remain'] is not None else (dma['count'][0] | dma['count'][1] << 8)
            r = (v >> (8 * dma['ff'])) & 0xFF; dma['ff'] ^= 1; return r
        if port in (0x20, 0xA0):
            assert pic['ocw3'][port] == 0x0A
            return pic['irr1'] if port == 0x20 else pic['irr2']
        raise Exception('IN %x' % port)

    def hout(uc, port, size, val, ud):
        if port == 0x226:
            sb['reset'] = val
            if val == 0: sb['out'] = [0xAA]; sb['cmd'] = []
        elif port == 0x22C: dsp_cmd(val)
        elif port == 0x224: sb['mixidx'] = val
        elif port == 0x0A:
            ch = val & 3
            dma['mask'] = dma['mask'] | (1 << ch) if val & 4 else dma['mask'] & ~(1 << ch)
        elif port == 0x0C: dma['ff'] = 0
        elif port == 0x0B: dma['mode'] = val
        elif port == 0x225 and sb['mixidx'] in (0x80, 0x81): mix[sb['mixidx']] = val
        elif port in (0x00, 0x02, 0x06):
            dma['addr'] = (dma['addr'] + [val])[-2:]
        elif port in (0x01, 0x03, 0x07):
            dma['count'] = (dma['count'] + [val])[-2:]
        elif port in (0x87, 0x83, 0x82): dma['page'] = val; log['pageport'] = hex(port)
        elif port in (0x20, 0xA0): pic['ocw3'][port] = val
        else: raise Exception('OUT %x=%x' % (port, val))

    out = bytearray()
    def hint(uc, n, ud):
        ah = uc.reg_read(UC_X86_REG_AH)
        if ah == 0x40:
            cx, dx = uc.reg_read(UC_X86_REG_CX), uc.reg_read(UC_X86_REG_DX)
            out.extend(uc.mem_read(seg * 16 + dx, cx)); uc.reg_write(UC_X86_REG_AX, cx)
        elif ah == 0x4C: uc.emu_stop()
        else: raise Exception('int21 %x' % ah)
    mu.hook_add(UC_HOOK_INSN, hin, None, 1, 0, UC_X86_INS_IN)
    mu.hook_add(UC_HOOK_INSN, hout, None, 1, 0, UC_X86_INS_OUT)
    mu.hook_add(UC_HOOK_INTR, hint)
    mu.emu_start(seg * 16 + 0x100, 0, count=60_000_000)
    return out.decode(), dma, log, mu.reg_read(UC_X86_REG_SP)


com = open(sys.argv[1], 'rb').read()
for irq_ok, dma_ok, seg, args in ((True, True, 0x1000, ''), (True, True, 0x1000, '5 1'), (False, False, 0x1000, '5 1'), (True, True, 0x2CF8, ' 7  0 ')):
    txt, dma, log, sp = run(com, irq_ok, dma_ok, seg, args)
    print('=== irq_ok=%s dma_ok=%s seg=%x args=%r' % (irq_ok, dma_ok, seg, args))
    print(txt)
    print('mode=%s mask=%x log=%s SP=%x' % (hex(dma['mode'] or 0), dma['mask'], log, sp))


