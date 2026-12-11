"""Run PCIDUMP.COM in Unicorn with fake PCI / I/O / DOS so the output can be checked."""
import sys, struct
from unicorn import *
from unicorn.x86_const import *

com = open(sys.argv[1], 'rb').read()
SEG = 0x1000
mu = Uc(UC_ARCH_X86, UC_MODE_16)
mu.mem_map(0, 0x100000)
mu.mem_write(SEG * 16 + 0x100, com)
for r in (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS):
    mu.reg_write(r, SEG)
mu.reg_write(UC_X86_REG_SP, 0xFFFE)

# fake PCI config space: (bus,dev,fn) -> bytearray(256)
pci = {}
def dev(b, d, f, vid, did, hdr=0, extra=None):
    c = bytearray(256)
    struct.pack_into('<HH', c, 0, vid, did)
    c[0x0E] = hdr
    for k, v in (extra or {}).items():
        struct.pack_into('<I', c, k, v)
    for i in range(0x40, 0x100, 4):
        if i not in (extra or {}):
            struct.pack_into('<I', c, i, (b << 24) | (d << 16) | (f << 8) | i)
    pci[(b, d, f)] = c
dev(0, 0, 0, 0x8086, 0x2570)
dev(0, 2, 0, 0x8086, 0x2572)
for f in (0, 1, 2, 3, 7):
    dev(0, 29, f, 0x8086, 0x24D2 + f, hdr=0x80)
dev(0, 30, 0, 0x8086, 0x244E, hdr=0x01)
dev(0, 31, 0, 0x8086, 0x24D0, hdr=0x80, extra={0x58: 0x481, 0x90: 0x0000F4F7})
dev(0, 31, 1, 0x8086, 0x24DB)
dev(0, 31, 3, 0x8086, 0x24D3)
dev(2, 4, 0, 0x1283, 0x8888)
dev(2, 5, 0, 0x10EC, 0x8139)            # single-function: fns 1-7 must not be read
reads = {'cf8': 0}
sio = {'idx': 0, 'ldn': 0, 'cfg': False}
iolog = []

def hook_in(uc, port, size, ud):
    if port == 0xCFC:
        a = reads['cf8']
        b, d, f, r = (a >> 16) & 0xFF, (a >> 11) & 0x1F, (a >> 8) & 7, a & 0xFC
        assert a & 0x80000000
        reads.setdefault('n', 0); reads['n'] += 1
        if (b, d, f) == (2, 5, 1):
            reads['badfn'] = True
        c = pci.get((b, d, f))
        return struct.unpack_from('<I', c, r)[0] if c else 0xFFFFFFFF
    if 0x480 <= port < 0x4C0:
        return port - 0x480
    if port == 0x2F:
        return 0x52 if sio['idx'] == 0x20 else (sio['ldn'] << 4) | (sio['idx'] & 0x0F)
    return {0x4D0: 0x20, 0x4D1: 0x0E, 0x21: 0xB8, 0xA1: 0x8F}.get(port, 0xEE)

def hook_out(uc, port, size, val, ud):
    iolog.append((port, size, val))
    if port == 0xCF8:
        reads['cf8'] = val
    elif port == 0x2E:
        sio['idx'] = val
    elif port == 0x2F and sio['idx'] == 7:
        sio['ldn'] = val
    elif port not in (0x2E, 0x2F, 0xCF8):
        raise Exception('unexpected OUT %x' % port)

out = bytearray(); screen = []
def hook_int(uc, intno, ud):
    assert intno == 0x21, intno
    ah = uc.reg_read(UC_X86_REG_AH)
    fl = uc.reg_read(UC_X86_REG_EFLAGS) & ~1
    if ah == 0x3C:
        uc.reg_write(UC_X86_REG_AX, 5)
    elif ah == 0x40:
        assert uc.reg_read(UC_X86_REG_BX) == 5, 'bad handle'
        cx, dx = uc.reg_read(UC_X86_REG_CX), uc.reg_read(UC_X86_REG_DX)
        out.extend(uc.mem_read(SEG * 16 + dx, cx)); uc.reg_write(UC_X86_REG_AX, cx)
    elif ah == 0x3E:
        assert uc.reg_read(UC_X86_REG_BX) == 5
    elif ah == 0x09:
        dx = uc.reg_read(UC_X86_REG_DX); m = bytes(uc.mem_read(SEG * 16 + dx, 64))
        screen.append(m[:m.index(b'$')].decode())
    elif ah == 0x4C:
        uc.emu_stop(); ud['exit'] = uc.reg_read(UC_X86_REG_AL)
    else:
        raise Exception('int21 ah=%x' % ah)
    uc.reg_write(UC_X86_REG_EFLAGS, fl)

st = {}
mu.hook_add(UC_HOOK_INSN, hook_in, None, 1, 0, UC_X86_INS_IN)
mu.hook_add(UC_HOOK_INSN, hook_out, None, 1, 0, UC_X86_INS_OUT)
mu.hook_add(UC_HOOK_INTR, hook_int, st)
mu.emu_start(SEG * 16 + 0x100, 0, count=50_000_000)
txt = out.decode('latin1')
print(txt[:1500]); print('...'); print(txt[-1400:])
print('screen:', screen, 'exit:', st.get('exit'), 'bytes:', len(out), 'cfg reads:', reads['n'],
      'single-fn violation:', reads.get('badfn', False), 'SP:', hex(mu.reg_read(UC_X86_REG_SP)))
print('functions dumped:', txt.count('PCI '), 'expected', len(pci))
