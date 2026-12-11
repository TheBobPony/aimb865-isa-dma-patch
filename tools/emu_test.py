"""Emulate the patched hook site + routine from the *patched image* with mocked I/O and setup tokens."""
import sys, os, struct, itertools
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ami8
from unicorn import *
from unicorn.x86_const import *

#   usage: python tools/emu_test.py <patched image> [00C|008]
VERSIONS = {   # hook offset in SLAB, token reader F000 offset, mode token, ECP DMA token
    '00C': (0x1E156, 0x7283, 0x3400, 0x2462),
    '008': (0x1DDE6, 0x7173, 0x3400, 0x2466),
}
img = open(sys.argv[1], 'rb').read()
HOOK, TOKREAD, MODE_TOK, ECP_TOK = VERSIONS[sys.argv[2] if len(sys.argv) > 2 else '00C']
TR = 0xF0000 + TOKREAD
mods = ami8.walk(img)
slab = ami8.module_data(img, [m for m in mods if m['id'] == 0x1b][0])
seg0 = slab[0x2ea:0x2ea + 0x10000]
HOOKCODE = slab[HOOK:HOOK + 7]
assert seg0[0xF863:0xF865] == b'\xb3\xeb'           # routine: mov bl,0EBh (all channels)
assert HOOKCODE[0] == 0x9a


def run(dl, tok_mode, tok_ecp, sio):
    """sio: dict ldn -> {reg: val}"""
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    mu.mem_write(0xF0000, seg0)
    # stub token reader F000:TOKREAD -> 'retf' (value injected by hook)
    mu.mem_write(TR, b'\xcb')
    # caller stub at 2000:0100: <patched 7 bytes>; hlt
    caller = 0x20000 + 0x100
    mu.mem_write(caller, HOOKCODE + b'\xf4')
    mu.reg_write(UC_X86_REG_CS, 0x2000); mu.reg_write(UC_X86_REG_IP, 0x100)
    mu.reg_write(UC_X86_REG_SS, 0x3000); mu.reg_write(UC_X86_REG_SP, 0x1000)
    mu.reg_write(UC_X86_REG_EDX, 0x12340000 | dl)
    mu.reg_write(UC_X86_REG_EBX, 0xdeadbeef)
    mu.reg_write(UC_X86_REG_ESI, 0x11111111); mu.reg_write(UC_X86_REG_EDI, 0x22222222)
    mu.reg_write(UC_X86_REG_ECX, 0x33330000)
    st = {'idx': None, 'cfg': False, 'ldn': None, 'cf8': None, 'writes': [], 'keys': 0}

    def on_code(uc, addr, size, ud):
        if addr == TR:
            ax = uc.reg_read(UC_X86_REG_AX)
            v = {MODE_TOK: tok_mode, ECP_TOK: tok_ecp}[ax]
            uc.reg_write(UC_X86_REG_AX, v)
            fl = uc.reg_read(UC_X86_REG_EFLAGS)
            fl = (fl | 0x40) if v == 0 else (fl & ~0x40)
            uc.reg_write(UC_X86_REG_EFLAGS, fl)
    mu.hook_add(UC_HOOK_CODE, on_code, begin=TR, end=TR)

    def on_in(uc, port, size, ud):
        if port == 0x2f:
            assert st['cfg']
            if st['idx'] == 7:
                return st['ldn']
            return sio.get(st['ldn'], {}).get(st['idx'], 0xff)
        raise Exception('unexpected IN %x' % port)

    def on_out(uc, port, size, val, ud):
        if port == 0x2e:
            if val == 0x87 and not st['cfg']:
                st['keys'] += 1
                if st['keys'] == 2:
                    st['cfg'] = True
            elif val == 0xaa and st['cfg'] and st['idx'] is not None and False:
                pass
            else:
                if st['cfg'] and val == 0xaa:
                    st['cfg'] = False; st['keys'] = 0
                else:
                    st['idx'] = val
        elif port == 0x2f:
            assert st['cfg']
            if st['idx'] == 7:
                st['ldn'] = val
            else:
                raise Exception('SIO write to reg %x' % st['idx'])
        elif port == 0xcf8:
            st['cf8'] = val
        elif port == 0xcfc:
            st['writes'].append((st['cf8'], size, val))
        else:
            raise Exception('unexpected OUT %x' % port)
    mu.hook_add(UC_HOOK_INSN, on_in, None, 1, 0, UC_X86_INS_IN)
    mu.hook_add(UC_HOOK_INSN, on_out, None, 1, 0, UC_X86_INS_OUT)
    mu.emu_start(caller, caller + len(HOOKCODE), count=5000)
    sp = mu.reg_read(UC_X86_REG_SP)
    pushed = struct.unpack('<H', mu.mem_read(0x30000 + sp, 2))[0]
    assert sp == 0x1000 - 2, hex(sp)
    assert pushed == dl, (hex(pushed), hex(dl))
    assert mu.reg_read(UC_X86_REG_EDX) == 0 and mu.reg_read(UC_X86_REG_EBX) == 0
    assert mu.reg_read(UC_X86_REG_ESI) == 0x11111111 and mu.reg_read(UC_X86_REG_EDI) == 0x22222222
    assert mu.reg_read(UC_X86_REG_ECX) == 0x33330000
    assert not st['cfg'], 'SIO left in config mode'
    assert len(st['writes']) == 1 and st['writes'][0][0] == 0x8000F890 and st['writes'][0][1] == 2
    return st['writes'][0][2]


def expected(dl, tok_mode, tok_ecp, sio):
    dl = 0xEB                   # every channel except 2 and 4, whatever is Reserved
    keep = {2, 4}
    if tok_mode in (2, 4):
        keep.add(tok_ecp & 7)
    f = sio.get(0, {})
    if f.get(0x30, 0xff) & 1 and (f.get(0x74, 0xff) & 7) < 4:
        keep.add(f[0x74] & 7)
    p = sio.get(1, {})
    if p.get(0xf0, 0xff) & 2 and p.get(0x30, 0xff) & 1 and (p.get(0x74, 0xff) & 7) < 4:
        keep.add(p[0x74] & 7)
    v = 0xFCFF
    for ch in range(8):
        if dl >> ch & 1 and ch not in keep:
            v &= ~(2 << (2 * ch))
    return v


cases = 0
sios = [
    {0: {0x30: 1, 0x74: 2}, 1: {0x30: 1, 0xf0: 0x00, 0x74: 4}},   # SPP, no DMA
    {0: {0x30: 1, 0x74: 2}, 1: {0x30: 1, 0xf0: 0x02, 0x74: 3}},   # ECP on DMA3
    {0: {0x30: 1, 0x74: 2}, 1: {0x30: 1, 0xf0: 0x07, 0x74: 1}},   # ECP+EPP1.7 on DMA1
    {0: {0x30: 1, 0x74: 2}, 1: {0x30: 0, 0xf0: 0x02, 0x74: 3}},   # LPT disabled
    {0: {0x30: 1, 0x74: 2}, 1: {0x30: 1, 0xf0: 0x01, 0x74: 3}},   # EPP mode, stale DMA3 (not ECP)
]
for dl in range(256):
    if dl & 0x14:
        continue  # the BIOS bitmap only carries ch 0,1,3,5,6,7
    for tm, te in [(0, 3), (2, 3), (4, 1), (2, 0), (3, 3), (1, 0)]:
        for sio in sios:
            got = run(dl, tm, te, sio)
            exp = expected(dl, tm, te, sio)
            assert got == exp, (hex(dl), tm, te, sio, hex(got), hex(exp))
            cases += 1
print('all', cases, 'cases OK')
print('LPT SPP / disabled -> %04X (all but DMA2 on PC/PCI)' % run(0, 0, 3, sios[0]))
print('ECP on DMA3        -> %04X (DMA3 kept on LPC)' % run(0, 2, 3, sios[1]))
print('ECP+EPP on DMA1    -> %04X (DMA1 kept on LPC)' % run(0, 4, 1, sios[2]))
