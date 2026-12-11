"""Hand-encoded 16-bit routine that routes ISA DMA channels to PC/PCI (the ISA slot).

Runs as a far procedure at F000:F860 (unused padding). Entry: DL = bitmap of channels set to
"Reserved" in setup (kept for the caller, not used). Channels 2 (FDC) and 4 (cascade) are never
touched; the Super I/O's FDC channel and, in ECP modes, its parallel port channel stay on LPC. All
other channels are set to PC/PCI in D31:F0 reg 90h (01b per channel).
Exit: does what the replaced caller code did (push dx / xor edx,edx / mov ebx,edx).
"""
import struct

ORG = 0xF860

J = {'jnc': 0x73, 'jz': 0x74, 'jnz': 0x75}

# Per-BIOS parameters (see PROFILES in build.py):
#   tokread   = F000 offset of the setup token reader (AX = token -> AX = value)
#   mode_tok  = parallel port mode token (2 / 4 = ECP modes)
#   ecp_tok   = ECP DMA channel token
_P = {'tokread': 0x7283, 'mode_tok': 0x3400, 'ecp_tok': 0x2462}   # 865GV00C defaults


def _w(v):
    return struct.pack('<H', v)


def _prog(p):
    return [
    'dmafix',
    b'\x66\x60',              # pushad
    b'\x9c',                  # pushf
    b'\xb3\xeb',              # mov bl, 0EBh   (all channels except ch2 / ch4)
    # --- setup tokens: parallel port mode (2/4 = ECP modes) and ECP DMA channel
    b'\xb8' + _w(p['mode_tok']),                  # mov ax, mode_tok
    b'\x9a' + _w(p['tokread']) + b'\x00\xf0',     # call far F000:tokread (get setup token -> AL)
    b'\x3c\x02',              # cmp al, 2
    ('jz', 'ecp'),
    b'\x3c\x04',              # cmp al, 4
    ('jnz', 'noecp'),
    'ecp',
    b'\xb8' + _w(p['ecp_tok']),                   # mov ax, ecp_tok
    b'\x9a' + _w(p['tokread']) + b'\x00\xf0',     # call far F000:tokread
    b'\x24\x07',              # and al, 7
    ('call', 'drop'),
    'noecp',
    b'\xfa',                  # cli
    b'\xba\x2e\x00',          # mov dx, 2Eh
    b'\xb0\x87',              # mov al, 87h
    b'\xee', b'\xee',         # out dx, al  x2  (enter config mode)
    b'\x32\xe4',              # xor ah, ah     (LDN 0 = FDC)
    ('call', 'sel_ldn'),
    ('call', 'act_dma'),
    ('jnc', 'n1'),
    ('call', 'drop'),
    'n1',
    b'\xb4\x01',              # mov ah, 1      (LDN 1 = parallel)
    ('call', 'sel_ldn'),
    b'\xb0\xf0',              # mov al, 0F0h   (mode register)
    ('call', 'rd'),
    b'\xa8\x02',              # test al, 2     (ECP modes 010/011/111)
    ('jz', 'n2'),
    ('call', 'act_dma'),
    ('jnc', 'n2'),
    ('call', 'drop'),
    'n2',
    b'\xb0\xaa',              # mov al, 0AAh
    b'\xee',                  # out dx, al     (exit config mode)
    b'\xb8\xff\xfc',          # mov ax, 0FCFFh (all LPC, ch4 = 00)
    b'\xb9\x01\x08',          # mov cx, 0801h  (CH = 8 channels, CL = bit 1)
    'lp',
    b'\xd0\xeb',              # shr bl, 1
    ('jnc', 'sk'),
    b'\x0f\xb3\xc8',          # btr ax, cx     (11b -> 01b = PC/PCI)
    'sk',
    b'\x80\xc1\x02',          # add cl, 2
    b'\xfe\xcd',              # dec ch
    ('jnz', 'lp'),
    b'\x8b\xd8',              # mov bx, ax
    b'\x66\xb8\x90\xf8\x00\x80',  # mov eax, 8000F890h
    b'\xba\xf8\x0c',          # mov dx, 0CF8h
    b'\x66\xef',              # out dx, eax
    b'\xb2\xfc',              # mov dl, 0FCh   (DX = 0CFCh)
    b'\x8b\xc3',              # mov ax, bx
    b'\xef',                  # out dx, ax
    b'\x9d',                  # popf
    b'\x66\x61',              # popad
    b'\x5b',                  # pop bx  (return IP)
    b'\x58',                  # pop ax  (return CS)
    b'\x52',                  # push dx (replaced 'push dx' of caller)
    b'\x50',                  # push ax
    b'\x53',                  # push bx
    b'\x66\x33\xd2',          # xor edx, edx
    b'\x66\x33\xdb',          # xor ebx, ebx
    b'\xcb',                  # retf
    'sel_ldn',                # AH = LDN, DX = 2Eh
    b'\xb0\x07', b'\xee', b'\x42', b'\x8a\xc4', b'\xee', b'\x4a', b'\xc3',
    'rd',                     # AL = index -> AL = data
    b'\xee', b'\x42', b'\xec', b'\x4a', b'\xc3',
    'act_dma',                # CF=1, AL=chan if LDN active and DMA select < 4
    b'\xb0\x30', ('call', 'rd'),
    b'\xa8\x01', ('jz', 'no'),
    b'\xb0\x74', ('call', 'rd'),
    b'\x24\x07',              # and al, 7
    b'\x3c\x04',              # cmp al, 4  -> CF = (al < 4)
    b'\xc3',
    'no',
    b'\xf8', b'\xc3',         # clc; ret
    'drop',                   # clear bit AL of BL
    b'\x51', b'\x8a\xc8', b'\xb0\x01', b'\xd2\xe0', b'\xf6\xd0', b'\x22\xd8', b'\x59', b'\xc3',
]


def _size(item):
    if isinstance(item, str):
        return 0
    if isinstance(item, bytes):
        return len(item)
    return 3 if item[0] == 'call' else 2


def assemble(org=ORG, **params):
    p = dict(_P, **params)
    PROG = _prog(p)
    labels = {}
    pc = org
    for it in PROG:
        if isinstance(it, str):
            labels[it] = pc
        pc += _size(it)
    out = bytearray()
    pc = org
    for it in PROG:
        sz = _size(it)
        if isinstance(it, bytes):
            out += it
        elif isinstance(it, tuple):
            tgt = labels[it[1]]
            rel = tgt - (pc + sz)
            if it[0] == 'call':
                out += b'\xe8' + (rel & 0xffff).to_bytes(2, 'little')
            else:
                assert -128 <= rel <= 127
                out += bytes([J[it[0]], rel & 0xff])
        pc += sz
    return bytes(out), labels


if __name__ == '__main__':
    import capstone  # only needed for the listing
    code, labels = assemble()
    print(len(code), code.hex())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    for i in md.disasm(code, ORG):
        print('%04x  %-16s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
