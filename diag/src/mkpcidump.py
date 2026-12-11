"""PCIDUMP.COM - read-only hardware dump into PCIDUMP.TXT.

Dumps the config space of every PCI function on buses 0-7, ICH5 GPIO, ELCR and 8259 masks, and
the Super I/O registers at 2Eh (global and per logical device). Only reads, apart from the Super
I/O config-mode writes the BIOS itself does.
"""
import sys, keystone

BUF = 0x1000
SIOIDX = [0x30, 0x60, 0x61, 0x62, 0x63, 0x70, 0x72, 0x74, 0x75, 0xF0, 0xF1, 0xF2, 0xF3]


def sbytes(s):
    return '.byte ' + ','.join(str(b) for b in s.encode('latin1') + b'\0')


ASM = f"""
start:
    cld
    mov ah, 0x3c
    xor cx, cx
    mov dx, fname
    int 0x21
    jnc fopen_ok
    mov dx, s_err
    mov ah, 9
    int 0x21
    mov ax, 0x4c01
    int 0x21
fopen_ok:
    mov word ptr [0x0ff0], ax
    mov di, {BUF}
    mov si, s_hdr
    call puts

    xor bx, bx
scan:
    xor cl, cl
    call cfgrd
    cmp ax, 0xffff
    je absent
    call dumpfn
    call chkflush
    test bl, 7
    jnz nextfn
    mov cl, 0x0c
    call cfgrd
    test eax, 0x00800000
    jnz nextfn
    or bl, 7
    jmp nextfn
absent:
    test bl, 7
    jnz nextfn
    or bl, 7
nextfn:
    inc bx
    cmp bx, 0x800
    jb scan

    mov si, s_gpio
    call puts
    mov bx, 0x00f8
    mov cl, 0x58
    call cfgrd
    and ax, 0xffc0
    mov si, ax
    call hex16
    call crlf
    mov bp, 64
    call iodump

    mov si, s_elcr
    call puts
    mov dx, 0x4d0
    in al, dx
    call hex8
    mov al, 32
    stosb
    mov dx, 0x4d1
    in al, dx
    call hex8
    mov si, s_pic
    call puts
    in al, 0x21
    call hex8
    mov al, 32
    stosb
    in al, 0xa1
    call hex8
    call crlf

    mov si, s_sio
    call puts
    cli
    mov dx, 0x2e
    mov al, 0x87
    out dx, al
    out dx, al
    mov bl, 0x20
sio_g:
    mov al, bl
    call sio_rd
    call sphex
    inc bl
    cmp bl, 0x30
    jb sio_g
    call crlf
    xor bl, bl
sio_l:
    mov al, 7
    mov dx, 0x2e
    out dx, al
    inc dx
    mov al, bl
    out dx, al
    mov si, s_ldn
    call puts
    mov al, bl
    call hex8
    mov al, 58
    stosb
    mov si, sioidx
sio_i:
    lodsb
    test al, al
    jz sio_e
    call sio_rd
    call sphex
    jmp sio_i
sio_e:
    call crlf
    inc bl
    cmp bl, 0x0c
    jb sio_l
    mov dx, 0x2e
    mov al, 0xaa
    out dx, al
    sti
    mov si, s_end
    call puts

    call flush
    mov bx, word ptr [0x0ff0]
    mov ah, 0x3e
    int 0x21
    mov dx, s_done
    mov ah, 9
    int 0x21
    mov ax, 0x4c00
    int 0x21

cfgrd:
    xor eax, eax
    mov ax, bx
    shl eax, 8
    mov al, cl
    and al, 0xfc
    or eax, 0x80000000
    mov dx, 0xcf8
    out dx, eax
    mov dl, 0xfc
    in eax, dx
    ret

dumpfn:
    mov si, s_pci
    call puts
    mov al, bh
    call hex8
    mov al, 58
    stosb
    mov al, bl
    shr al, 3
    call hex8
    mov al, 46
    stosb
    mov al, bl
    and al, 7
    add al, 48
    stosb
    call crlf
    xor cl, cl
d_line:
    test cl, 0x0f
    jnz d_noh
    mov ax, 0x2020
    stosw
    mov al, cl
    call hex8
    mov al, 58
    stosb
d_noh:
    call cfgrd
    mov ch, 4
d_b:
    call sphex
    shr eax, 8
    dec ch
    jnz d_b
    add cl, 4
    test cl, 0x0f
    jnz d_cont
    call crlf
d_cont:
    test cl, cl
    jnz d_line
    ret

iodump:
io_l:
    mov ax, si
    test al, 0x0f
    jnz io_n
    mov ax, 0x2020
    stosw
    mov ax, si
    call hex16
    mov al, 58
    stosb
io_n:
    mov dx, si
    in al, dx
    call sphex
    inc si
    dec bp
    mov ax, si
    test al, 0x0f
    jnz io_c
    call crlf
io_c:
    test bp, bp
    jnz io_l
    ret

sio_rd:
    mov dx, 0x2e
    out dx, al
    inc dx
    in al, dx
    ret

sphex:
    push ax
    mov al, 32
    stosb
    pop ax
hex8:
    push ax
    shr al, 4
    call nib
    pop ax
    push ax
    and al, 0x0f
    call nib
    pop ax
    ret
nib:
    add al, 48
    cmp al, 57
    jbe nib_ok
    add al, 7
nib_ok:
    stosb
    ret
hex16:
    xchg al, ah
    call hex8
    xchg al, ah
    jmp hex8

crlf:
    push ax
    mov ax, 0x0a0d
    stosw
    pop ax
    ret

puts:
    lodsb
    test al, al
    jz puts_r
    stosb
    jmp puts
puts_r:
    ret

chkflush:
    cmp di, {BUF + 0xA000}
    jb cf_r
    call flush
cf_r:
    ret

flush:
    push bx
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, word ptr [0x0ff0]
    mov ah, 0x40
    int 0x21
    mov di, {BUF}
    pop bx
    ret

fname: .byte 80,67,73,68,85,77,80,46,84,88,84,0
s_err: .byte 67,97,110,110,111,116,32,99,114,101,97,116,101,32,80,67,73,68,85,77,80,46,84,88,84,13,10,36
s_done: .byte 87,114,111,116,101,32,80,67,73,68,85,77,80,46,84,88,84,13,10,36
s_hdr: {sbytes('PCIDUMP 1.0 (AIMB-865 ISA DMA)' + chr(13) + chr(10))}
s_pci: {sbytes('PCI ')}
s_gpio: {sbytes('GPIOBASE ')}
s_elcr: {sbytes('ELCR 4D0/4D1: ')}
s_pic: {sbytes('  PIC mask 21/A1: ')}
s_sio: {sbytes('SIO 2E glob 20-2F:')}
s_ldn: {sbytes('LDN ')}
s_end: {sbytes('END' + chr(13) + chr(10))}
sioidx: .byte {','.join(str(x) for x in SIOIDX)},0
"""

import re, struct, capstone
# Keystone's 16-bit mode emits 32-bit calls/rets/jumps, so branches, ret and data are encoded
# here; Keystone does the other instructions, checked for stray 66h/67h prefixes.
ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_16)
JCC = {'jz': 0x84, 'je': 0x84, 'jnz': 0x85, 'jne': 0x85, 'jb': 0x82, 'jc': 0x82,
       'jnc': 0x83, 'jae': 0x83, 'jbe': 0x86}


def assemble(src, org=0x100):
    items = []
    for ln in src.splitlines():
        l = ln.strip()
        m = re.match(r'^(\w+):\s*(.*)$', l)
        if m:
            items.append(('label', m.group(1)))
            l = m.group(2).strip()
        if l:
            items.append(('ins', l))
    labels = {}
    names = {v for k, v in items if k == 'label'}
    for npass in range(3):
        pc, out = org, bytearray()
        for kind, v in items:
            if kind == 'label':
                labels[v] = pc
                continue
            op = v.split()[0]
            tgt = v.split()[1] if len(v.split()) > 1 else None
            if op == '.byte':
                b = bytes(int(x, 0) for x in v[5:].split(','))
            elif op == 'ret':
                b = b'\xc3'
            elif op in ('call', 'jmp'):
                assert tgt in names, v
                rel = labels.get(tgt, pc) - (pc + 3)
                b = bytes([0xE8 if op == 'call' else 0xE9]) + struct.pack('<h', rel)
            elif op in JCC:
                assert tgt in names, v
                rel = labels.get(tgt, pc) - (pc + 4)
                b = bytes([0x0F, JCC[op]]) + struct.pack('<h', rel)
            else:
                s = re.sub(r'\b([A-Za-z_]\w*)\b', lambda mm: '0x%04x' % labels.get(mm.group(1), 0x1234)
                           if mm.group(1) in names else mm.group(1), v)
                b = bytes(ks.asm(s, pc)[0])
                wide = re.search(r'\be[a-d]x\b|\be[sd]i\b|\besp\b|\bebp\b', s)
                if not wide:
                    assert b[0] not in (0x66, 0x67), (v, b.hex())
            out += b
            pc += len(b)
    return bytes(out)


code = assemble(ASM)
# show a disassembly listing for review
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
assert 0x100 + len(code) < 0x0FF0, hex(len(code))
open(sys.argv[1], 'wb').write(code)
print('PCIDUMP.COM', len(code), 'bytes')

