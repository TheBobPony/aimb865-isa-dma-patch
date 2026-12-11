"""SBTEST.COM - test the ISA IRQ and 8-bit DMA path with a Sound Blaster 16 at 220h.

1. DSP reset and version; mixer 80h/81h show the IRQ and DMA the card uses.
2. IRQ: DSP command F2h raises the card's IRQ; the 8259 IRR shows if it arrived.
3. DMA: plays 256 bytes of silence (DSP 14h) and shows the 8237 status and remaining count.
Never writes RAM by DMA. Output to stdout.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm16 import assemble, sbytes
import capstone

BUF = 0x1000
DMABUF = 0x3000          # 2 x 256 bytes reserved; second half used if the first crosses a 64K page
VARS = 0x0FE0            # [0FE0] dmach  [0FE2] status OR  [0FE4] timeout flag  [0FE6] irq mask bit


def S(s):
    return sbytes(s)


ASM = f"""
start:
    cld
    mov di, {BUF}
    mov si, s_hdr
    call puts
    mov word ptr [0x0fe4], 0
    cli
    call dspreset
    mov si, s_rst
    call puts
    call hex8
    call crlf
    cmp al, 0xaa
    jne fin
    mov al, 0xe1
    call dspwr
    call dsprd
    mov si, s_ver
    call puts
    call hex8
    mov al, 46
    stosb
    call dsprd
    call hex8
    call crlf

    mov si, s_m80
    call puts
    mov al, 0x80
    call mixrd
    mov bl, al
    call hex8
    mov si, s_m81
    call puts
    mov al, 0x81
    call mixrd
    mov bh, al
    call hex8
    call crlf
    mov si, 0x81
    call getnum
    cmp ax, 0xffff
    je noirq
    mov ah, 0x02
    cmp al, 5
    je irqset
    mov ah, 0x04
    cmp al, 7
    je irqset
    mov ah, 0x08
    cmp al, 10
    je irqset
    mov ah, 0x01
irqset:
    mov al, 0x80
    call mixwr
noirq:
    call getnum
    cmp ax, 0xffff
    je nodma
    mov ah, 0x01
    cmp al, 0
    je dmaset
    mov ah, 0x02
    cmp al, 1
    je dmaset
    mov ah, 0x08
dmaset:
    mov al, bh
    and al, 0xe0
    or ah, al
    mov al, 0x81
    call mixwr
nodma:
    mov si, s_set
    call puts
    mov al, 0x80
    call mixrd
    mov bl, al
    call hex8
    mov si, s_m81
    call puts
    mov al, 0x81
    call mixrd
    mov bh, al
    call hex8
    call crlf

    mov si, s_irqt
    call puts
    call irrs
    mov al, 0xf2
    call dspwr
    mov cx, 20000
    call delay
    mov si, s_irra
    call puts
    call irrs
    mov si, s_m82
    call puts
    mov al, 0x82
    call mixrd
    call hex8
    call crlf
    mov dx, 0x22e
    in al, dx
    mov cx, 20000
    call delay
    mov si, s_irrk
    call puts
    call irrs
    call crlf

    xor ax, ax
    test bh, 1
    jnz chok
    inc ax
    test bh, 2
    jnz chok
    mov al, 3
    test bh, 8
    jnz chok
    mov si, s_noch
    call puts
    jmp fin
chok:
    mov word ptr [0x0fe0], ax
    mov si, s_dmat
    call puts
    add al, 48
    stosb
    call crlf

    xor eax, eax
    mov ax, cs
    shl eax, 4
    add eax, {DMABUF}
    mov edx, eax
    and edx, 0xffff
    cmp edx, 0xff00
    jb nocross
    add eax, 0x100
nocross:
    mov dword ptr [0x0fe8], eax
    mov esi, eax
    push di
    mov di, si
    and di, 0x0f
    mov edx, esi
    shr edx, 4
    push es
    mov es, dx
    mov cx, 256
    mov al, 0x80
    rep stosb
    pop es
    pop di
    mov si, s_phys
    call puts
    mov eax, dword ptr [0x0fe8]
    call hex32
    call crlf

    mov bx, word ptr [0x0fe0]
    mov al, bl
    or al, 4
    out 0x0a, al
    xor al, al
    out 0x0c, al
    mov al, bl
    or al, 0x48
    out 0x0b, al
    mov dx, bx
    shl dx, 1
    mov eax, dword ptr [0x0fe8]
    out dx, al
    mov al, ah
    out dx, al
    push dx
    mov si, pagetab
    add si, bx
    mov dl, byte ptr [si]
    xor dh, dh
    mov eax, dword ptr [0x0fe8]
    shr eax, 16
    out dx, al
    pop dx
    inc dx
    xor al, al
    out 0x0c, al
    mov al, 0xff
    out dx, al
    xor al, al
    out dx, al
    in al, 0x08
    mov al, bl
    out 0x0a, al

    mov al, 0x40
    call dspwr
    mov al, 0xa5
    call dspwr
    mov al, 0x14
    call dspwr
    mov al, 0xff
    call dspwr
    xor al, al
    call dspwr

    mov byte ptr [0x0fe2], 0
    mov bp, 48
poll_o:
    mov cx, 0xffff
poll_i:
    in al, 0x08
    or byte ptr [0x0fe2], al
    loop poll_i
    dec bp
    jnz poll_o

    mov si, s_st
    call puts
    mov al, byte ptr [0x0fe2]
    call hex8
    call crlf
    mov bx, word ptr [0x0fe0]
    mov dx, bx
    shl dx, 1
    inc dx
    xor al, al
    out 0x0c, al
    in al, dx
    mov ah, al
    in al, dx
    xchg al, ah
    mov si, s_cnt
    call puts
    call hex16
    call crlf
    mov si, s_m82
    call puts
    mov al, 0x82
    call mixrd
    call hex8
    mov si, s_irr2
    call puts
    call irrs
    call crlf
    mov dx, 0x22e
    in al, dx
    mov al, bl
    or al, 4
    out 0x0a, al
    call dspreset

fin:
    mov si, s_to
    call puts
    mov al, byte ptr [0x0fe4]
    call hex8
    call crlf
    sti
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, 1
    mov ah, 0x40
    int 0x21
    mov ax, 0x4c00
    int 0x21

irrs:
    push ax
    mov si, s_m
    call puts
    mov al, 0x0a
    out 0x20, al
    in al, 0x20
    call hex8
    mov si, s_s
    call puts
    mov al, 0x0a
    out 0xa0, al
    in al, 0xa0
    call hex8
    pop ax
    ret

delay:
    in al, 0x61
    loop delay
    ret

dspwr:
    push cx
    push ax
    mov dx, 0x22c
    mov cx, 0xffff
dw_w:
    in al, dx
    test al, 0x80
    jz dw_ok
    loop dw_w
    or byte ptr [0x0fe4], 1
dw_ok:
    pop ax
    out dx, al
    pop cx
    ret

dsprd:
    push cx
    mov dx, 0x22e
    mov cx, 0xffff
dr_w:
    in al, dx
    test al, 0x80
    jnz dr_ok
    loop dr_w
    or byte ptr [0x0fe4], 2
    mov al, 0xff
    pop cx
    ret
dr_ok:
    mov dx, 0x22a
    in al, dx
    pop cx
    ret

dspreset:
    mov dx, 0x226
    mov al, 1
    out dx, al
    mov cx, 200
    call delay
    xor al, al
    out dx, al
    mov cx, 200
    call delay
    jmp dsprd

getnum:
    lodsb
    cmp al, 32
    je getnum
    sub al, 48
    cmp al, 9
    ja gn_none
    xor ah, ah
    mov cx, ax
gn_loop:
    lodsb
    sub al, 48
    cmp al, 9
    ja gn_end
    xor ah, ah
    push ax
    mov ax, cx
    mov dx, 10
    mul dx
    pop dx
    add ax, dx
    mov cx, ax
    jmp gn_loop
gn_end:
    dec si
    mov ax, cx
    ret
gn_none:
    dec si
    mov ax, 0xffff
    ret

mixwr:
    mov dx, 0x224
    out dx, al
    inc dx
    mov al, ah
    out dx, al
    ret

mixrd:
    mov dx, 0x224
    out dx, al
    inc dx
    in al, dx
    ret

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
hex32:
    rol eax, 16
    call hex16
    rol eax, 16
    jmp hex16
crlf:
    push ax
    mov ax, 0x0a0d
    stosw
    pop ax
    ret
puts:
    push ax
puts_l:
    lodsb
    test al, al
    jz puts_r
    stosb
    jmp puts_l
puts_r:
    pop ax
    ret

pagetab: .byte 0x87,0x83,0x81,0x82
s_hdr: {S('SBTEST 1.1 - SB16 at 220h: ISA IRQ + 8-bit DMA path probe' + chr(13) + chr(10))}
s_set: {S('Mixer after set:      ')}
s_rst: {S('DSP reset (AA = ok): ')}
s_ver: {S('DSP version: ')}
s_m80: {S('Mixer 80h IRQ select: ')}
s_m81: {S('  81h DMA select: ')}
s_irqt: {S('IRQ test  before:')}
s_irra: {S(chr(13) + chr(10) + '  after F2h: ')}
s_irrk: {S(chr(13) + chr(10) + '  after ack: ')}
s_m82: {S('  mixer 82h IRQ status: ')}
s_m: {S(' PIC1 IRR=')}
s_s: {S(' PIC2 IRR=')}
s_noch: {S('No 8-bit DMA channel selected in mixer 81h' + chr(13) + chr(10))}
s_dmat: {S('DMA test on 8-bit channel ')}
s_phys: {S('  buffer phys addr: ')}
s_st: {S('  8237 status (08h) OR of all reads: ')}
s_cnt: {S('  remaining count (FFFF = all 256 bytes moved, 00FF = none): ')}
s_irr2: {S(chr(13) + chr(10) + '  after DMA:')}
s_to: {S('DSP timeouts (1=write 2=read): ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < VARS, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('SBTEST.COM', len(code), 'bytes')



