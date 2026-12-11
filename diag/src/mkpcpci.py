"""PCPCI.COM - ICH5 PC/PCI test for the W83628/W83629 ISA bridge.

usage:  PCPCI        report only
        PCPCI A / B  use PC/PCI pair A (normal) / B (GEN_CNTL bit 25)
        PCPCI D      turn off the DMA collection buffer (GEN_CNTL bit 2)
        PCPCI E      enable all W83628 ISA IRQs/DRQs (regs 71h-73h = 00)
Letters can be combined (PCPCI B E). The W83628 is hidden by GEN_CNTL bit 24; it is shown only
while it is read or written, with interrupts off.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm16 import assemble, sbytes
import capstone

BUF = 0x1000
ASM = f"""
start:
    cld
    mov di, {BUF}
    xor bp, bp
    mov si, 0x81
argl:
    lodsb
    cmp al, 13
    je argd
    or al, 0x20
    cmp al, 0x62
    jne arg1
    or bp, 1
arg1:
    cmp al, 0x61
    jne arg2
    or bp, 2
arg2:
    cmp al, 0x64
    jne arg3
    or bp, 8
arg3:
    cmp al, 0x65
    jne argl
    or bp, 4
    jmp argl
argd:
    mov si, s_hdr
    call puts
    cli
    mov bx, 0x00f8
    mov cl, 0xd0
    call cfgrd
    test bp, 1
    jz nob
    or eax, 0x02000000
    call cfgwr
nob:
    test bp, 2
    jz noa
    and eax, 0xfdffffff
    call cfgwr
noa:
    test bp, 8
    jz nod
    and eax, 0xfffffffb
    call cfgwr
nod:
    mov dword ptr [0x0ff4], eax
    and eax, 0xfeffffff
    call cfgwr
    mov bx, 0x0100
scn:
    xor cl, cl
    call cfgrd
    cmp eax, 0x06281050
    je found
    add bx, 8
    cmp bx, 0x0200
    jb scn
    mov si, s_nf
    call puts
    jmp wdone
found:
    test bp, 4
    jz noe
    mov cl, 0x70
    call cfgrd
    and eax, 0x000000ff
    call cfgwr
noe:
    mov si, s_w
    call puts
    mov al, bl
    shr al, 3
    call hex8
    call crlf
    call dump
wdone:
    mov bx, 0x00f8
    mov cl, 0xd0
    mov eax, dword ptr [0x0ff4]
    call cfgwr
    sti
    mov si, s_gen
    call puts
    mov cl, 0xd0
    call cfgrd
    call hex32
    call crlf
    mov si, s_dma
    call puts
    mov cl, 0x90
    call cfgrd
    call hex16
    call crlf
    mov si, s_gpio
    call puts
    mov cl, 0x58
    call cfgrd
    and ax, 0xffc0
    mov dx, ax
    in eax, dx
    call hex32
    call crlf
    mov cl, 0xd0
    call cfgrd
    mov si, s_b0
    test eax, 0x02000000
    jz pr
    mov si, s_b1
pr:
    call puts
    mov si, s_h0
    test eax, 0x01000000
    jz pr2
    mov si, s_h1
pr2:
    call puts
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, 1
    mov ah, 0x40
    int 0x21
    mov ax, 0x4c00
    int 0x21

cfgaddr:
    xor eax, eax
    mov ax, bx
    shl eax, 8
    mov al, cl
    and al, 0xfc
    or eax, 0x80000000
    mov dx, 0xcf8
    out dx, eax
    mov dl, 0xfc
    ret
cfgrd:
    call cfgaddr
    in eax, dx
    ret
cfgwr:
    push eax
    call cfgaddr
    pop eax
    out dx, eax
    ret

dump:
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
    lodsb
    test al, al
    jz puts_r
    stosb
    jmp puts
puts_r:
    ret

s_hdr: {sbytes('PCPCI 1.1 - ICH5 PC/PCI pair + W83628 check' + chr(13) + chr(10))}
s_nf: {sbytes('W83628 (1050:0628) not found on bus 1, even with HIDE_ISA lifted' + chr(13) + chr(10))}
s_w: {sbytes('W83628 config space (HIDE_ISA lifted temporarily), bus 01 dev ')}
s_gen: {sbytes('GEN_CNTL     (D31:F0 D0h) = ')}
s_dma: {sbytes('PCI_DMA_CFG  (D31:F0 90h) = ')}
s_gpio: {sbytes('GPIO_USE_SEL (GPIOBASE+0) = ')}
s_b0: {sbytes('bit 25 = 0: REQ5#/GNT5# are a normal PCI REQ/GNT pair' + chr(13) + chr(10))}
s_b1: {sbytes('bit 25 = 1: REQ5#/GNT5# act as PC/PCI REQB#/GNTB#' + chr(13) + chr(10))}
s_h0: {sbytes('bit 24 = 0: W83628 visible (HIDE_ISA off)' + chr(13) + chr(10))}
s_h1: {sbytes('bit 24 = 1: W83628 hidden (HIDE_ISA on)' + chr(13) + chr(10))}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0FF0, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('PCPCI.COM', len(code), 'bytes')

