"""PNPDMA.COM - set the DMA/IRQ of an ISA PnP Sound Blaster 16 (CSN 1, logical device 0).

usage: PNPDMA <dma16> [dma8] [irq] [csn]     e.g. PNPDMA 5 1 5
  Deactivates the audio device, writes the new DMA (and IRQ) settings, re-activates it and shows
  SB16 mixer 80h/81h before and after. The setting lasts until the next reset.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm16 import assemble, sbytes
import capstone

BUF = 0x1000
S = sbytes
NL = chr(13) + chr(10)
KEY = [0x6A, 0xB5, 0xDA, 0xED, 0xF6, 0xFB, 0x7D, 0xBE, 0xDF, 0x6F, 0x37, 0x1B, 0x0D, 0x86, 0xC3, 0x61,
       0xB0, 0x58, 0x2C, 0x16, 0x8B, 0x45, 0xA2, 0xD1, 0xE8, 0x74, 0x3A, 0x9D, 0xCE, 0xE7, 0x73, 0x39]

ASM = f"""
start:
    cld
    mov di, {BUF}
    mov si, s_hdr
    call puts
    mov si, 0x81
    call getnum
    mov word ptr [0x0f00], ax
    call getnum
    mov word ptr [0x0f02], ax
    call getnum
    mov word ptr [0x0f04], ax
    call getnum
    cmp ax, 0xffff
    jne csn_ok
    mov ax, 1
csn_ok:
    mov word ptr [0x0f06], ax
    cmp word ptr [0x0f00], 0xffff
    jne args_ok
    mov si, s_usage
    call puts
    jmp outp
args_ok:
    mov si, s_before
    call puts
    call showmix
    cli
    mov dx, 0x279
    xor al, al
    out dx, al
    out dx, al
    mov si, key
    mov cx, 32
key_l:
    lodsb
    out dx, al
    loop key_l
    mov al, 3
    mov ah, byte ptr [0x0f06]
    call pw
    mov al, 7
    xor ah, ah
    call pw
    mov al, 0x30
    xor ah, ah
    call pw
    mov al, 0x75
    mov ah, byte ptr [0x0f00]
    call pw
    cmp word ptr [0x0f02], 0xffff
    je no8
    mov al, 0x74
    mov ah, byte ptr [0x0f02]
    call pw
no8:
    cmp word ptr [0x0f04], 0xffff
    je noirq
    mov al, 0x70
    mov ah, byte ptr [0x0f04]
    call pw
    mov al, 0x71
    mov ah, 2
    call pw
noirq:
    mov al, 0x30
    mov ah, 1
    call pw
    mov al, 2
    mov ah, 2
    call pw
    sti
    mov dx, 0x226
    mov al, 1
    out dx, al
    mov cx, 200
dl1:
    in al, 0x61
    loop dl1
    xor al, al
    out dx, al
    mov si, s_after
    call puts
    call showmix
    mov si, s_note
    call puts
outp:
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, 1
    mov ah, 0x40
    int 0x21
    mov ax, 0x4c00
    int 0x21

pw:
    mov dx, 0x279
    out dx, al
    mov dx, 0xa79
    mov al, ah
    out dx, al
    ret

showmix:
    mov si, s_m80
    call puts
    mov al, 0x80
    call mixrd
    call hex8
    mov si, s_m81
    call puts
    mov al, 0x81
    call mixrd
    call hex8
    jmp crlf

mixrd:
    mov dx, 0x224
    out dx, al
    inc dx
    in al, dx
    ret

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

key: .byte {','.join(str(k) for k in KEY)}
s_hdr: {S('PNPDMA 1.0 - set ISA PnP SB16 (CSN 1, LDN 0) DMA/IRQ' + NL)}
s_usage: {S('usage: PNPDMA <dma16> [dma8] [irq] [csn]   e.g. PNPDMA 5   or   PNPDMA 5 1 5' + NL)}
s_before: {S('before: ')}
s_after: {S('after:  ')}
s_m80: {S('mixer 80h (IRQ: 01=2/9 02=5 04=7 08=10) = ')}
s_m81: {S('  81h (DMA: 01=0 02=1 08=3 20=5 40=6 80=7) = ')}
s_note: {S('If 81h did not change, the card may have another CSN: try PNPDMA 5 3 7 2' + NL)}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('PNPDMA.COM', len(code), 'bytes')

