"""DMA8X.COM - does 16-bit sound over 8-bit DMA (ViBRA16X) move the right number of bytes?

usage: DMA8X [a] [b]   (the card's two 8-bit channels, default 1 and 3)
Both channels get a 1024-byte DMA window; the remaining count shows how many bytes moved:
03FF = unused, 01FF = 512 (right for 16-bit), 02FF = 256 (right for 8-bit).
Tests: R16 = 16-bit record, P16 = 16-bit playback (x3), P8 = 8-bit playback (x3).
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm16 import assemble, sbytes
import capstone

BUF = 0x1000
S = sbytes
NL = chr(13) + chr(10)

ASM = f"""
start:
    cld
    mov di, {BUF}
    mov si, s_hdr
    call puts
    mov byte ptr [0x0f11], 0
    mov si, 0x81
    call getnum
    cmp ax, 0xffff
    jne a1ok
    mov ax, 1
a1ok:
    mov byte ptr [0x0f20], al
    call getnum
    cmp ax, 0xffff
    jne a2ok
    mov ax, 3
a2ok:
    mov byte ptr [0x0f21], al
    mov ah, 0x4a
    mov bx, 0x1000
    int 0x21
    mov ah, 0x48
    mov bx, 0x3000
    int 0x21
    jnc memok
    mov si, s_nomem
    call puts
    jmp outp
memok:
    movzx eax, ax
    shl eax, 4
    add eax, 0x1ffff
    and eax, 0xfffe0000
    mov dword ptr [0x0f08], eax
    mov si, s_area
    call puts
    rol eax, 16
    call hex16
    rol eax, 16
    call hex16
    mov si, s_chs
    call puts
    mov al, byte ptr [0x0f20]
    call hex8
    mov al, 32
    stosb
    mov al, byte ptr [0x0f21]
    call hex8
    call crlf
    shr eax, 4
    mov fs, ax
    cli
    call dspreset
    mov si, s_rst
    call puts
    call hex8
    call crlf
    cmp al, 0xaa
    jne finish
    mov al, 0x3d
    call mixrd
    mov byte ptr [0x0f12], al
    mov al, 0x3e
    call mixrd
    mov byte ptr [0x0f13], al
    mov al, 0x3d
    xor ah, ah
    call mixwr
    mov al, 0x3e
    xor ah, ah
    call mixwr

    mov al, 0xa5
    call fill
    mov al, 0x42
    call setrate
    mov bh, 0x44
    call progboth
    mov si, s_r16
    call puts
    mov al, 0xb8
    call dspwr
    mov al, 0x10
    call dspwr
    mov al, 0xff
    call dspwr
    xor al, al
    call dspwr
    call waitdone
    mov si, s_da
    call puts
    mov si, 0x8000
    call dump32
    mov si, s_db
    call puts
    mov si, 0xc000
    call dump32

    mov si, s_p16
    call puts
    mov byte ptr [0x0f22], 3
p16l:
    call dspreset
    xor al, al
    call fill
    mov al, 0x41
    call setrate
    mov bh, 0x48
    call progboth
    mov al, 0xb0
    call dspwr
    mov al, 0x10
    call dspwr
    mov al, 0xff
    call dspwr
    xor al, al
    call dspwr
    call waitdone
    dec byte ptr [0x0f22]
    jnz p16l

    mov si, s_p8
    call puts
    mov byte ptr [0x0f22], 3
p8l:
    call dspreset
    mov al, 0x80
    call fill
    mov al, 0x41
    call setrate
    mov bh, 0x48
    call progboth
    mov al, 0xc0
    call dspwr
    xor al, al
    call dspwr
    mov al, 0xff
    call dspwr
    xor al, al
    call dspwr
    call waitdone
    dec byte ptr [0x0f22]
    jnz p8l

finish:
    mov al, 0x3d
    mov ah, byte ptr [0x0f12]
    call mixwr
    mov al, 0x3e
    mov ah, byte ptr [0x0f13]
    call mixwr
    call dspreset
    sti
    mov si, s_to
    call puts
    mov al, byte ptr [0x0f11]
    call hex8
    call crlf
outp:
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, 1
    mov ah, 0x40
    int 0x21
    mov ax, 0x4c00
    int 0x21

progboth:
    mov bl, byte ptr [0x0f20]
    mov si, 0x8000
    call prog8
    mov bl, byte ptr [0x0f21]
    mov si, 0xc000
    jmp prog8

prog8:
    mov al, bl
    or al, 4
    out 0x0a, al
    xor al, al
    out 0x0c, al
    mov al, bl
    or al, bh
    out 0x0b, al
    movzx dx, bl
    shl dx, 1
    mov ax, si
    out dx, al
    mov al, ah
    out dx, al
    inc dx
    mov al, 0xff
    out dx, al
    mov al, 3
    out dx, al
    movzx si, bl
    add si, page8
    mov dl, byte ptr [si]
    xor dh, dh
    mov al, byte ptr [0x0f0a]
    out dx, al
    mov al, bl
    out 0x0a, al
    ret

rem8:
    mov al, bl
    or al, 4
    out 0x0a, al
    xor al, al
    out 0x0c, al
    movzx dx, bl
    shl dx, 1
    inc dx
    in al, dx
    mov ah, al
    in al, dx
    xchg al, ah
    ret

waitdone:
    mov bp, 64
wd_o:
    mov cx, 0xffff
wd_i:
    mov al, 0x82
    call mixrd
    test al, 3
    jnz wd_got
    loop wd_i
    dec bp
    jnz wd_o
wd_got:
    push ax
    mov si, s_82
    call puts
    pop ax
    call hex8
    mov dx, 0x22e
    in al, dx
    inc dx
    in al, dx
    mov si, s_rema
    call puts
    mov bl, byte ptr [0x0f20]
    call rem8
    call hex16
    mov si, s_remb
    call puts
    mov bl, byte ptr [0x0f21]
    call rem8
    call hex16
    jmp crlf

fill:
    push di
    push es
    mov bx, fs
    mov es, bx
    xor di, di
    mov ah, al
    mov cx, 0x8000
    rep stosw
    pop es
    pop di
    ret

dump32:
    mov cx, 32
dump_l:
    mov al, byte ptr fs:[si]
    call sphex
    inc si
    loop dump_l
    jmp crlf

setrate:
    call dspwr
    mov al, 0x2b
    call dspwr
    mov al, 0x11
    jmp dspwr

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
    or byte ptr [0x0f11], 1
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
    or byte ptr [0x0f11], 2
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

mixrd:
    mov dx, 0x224
    out dx, al
    inc dx
    in al, dx
    ret

mixwr:
    mov dx, 0x224
    out dx, al
    inc dx
    mov al, ah
    out dx, al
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

page8: .byte 0x87,0x83,0x81,0x82
s_hdr: {S('DMA8X 1.0 - 16-bit sound over 8-bit DMA: byte count / alignment probe' + NL + 'remaining 03FF = channel unused, 01FF = 512 bytes moved, 02FF = 256 moved' + NL)}
s_nomem: {S('Not enough free conventional memory (need 192 KB)' + NL)}
s_area: {S('Test area: ')}
s_chs: {S('  channels a/b: ')}
s_rst: {S('DSP reset (AA = ok): ')}
s_r16: {S('R16 16-bit record 256 samples (expect 512 bytes):' + NL)}
s_da: {S('  a +8000:')}
s_db: {S('  b +C000:')}
s_p16: {S('P16 16-bit playback 256 samples (expect 01FF on one channel):' + NL)}
s_p8: {S('P8  8-bit playback 256 samples (expect 02FF on one channel):' + NL)}
s_82: {S('  mixer 82h ')}
s_rema: {S('  remaining a ')}
s_remb: {S('  b ')}
s_to: {S('DSP timeouts (1=write 2=read): ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('DMA8X.COM', len(code), 'bytes')
