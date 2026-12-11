"""DMA16.COM - check 16-bit vs 8-bit ISA DMA recording through the PC/PCI bridge.

Records 256 samples of silence (inputs muted) from an SB16 at 220h: 16-bit (DSP B8h) on the
card's 16-bit channel to offset 8000h, and 8-bit (DSP C8h) on its 8-bit channel to offset C000h.
The 64 KB buffer is pre-filled with A5h, so the report shows which bytes changed and where
(expected place, offset 4000h for an unshifted word address, or anywhere else).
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
    call hex32
    call crlf
    shr eax, 4
    mov fs, ax
    call fill
    cli
    call dspreset
    mov si, s_rst
    call puts
    call hex8
    call crlf
    cmp al, 0xaa
    jne finish
    mov si, s_m80
    call puts
    mov al, 0x80
    call mixrd
    call hex8
    mov si, s_m81
    call puts
    mov al, 0x81
    call mixrd
    mov byte ptr [0x0f14], al
    call hex8
    call crlf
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
    call setrate

    mov bh, byte ptr [0x0f14]
    mov bx, 1
    test byte ptr [0x0f14], 0x20
    jnz c16
    mov bx, 2
    test byte ptr [0x0f14], 0x40
    jnz c16
    mov bx, 3
    test byte ptr [0x0f14], 0x80
    jnz c16
    mov si, s_no16
    call puts
    jmp t8
c16:
    mov si, s_t16
    call puts
    mov al, bl
    add al, 0x34
    stosb
    call crlf
    mov al, bl
    or al, 4
    out 0xd4, al
    xor al, al
    out 0xd8, al
    mov al, bl
    or al, 0x44
    out 0xd6, al
    mov dx, bx
    shl dx, 2
    add dx, 0xc0
    mov eax, dword ptr [0x0f08]
    add eax, 0x8000
    shr eax, 1
    out dx, al
    mov al, ah
    out dx, al
    push dx
    mov si, page16
    add si, bx
    mov dl, byte ptr [si]
    xor dh, dh
    mov eax, dword ptr [0x0f08]
    shr eax, 16
    and al, 0xfe
    out dx, al
    pop dx
    add dx, 2
    xor al, al
    out 0xd8, al
    mov al, 0xff
    out dx, al
    xor al, al
    out dx, al
    in al, 0xd0
    mov al, bl
    out 0xd4, al
    mov al, 0xb8
    call dspwr
    mov al, 0x10
    call dspwr
    mov al, 0xff
    call dspwr
    xor al, al
    call dspwr
    mov byte ptr [0x0f10], 0
    mov bp, 48
p16o:
    mov cx, 0xffff
p16i:
    in al, 0xd0
    or byte ptr [0x0f10], al
    loop p16i
    dec bp
    jnz p16o
    mov si, s_st16
    call puts
    mov al, byte ptr [0x0f10]
    call hex8
    call crlf
    mov dx, bx
    shl dx, 2
    add dx, 0xc2
    xor al, al
    out 0xd8, al
    in al, dx
    mov ah, al
    in al, dx
    xchg al, ah
    mov si, s_cnt16
    call puts
    call hex16
    call crlf
    mov si, s_m82
    call puts
    mov al, 0x82
    call mixrd
    call hex8
    call crlf
    mov dx, 0x22f
    in al, dx
    mov al, bl
    or al, 4
    out 0xd4, al
    mov si, s_ra
    call puts
    mov si, 0x8000
    call cntw
    mov ax, dx
    call hex16
    call crlf
    mov si, 0x8000
    call dumpw
    mov si, 0x8020
    call dumpw
    mov si, s_rb
    call puts
    mov si, 0x4000
    call cntw
    mov ax, dx
    call hex16
    call crlf
    mov si, 0x4000
    call dumpw
    call scan64
    call fill

t8:
    call dspreset
    call setrate
    mov bx, 0
    test byte ptr [0x0f14], 1
    jnz c8
    mov bx, 1
    test byte ptr [0x0f14], 2
    jnz c8
    mov bx, 3
    test byte ptr [0x0f14], 8
    jnz c8
    mov si, s_no8
    call puts
    jmp finish
c8:
    mov si, s_t8
    call puts
    mov al, bl
    add al, 0x30
    stosb
    call crlf
    mov al, bl
    or al, 4
    out 0x0a, al
    xor al, al
    out 0x0c, al
    mov al, bl
    or al, 0x44
    out 0x0b, al
    mov dx, bx
    shl dx, 1
    mov eax, dword ptr [0x0f08]
    add eax, 0xc000
    out dx, al
    mov al, ah
    out dx, al
    push dx
    mov si, page8
    add si, bx
    mov dl, byte ptr [si]
    xor dh, dh
    mov eax, dword ptr [0x0f08]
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
    mov al, 0xc8
    call dspwr
    xor al, al
    call dspwr
    mov al, 0xff
    call dspwr
    xor al, al
    call dspwr
    mov byte ptr [0x0f10], 0
    mov bp, 48
p8o:
    mov cx, 0xffff
p8i:
    in al, 0x08
    or byte ptr [0x0f10], al
    loop p8i
    dec bp
    jnz p8o
    mov si, s_st8
    call puts
    mov al, byte ptr [0x0f10]
    call hex8
    call crlf
    mov dx, bx
    shl dx, 1
    inc dx
    xor al, al
    out 0x0c, al
    in al, dx
    mov ah, al
    in al, dx
    xchg al, ah
    mov si, s_cnt8
    call puts
    call hex16
    call crlf
    mov si, s_m82
    call puts
    mov al, 0x82
    call mixrd
    call hex8
    call crlf
    mov dx, 0x22e
    in al, dx
    mov al, bl
    or al, 4
    out 0x0a, al
    mov si, s_r8
    call puts
    mov si, 0xc000
    call cntb
    mov ax, dx
    call hex16
    call crlf
    mov si, 0xc000
    call dumpb
    call scan64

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

setrate:
    mov al, 0x42
    call dspwr
    mov al, 0x2b
    call dspwr
    mov al, 0x11
    jmp dspwr

fill:
    push di
    push es
    mov ax, fs
    mov es, ax
    xor di, di
    mov ax, 0xa5a5
    mov cx, 0x8000
    rep stosw
    pop es
    pop di
    ret

cntw:
    xor dx, dx
    mov cx, 256
cntw_l:
    cmp word ptr fs:[si], 0xa5a5
    je cntw_s
    inc dx
cntw_s:
    add si, 2
    loop cntw_l
    ret

cntb:
    xor dx, dx
    mov cx, 256
cntb_l:
    cmp byte ptr fs:[si], 0xa5
    je cntb_s
    inc dx
cntb_s:
    inc si
    loop cntb_l
    ret

dumpw:
    mov cx, 16
dumpw_l:
    mov ax, word ptr fs:[si]
    push ax
    mov al, 32
    stosb
    pop ax
    call hex16
    add si, 2
    loop dumpw_l
    jmp crlf

dumpb:
    mov cx, 32
dumpb_l:
    mov al, byte ptr fs:[si]
    call sphex
    inc si
    loop dumpb_l
    jmp crlf

scan64:
    push bx
    xor si, si
    xor dx, dx
    mov bx, 0xffff
    mov word ptr [0x0f16], 0
scan_l:
    cmp word ptr fs:[si], 0xa5a5
    je scan_s
    inc dx
    mov word ptr [0x0f16], si
    cmp bx, 0xffff
    jne scan_s
    mov bx, si
scan_s:
    add si, 2
    jnz scan_l
    mov si, s_all
    call puts
    mov ax, dx
    call hex16
    mov si, s_first
    call puts
    mov ax, bx
    call hex16
    mov si, s_last
    call puts
    mov ax, word ptr [0x0f16]
    call hex16
    call crlf
    pop bx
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

page16: .byte 0x00,0x8b,0x89,0x8a
page8: .byte 0x87,0x83,0x81,0x82
s_hdr: {S('DMA16 1.0 - SB16 220h record probe: 16-bit vs 8-bit DMA data path' + NL)}
s_nomem: {S('Not enough free conventional memory (need 192 KB)' + NL)}
s_area: {S('Test area (filled with A5): ')}
s_rst: {S('DSP reset (AA = ok): ')}
s_m80: {S('Mixer 80h: ')}
s_m81: {S('  81h: ')}
s_no16: {S('No 16-bit DMA channel in mixer 81h' + NL)}
s_t16: {S('16-bit record test on DMA ')}
s_st16: {S('  8237 slave status (D0h) OR: ')}
s_cnt16: {S('  remaining words (FFFF = all 256 done, 00FF = none): ')}
s_m82: {S('  mixer 82h: ')}
s_ra: {S('  expected place +8000h, changed words: ')}
s_rb: {S('  un-shifted place +4000h, changed words: ')}
s_no8: {S('No 8-bit DMA channel in mixer 81h' + NL)}
s_t8: {S('8-bit record test on DMA ')}
s_st8: {S('  8237 master status (08h) OR: ')}
s_cnt8: {S('  remaining bytes (FFFF = all 256 done, 00FF = none): ')}
s_r8: {S('  expected place +C000h, changed bytes: ')}
s_all: {S('  whole 64K: changed words ')}
s_first: {S('  first ')}
s_last: {S('  last ')}
s_to: {S('DSP timeouts (1=write 2=read): ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('DMA16.COM', len(code), 'bytes')
