"""FMTEST.COM - find the FM (OPL) synth of an SB16/AWE card and play a test note.

usage: FMTEST [V]
  Looks for an OPL timer at 388h, 220h and 228h, dumps SB16 mixer 30h-47h and plays a 1-second
  note on the first one found. V: also set the FM volume (34h/35h) to E0h until reset.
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
    mov byte ptr [0x0f00], 0
    mov si, 0x81
argl:
    lodsb
    cmp al, 13
    je argd
    or al, 0x20
    cmp al, 0x76
    jne argl
    mov byte ptr [0x0f00], 1
    jmp argl
argd:
    cmp byte ptr [0x0f00], 0
    je novol
    mov al, 0x34
    mov ah, 0xe0
    call mixwr
    mov al, 0x35
    mov ah, 0xe0
    call mixwr
    mov si, s_vol
    call puts
novol:
    mov word ptr [0x0f02], 0
    mov si, bases
basel:
    lodsw
    test ax, ax
    jz based
    push si
    mov word ptr [0x0f04], ax
    mov si, s_opl
    call puts
    mov ax, word ptr [0x0f04]
    call hex16
    mov si, s_st
    call puts
    call detect
    pop si
    jmp basel
based:
    mov si, s_mix
    call puts
    mov bl, 0x30
mixl:
    mov al, bl
    call mixrd
    call sphex
    inc bl
    cmp bl, 0x48
    jb mixl
    call crlf
    cmp word ptr [0x0f02], 0
    jne play
    mov si, s_none
    call puts
    jmp outp
play:
    mov ax, word ptr [0x0f02]
    mov word ptr [0x0f04], ax
    mov si, s_play
    call puts
    call hex16
    call crlf
    mov si, note
notel:
    lodsw
    cmp al, 0xff
    je noted
    push si
    call oplw
    pop si
    jmp notel
noted:
    mov ah, 0x86
    mov cx, 0x000f
    mov dx, 0x4240
    int 0x15
    mov al, 0xb0
    mov ah, 0x11
    call oplw
outp:
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, 1
    mov ah, 0x40
    int 0x21
    mov ax, 0x4c00
    int 0x21

detect:
    mov al, 4
    mov ah, 0x60
    call oplw
    mov al, 4
    mov ah, 0x80
    call oplw
    mov dx, word ptr [0x0f04]
    in al, dx
    and al, 0xe0
    mov bl, al
    mov al, 2
    mov ah, 0xff
    call oplw
    mov al, 4
    mov ah, 0x21
    call oplw
    mov cx, 400
    mov dx, word ptr [0x0f04]
dt_w:
    in al, dx
    loop dt_w
    and al, 0xe0
    mov bh, al
    mov al, 4
    mov ah, 0x60
    call oplw
    mov al, 4
    mov ah, 0x80
    call oplw
    mov al, bl
    call hex8
    mov al, 32
    stosb
    mov al, bh
    call hex8
    mov si, s_no
    cmp bx, 0xc000
    jne dt_p
    mov si, s_yes
    cmp word ptr [0x0f02], 0
    jne dt_p
    mov ax, word ptr [0x0f04]
    mov word ptr [0x0f02], ax
dt_p:
    jmp puts

oplw:
    mov dx, word ptr [0x0f04]
    out dx, al
    mov cx, 6
ow_1:
    in al, dx
    loop ow_1
    inc dx
    mov al, ah
    out dx, al
    dec dx
    mov cx, 35
ow_2:
    in al, dx
    loop ow_2
    ret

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

bases: .byte 0x88,0x03,0x20,0x02,0x28,0x02,0,0
note: .byte 0x01,0x00, 0x20,0x01, 0x40,0x10, 0x60,0xf0, 0x80,0x77, 0xa0,0x98, 0x23,0x01, 0x43,0x00, 0x63,0xf0, 0x83,0x77, 0xc0,0x00, 0xb0,0x31, 0xff,0xff
s_hdr: {S('FMTEST 1.0 - OPL/FM detect, SB16 mixer, test note' + NL)}
s_vol: {S('FM volume 34h/35h set to E0' + NL)}
s_opl: {S('OPL at ')}
s_st: {S(': timer status (00 C0 = OPL present) ')}
s_yes: {S('  found' + NL)}
s_no: {S('  no' + NL)}
s_mix: {S('SB16 mixer 30h-47h (34/35 = FM L/R):' + NL)}
s_none: {S('No OPL found - FM not decoded (PnP did not assign 388h?)' + NL)}
s_play: {S('Playing 1 s test note (A) at ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('FMTEST.COM', len(code), 'bytes')
