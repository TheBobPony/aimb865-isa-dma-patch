"""DMA8S.COM - try ISA bridge timings against doubled bytes in 16-bit playback over 8-bit DMA.

For each combination of W83628 reg 40h (I/O recovery), reg 70h (AD stepping) and the ICH5 DMA
collection buffer, plays 256 samples 16-bit and 8-bit and shows how many bytes moved.
Correct: P16 = 01FF (512 bytes), P8 = 02FF (256 bytes). All values are restored at the end.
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


    call cfginit
    mov si, s_orig
    call puts
    mov si, 0x0f48
    call prcfg
    call crlf
    mov si, cfgtab
cfgl:
    cmp byte ptr [si], 0xff
    je cfgend
    mov word ptr [0x0f24], si
    call apply
    mov si, word ptr [0x0f24]
    call prcfg
    call p16
    call p8
    call crlf
    mov si, word ptr [0x0f24]
    add si, 3
    jmp cfgl
cfgend:
    mov si, 0x0f48
    call apply
    mov si, s_rest
    call puts
    mov si, 0x0f48
    call prcfg
    call crlf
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
    jmp hex16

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

prcfg:
    push si
    mov si, s_40
    call puts
    pop si
    push si
    mov al, byte ptr [si]
    call hex8
    mov si, s_70
    call puts
    pop si
    push si
    mov al, byte ptr [si+1]
    call hex8
    mov si, s_dcb
    call puts
    pop si
    mov al, byte ptr [si+2]
    jmp hex8

p16:
    mov si, s_p16
    call puts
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
    jmp waitdone

p8:
    mov si, s_p8
    call puts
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
    jmp waitdone

cfginit:
    mov bx, 0x00f8
    mov cl, 0xd0
    call cfgrd
    mov dword ptr [0x0f30], eax
    and al, 4
    shr al, 2
    mov byte ptr [0x0f4a], al
    mov eax, dword ptr [0x0f30]
    and eax, 0xfeffffff
    call cfgwr
    mov byte ptr [0x0f40], 0
    mov byte ptr [0x0f48], 0
    mov byte ptr [0x0f49], 0
    mov bx, 0x0100
ci_s:
    xor cl, cl
    call cfgrd
    cmp eax, 0x06281050
    je ci_f
    add bx, 8
    cmp bx, 0x0200
    jb ci_s
    mov si, s_nf
    call puts
    jmp ci_e
ci_f:
    mov byte ptr [0x0f40], 1
    mov word ptr [0x0f34], bx
    mov cl, 0x40
    call cfgrd
    mov dword ptr [0x0f38], eax
    mov byte ptr [0x0f48], al
    mov cl, 0x70
    call cfgrd
    mov dword ptr [0x0f3c], eax
    and al, 0x30
    mov byte ptr [0x0f49], al
ci_e:
    mov bx, 0x00f8
    mov cl, 0xd0
    mov eax, dword ptr [0x0f30]
    jmp cfgwr

apply:
    mov bx, 0x00f8
    mov cl, 0xd0
    mov eax, dword ptr [0x0f30]
    and eax, 0xfefffffb
    cmp byte ptr [si+2], 0
    je ap1
    or al, 4
ap1:
    mov dword ptr [0x0f44], eax
    call cfgwr
    cmp byte ptr [0x0f40], 0
    je ap2
    mov bx, word ptr [0x0f34]
    mov cl, 0x40
    mov eax, dword ptr [0x0f38]
    mov al, byte ptr [si]
    call cfgwr
    mov cl, 0x70
    mov eax, dword ptr [0x0f3c]
    and al, 0xcf
    or al, byte ptr [si+1]
    call cfgwr
ap2:
    mov bx, 0x00f8
    mov cl, 0xd0
    mov eax, dword ptr [0x0f30]
    and eax, 0x01000000
    or eax, dword ptr [0x0f44]
    jmp cfgwr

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

cfgtab: .byte 0x4d,0x00,1, 0x4d,0x00,0, 0x7f,0x00,1, 0x0d,0x00,1, 0x4d,0x10,1, 0x4d,0x20,1, 0x7f,0x20,0, 0x7f,0x10,1, 0xff

page8: .byte 0x87,0x83,0x81,0x82
s_hdr: {S('DMA8S 1.0 - W83628 timing / ICH5 DCB sweep, 16-bit vs 8-bit playback byte counts' + NL + 'right: P16 01FF on one channel, P8 02FF on one channel (03FF = unused); 02FF in P16 = bytes doubled' + NL)}
s_nomem: {S('Not enough free conventional memory (need 192 KB)' + NL)}
s_area: {S('Test area: ')}
s_chs: {S('  channels a/b: ')}
s_rst: {S('DSP reset (AA = ok): ')}
s_r16: {S('R16 16-bit record 256 samples (expect 512 bytes):' + NL)}
s_da: {S('  a +8000:')}
s_db: {S('  b +C000:')}
s_p16: {S('  P16')}
s_p8: {S('  P8')}
s_82: {S(' 82h=')}
s_rema: {S(' a=')}
s_remb: {S(' b=')}
s_orig: {S('original: ')}
s_rest: {S('restored: ')}
s_nf: {S('W83628 not found on bus 1 - only DCB varied' + NL)}
s_40: {S('40=')}
s_70: {S(' 70[5:4]=')}
s_dcb: {S(' DCB=')}
s_to: {S('DSP timeouts (1=write 2=read): ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('DMA8S.COM', len(code), 'bytes')
