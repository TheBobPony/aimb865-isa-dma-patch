"""CLKSET.COM - change the CPU bus clock at runtime (Cypress CY28405 at SMBus 69h).

usage:  CLKSET          show the clock chip state and the measured CPU clock
        CLKSET 101-125  ramp the bus clock to that MHz in 1 MHz steps (Dial-a-Frequency)
        CLKSET 133      select the 133.3 MHz table entry
        CLKSET 100      back to the power-up setting
A power cycle restores 100 MHz. Uses only SMBus byte reads and writes.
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
    mov si, 0x81
    call getnum
    mov word ptr [0x0f20], ax
    mov byte ptr [0x0f2c], 0
kscan:
    lodsb
    cmp al, 13
    je kdone
    or al, 0x20
    cmp al, 0x6b
    jne kscan
    mov byte ptr [0x0f2c], 1
kdone:
    mov bx, 0x00fb
    xor cl, cl
    call cfgrd
    cmp ax, 0x8086
    je smb_ok
    mov si, s_hid
    call puts
    jmp outp
smb_ok:
    mov cl, 0x20
    call cfgrd
    and ax, 0xffe0
    mov word ptr [0x0f00], ax
    mov cl, 0x40
    call cfgrd
    mov dword ptr [0x0f08], eax
    or al, 1
    call cfgwr
    mov cl, 0x04
    call cfgrd
    mov dword ptr [0x0f0c], eax
    or al, 1
    call cfgwr

    call state
    jc fail
    mov ax, word ptr [0x0f20]
    cmp ax, 0xffff
    je done
    cmp ax, 100
    je do100
    cmp ax, 133
    je do133
    cmp ax, 101
    jb usage
    cmp ax, 125
    ja usage
    call rampa
    jc fail
    jmp keep
do100:
    call restore100
    jc fail
    mov bl, 11
    call rbyte
    jc fail
    test al, 0x40
    jz after
    and al, 0x9f
    mov bh, al
    mov bl, 11
    call wbyte
    jc fail
    jmp after
do133:
    call set133
    jc fail
keep:
    cmp byte ptr [0x0f2c], 0
    je after
    mov bl, 11
    call rbyte
    jc fail
    and al, 0x9f
    or al, 0x40
    mov bh, al
    mov bl, 11
    call wbyte
    jc fail
    mov si, s_keep
    call puts
after:
    mov ah, 0x86
    mov cx, 3
    xor dx, dx
    int 0x15
    mov si, s_now
    call puts
    call state
    jc fail
    jmp done
usage:
    mov si, s_use
    call puts
    jmp done
fail:
    mov si, s_fail
    call puts
done:
    mov bx, 0x00fb
    mov cl, 0x40
    mov eax, dword ptr [0x0f08]
    call cfgwr
    mov cl, 0x04
    mov eax, dword ptr [0x0f0c]
    call cfgwr
outp:
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, 1
    mov ah, 0x40
    int 0x21
    mov ax, 0x4c00
    int 0x21

; read bytes 0,8,12,13,14 into 0f28,0f24..0f27, print them, decode, measure TSC. CF on SMBus error
state:
    mov bl, 0
    call rbyte
    jc st_r
    mov byte ptr [0x0f28], al
    mov bl, 8
    call rbyte
    jc st_r
    mov byte ptr [0x0f24], al
    mov bl, 12
    call rbyte
    jc st_r
    mov byte ptr [0x0f25], al
    mov bl, 13
    call rbyte
    jc st_r
    mov byte ptr [0x0f26], al
    mov bl, 14
    call rbyte
    jc st_r
    mov byte ptr [0x0f27], al
    mov si, s_regs
    call puts
    mov al, byte ptr [0x0f28]
    call hex8
    mov si, s_r8
    call puts
    mov al, byte ptr [0x0f24]
    call hex8
    mov si, s_r12
    call puts
    mov al, byte ptr [0x0f25]
    call hex8
    mov al, byte ptr [0x0f26]
    call sphex
    mov al, byte ptr [0x0f27]
    call sphex
    call crlf
    mov si, s_mode
    call puts
    mov al, byte ptr [0x0f27]
    test al, 0x80
    jnz st_ov
    mov si, s_pins
    call puts
    mov al, byte ptr [0x0f28]
    and al, 0x1f
    call hex8
    jmp st_t
st_ov:
    mov si, s_fsel
    call puts
    mov al, byte ptr [0x0f24]
    and al, 0x1f
    call hex8
    test byte ptr [0x0f27], 1
    jz st_t
    mov si, s_dial
    call puts
    call curn
    call dec16
    mov si, s_m
    call puts
    mov al, byte ptr [0x0f26]
    and ax, 0x7f
    call dec16
st_t:
    call crlf
    mov si, s_tsc
    call puts
    call tscm
    call dec16
    mov si, s_mhz
    call puts
    clc
st_r:
    ret

; ax = current N from bytes 12/13
curn:
    movzx ax, byte ptr [0x0f25]
    shl ax, 1
    test byte ptr [0x0f26], 0x80
    jz cn_r
    inc ax
cn_r:
    ret

; ax = N: byte 12 = N[8:1], byte 13 = N0<<7 | 48
setn:
    push ax
    shr ax, 1
    mov bh, al
    mov bl, 12
    call wbyte
    pop ax
    jc sn_r
    and al, 1
    shl al, 7
    or al, 48
    mov bh, al
    mov bl, 13
    call wbyte
sn_r:
    ret

; in dial mode with FSEL 11100?  ZF=1 if yes
isdial:
    mov al, byte ptr [0x0f27]
    and al, 0x81
    cmp al, 0x81
    jne id_r
    mov al, byte ptr [0x0f24]
    and al, 0x1f
    cmp al, 0x1c
id_r:
    ret

rampa:
    call isdial
    je ra_have
    mov bl, 14
    mov bh, 0x40
    call wbyte
    jc ra_r
    mov ax, 200
    call setn
    jc ra_r
    mov al, byte ptr [0x0f24]
    and al, 0xe0
    or al, 0x1c
    mov bh, al
    mov bl, 8
    call wbyte
    jc ra_r
    mov bl, 14
    mov bh, 0xc1
    call wbyte
    jc ra_r
    mov ax, 200
    jmp ra_go
ra_have:
    call curn
ra_go:
    mov word ptr [0x0f22], ax
    mov ax, word ptr [0x0f20]
    shl ax, 1
    mov word ptr [0x0f2a], ax
    jmp rampto

; ramp N from [0f22] to [0f2a] in steps of 2 (1 MHz), 50 ms apart
rampto:
    mov ax, word ptr [0x0f22]
    mov dx, word ptr [0x0f2a]
    cmp ax, dx
    je rt_ok
    jb rt_up
    sub ax, 2
    cmp ax, dx
    jae rt_set
    mov ax, dx
    jmp rt_set
rt_up:
    add ax, 2
    cmp ax, dx
    jbe rt_set
    mov ax, dx
rt_set:
    mov word ptr [0x0f22], ax
    call setn
    jc ra_r
    mov ah, 0x86
    xor cx, cx
    mov dx, 50000
    int 0x15
    jmp rampto
rt_ok:
    clc
ra_r:
    ret

restore100:
    call isdial
    jne r1_pins
    call curn
    mov word ptr [0x0f22], ax
    mov word ptr [0x0f2a], 200
    call rampto
    jc r1_r
r1_pins:
    mov bl, 14
    mov bh, 0x40
    call wbyte
r1_r:
    ret

set133:
    mov bl, 14
    mov bh, 0x40
    call wbyte
    jc s3_r
    mov al, byte ptr [0x0f24]
    and al, 0xe0
    or al, 0x1d
    mov bh, al
    mov bl, 8
    call wbyte
    jc s3_r
    mov bl, 14
    mov bh, 0xc0
    call wbyte
s3_r:
    ret

; SMBus byte write: bl = offset, bh = value. CF on error
wbyte:
    mov dx, word ptr [0x0f00]
    add dx, 3
    mov al, bl
    or al, 0x80
    out dx, al
    inc dx
    mov al, 0xd2
    out dx, al
    inc dx
    mov al, bh
    out dx, al
    mov al, 0x48
    call smbgo
    jmp smbchk

; SMBus byte read: bl = offset -> al. CF on error
rbyte:
    mov dx, word ptr [0x0f00]
    add dx, 3
    mov al, bl
    or al, 0x80
    out dx, al
    inc dx
    mov al, 0xd3
    out dx, al
    mov al, 0x48
    call smbgo
    call smbchk
    jc rb_r
    mov dx, word ptr [0x0f00]
    add dx, 5
    in al, dx
    clc
rb_r:
    ret

smbchk:
    cmp al, 0xff
    je sc_e
    test al, 0x1c
    jnz sc_e
    test al, 2
    jz sc_e
    clc
    ret
sc_e:
    push ax
    mov si, s_smb
    call puts
    pop ax
    call hex8
    mov al, bl
    call sphex
    call crlf
    stc
    ret

smbgo:
    push ax
    mov dx, word ptr [0x0f00]
    mov cx, 0xffff
sg_busy:
    in al, dx
    test al, 1
    jz sg_free
    loop sg_busy
sg_free:
    mov al, 0xfe
    out dx, al
    pop ax
    add dx, 2
    out dx, al
    sub dx, 2
    mov bp, 8
sg_o:
    mov cx, 0xffff
sg_i:
    in al, dx
    test al, 1
    jnz sg_c
    test al, 0x1e
    jnz sg_done
sg_c:
    loop sg_i
    dec bp
    jnz sg_o
    add dx, 2
    mov al, 2
    out dx, al
    xor al, al
    out dx, al
    sub dx, 2
    mov al, 0xfe
    out dx, al
    mov al, 0xff
    ret
sg_done:
    push ax
    mov al, 0xfe
    out dx, al
    pop ax
    ret

; TSC MHz over 8 BIOS ticks -> ax
tscm:
    push es
    mov ax, 0x40
    mov es, ax
    sti
    mov bx, word ptr es:[0x6c]
tw1:
    cmp bx, word ptr es:[0x6c]
    je tw1
    rdtsc
    mov dword ptr [0x0f30], eax
    mov bx, word ptr es:[0x6c]
    add bx, 8
tw2:
    cmp bx, word ptr es:[0x6c]
    jne tw2
    rdtsc
    sub eax, dword ptr [0x0f30]
    xor edx, edx
    mov ecx, 439403
    div ecx
    pop es
    ret

dec16:
    push cx
    push dx
    push bx
    xor cx, cx
    mov bx, 10
d_l:
    xor dx, dx
    div bx
    push dx
    inc cx
    test ax, ax
    jnz d_l
d_p:
    pop ax
    add al, 48
    stosb
    loop d_p
    pop bx
    pop dx
    pop cx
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

s_hdr: {S('CLKSET 1.1 - CY28405 CPU bus clock test (resets to 100 MHz on reboot/power off)' + NL)}
s_hid: {S('ICH5 SMBus controller not visible' + NL)}
s_regs: {S('clock chip byte 0 = ')}
s_r8: {S('  byte 8 = ')}
s_r12: {S('  bytes 12-14 =')}
s_mode: {S('mode: ')}
s_pins: {S('pins, FS_E..A = ')}
s_fsel: {S('override, FSEL = ')}
s_dial: {S(', Dial-a-Frequency N = ')}
s_m: {S(' M = ')}
s_tsc: {S('measured TSC clock: ')}
s_mhz: {S(' MHz (E8600: bus MHz = TSC / 10)' + NL)}
s_now: {S('--- after change ---' + NL)}
s_use: {S('usage: CLKSET [100 | 101-125 | 133] [K]' + NL)}
s_keep: {S('K: Recovery_Frequency set - kept over a warm reboot (Ctrl+Alt+Del); power off or CLKSET 100 resets' + NL)}
s_fail: {S('SMBus error - stopped. Power the PC off and on.' + NL)}
s_smb: {S('SMBus status ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('CLKSET.COM', len(code), 'bytes')

