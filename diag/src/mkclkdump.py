"""CLKDUMP.COM - read-only SMBus and clock generator dump (ICH5 SMBus, D31:F3).

Shows the SMBus controller state (enabling it for the run if needed, restored at the end),
reads the clock generator at 68h-6Fh with a block read, and scans 03h-77h with "receive byte".
Nothing is written to any SMBus device. Output to stdout (CLKDUMP > CLK.TXT).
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
    mov bx, 0x00fb
    xor cl, cl
    call cfgrd
    cmp ax, 0x8086
    je smb_ok
    mov si, s_hid
    call puts
    jmp outp
smb_ok:
    mov si, s_id
    call puts
    call hex32
    mov cl, 0x20
    call cfgrd
    and ax, 0xffe0
    mov word ptr [0x0f00], ax
    mov si, s_base
    call puts
    call hex16
    mov cl, 0x40
    call cfgrd
    mov dword ptr [0x0f08], eax
    mov si, s_hostc
    call puts
    call hex8
    test al, 1
    jnz hst_ok
    or al, 1
    call cfgwr
    mov si, s_en
    call puts
hst_ok:
    mov cl, 0x04
    call cfgrd
    mov dword ptr [0x0f0c], eax
    mov si, s_cmd
    call puts
    call hex16
    test al, 1
    jnz io_ok
    or al, 1
    call cfgwr
    mov si, s_en
    call puts
io_ok:
    call crlf
    cmp word ptr [0x0f00], 0
    je restore
    mov si, s_raw
    call puts
    mov dx, word ptr [0x0f00]
    in al, dx
    call hex8
    mov si, s_rcnt
    call puts
    add dx, 2
    in al, dx
    call hex8
    mov si, s_raux
    call puts
    add dx, 0x0a
    in al, dx
    call hex8
    inc dx
    in al, dx
    call sphex
    call crlf
    mov bh, 0
    call spdrd
    jc stuck
    mov bh, 2
    call spdrd
    jc stuck
    mov bl, 0x69
    call blockrd
    cmp byte ptr [0x0f13], 0
    jne stuck
    mov bl, 0x68
blk_l:
    cmp bl, 0x69
    je blk_n
    call blockrd
    cmp byte ptr [0x0f13], 0
    jne stuck
blk_n:
    inc bl
    cmp bl, 0x70
    jb blk_l
    mov si, s_scan
    call puts
    mov bl, 8
scan_l:
    cmp bl, 0x68
    jb scan_do
    cmp bl, 0x70
    jb scan_n
scan_do:
    call recvb
    jnc scan_y
    cmp byte ptr [0x0f13], 0
    je scan_n
    call crlf
    jmp stuck
scan_y:
    mov al, bl
    call sphex
    mov al, 40
    stosb
    mov al, byte ptr [0x0f10]
    call hex8
    mov al, 41
    stosb
scan_n:
    inc bl
    cmp bl, 0x78
    jb scan_l
    call crlf
    jmp restore
stuck:
    mov si, s_stuck
    call puts
    jmp restore

; bh = SPD byte index; CF=1 on timeout
spdrd:
    mov si, s_spd
    call puts
    mov al, bh
    call hex8
    mov si, s_spd2
    call puts
    mov dx, word ptr [0x0f00]
    add dx, 3
    mov al, bh
    out dx, al
    inc dx
    mov al, 0xa1
    out dx, al
    mov al, 0x48
    call smbgo
    call prst
    test al, 0x1c
    jnz spd_e
    test al, 2
    jz spd_e
    mov si, s_data
    call puts
    mov dx, word ptr [0x0f00]
    add dx, 5
    in al, dx
    call hex8
spd_e:
    call crlf
    cmp byte ptr [0x0f13], 1
    cmc
    ret

restore:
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

; bl = 7-bit address; CF=1 if no ACK. data byte -> [0f10]
recvb:
    mov dx, word ptr [0x0f00]
    add dx, 4
    mov al, bl
    shl al, 1
    or al, 1
    out dx, al
    mov al, 0x44
    call smbgo
    test al, 0x1c
    jnz rb_no
    test al, 2
    jz rb_no
    mov dx, word ptr [0x0f00]
    add dx, 5
    in al, dx
    mov byte ptr [0x0f10], al
    clc
    ret
rb_no:
    stc
    ret

; start transaction with HST_CNT value al; returns HST_STS in al (0FFh = timeout)
smbgo:
    mov byte ptr [0x0f13], 0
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
    in al, dx
    mov byte ptr [0x0f12], al
    mov byte ptr [0x0f13], 1
    add dx, 2
    mov al, 2
    out dx, al
    mov cx, 1000
sg_k:
    in al, 0x61
    loop sg_k
    xor al, al
    out dx, al
    sub dx, 2
    mov al, 0xfe
    out dx, al
    mov al, 0xff
    ret

prst:
    push ax
    mov si, s_st
    call puts
    call hex8
    cmp byte ptr [0x0f13], 0
    je pr_e
    mov si, s_to
    call puts
    mov al, byte ptr [0x0f12]
    call hex8
pr_e:
    pop ax
    ret
sg_done:
    push ax
    mov al, 0xfe
    out dx, al
    pop ax
    ret

blockrd:
    mov si, s_blk
    call puts
    mov al, bl
    call hex8
    mov dx, word ptr [0x0f00]
    add dx, 0x0d
    mov al, 2
    out dx, al
    mov dx, word ptr [0x0f00]
    add dx, 3
    xor al, al
    out dx, al
    inc dx
    mov al, bl
    shl al, 1
    or al, 1
    out dx, al
    mov al, 0x54
    call smbgo
    call prst
    cmp al, 0xff
    je br_end
    test al, 0x1c
    jnz br_end
    test al, 2
    jz br_end
    mov dx, word ptr [0x0f00]
    add dx, 5
    in al, dx
    movzx cx, al
    mov si, s_cnt
    call puts
    call hex8
    mov al, 58
    stosb
    mov dx, word ptr [0x0f00]
    add dx, 2
    in al, dx
    add dx, 5
    cmp cx, 32
    jbe br_c
    mov cx, 32
br_c:
    test cx, cx
    jz br_end
br_l:
    in al, dx
    call sphex
    loop br_l
br_end:
    mov dx, word ptr [0x0f00]
    add dx, 0x0d
    xor al, al
    out dx, al
    jmp crlf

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

s_hdr: {S('CLKDUMP 1.2 - ICH5 SMBus scan + clock generator dump (read only)' + NL)}
s_hid: {S('ICH5 SMBus controller (D31:F3) not visible - disabled/hidden by the BIOS' + NL)}
s_id: {S('SMBus D31:F3 id ')}
s_base: {S('  base ')}
s_hostc: {S('  HOSTC ')}
s_cmd: {S('  PCICMD ')}
s_en: {S('(enabled for this run)')}
s_scan: {S('devices answering a read, 08h-77h without 68h-6Fh (addr(data)):')}
s_blk: {S('block read cmd 00 at ')}
s_st: {S(': status ')}
s_cnt: {S('  count ')}
s_raw: {S('HST_STS at start ')}
s_rcnt: {S('  HST_CNT ')}
s_raux: {S('  AUX_STS/AUX_CTL ')}
s_spd: {S('SPD 50h byte ')}
s_spd2: {S(' (byte-data read)')}
s_stuck: {S('SMBus hung - stopped. Power the PC fully off and on before using SMBus tools again.' + NL)}
s_data: {S('  data ')}
s_to: {S('  timeout (KILL sent), raw HST_STS ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('CLKDUMP.COM', len(code), 'bytes')



