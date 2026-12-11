"""PNPDUMP.COM - show the state of the ISA PnP cards (CSN 1-4) the BIOS set up.

usage: PNPDUMP [dma16]
  For each card: finds the read port, dumps the card ID and resource data (512 bytes) and the
  registers of logical devices 0-3. With dma16, sets logical device 0's 16-bit DMA (reg 75h) on the
  first card. Leaves all cards in Wait-for-Key and shows SB16 mixer 80h/81h.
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
    mov word ptr [0x0f04], ax
    mov byte ptr [0x0f06], 0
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
    mov byte ptr [0x0f02], 1
csnloop:
    mov al, 3
    mov ah, byte ptr [0x0f02]
    call pw
    mov word ptr [0x0f00], 0x203
scan:
    mov al, 7
    xor ah, ah
    call pw
    mov al, 6
    call prd
    cmp al, byte ptr [0x0f02]
    jne scan_n
    mov al, 7
    call prd
    test al, al
    jz found
scan_n:
    add word ptr [0x0f00], 4
    cmp word ptr [0x0f00], 0x400
    jb scan
    mov si, s_nocsn
    call puts
    mov al, byte ptr [0x0f02]
    call hex8
    call crlf
    jmp nextcsn
found:
    mov si, s_csn
    call puts
    mov al, byte ptr [0x0f02]
    call hex8
    mov si, s_port
    call puts
    mov ax, word ptr [0x0f00]
    call hex16
    call crlf
    mov si, s_res
    call puts
    call dumpres
    mov bl, 0
ldnl:
    mov al, 7
    mov ah, bl
    call pw
    mov si, s_ldn
    call puts
    mov al, bl
    call hex8
    mov al, 58
    stosb
    mov si, regs
reglp:
    lodsb
    cmp al, 0xff
    je regend
    push ax
    call sphex
    mov al, 61
    stosb
    pop ax
    call prd
    call hex8
    jmp reglp
regend:
    call crlf
    inc bl
    cmp bl, 4
    jb ldnl
    cmp word ptr [0x0f04], 0xffff
    je nextcsn
    cmp byte ptr [0x0f06], 0
    jne nextcsn
    mov byte ptr [0x0f06], 1
    mov al, 7
    xor ah, ah
    call pw
    mov al, 0x30
    xor ah, ah
    call pw
    mov al, 0x75
    mov ah, byte ptr [0x0f04]
    call pw
    mov al, 0x30
    mov ah, 1
    call pw
    mov si, s_set
    call puts
    mov al, 0x75
    call prd
    call hex8
    mov si, s_set30
    call puts
    mov al, 0x30
    call prd
    call hex8
    call crlf
nextcsn:
    inc byte ptr [0x0f02]
    cmp byte ptr [0x0f02], 4
    jbe csnloop
    mov al, 2
    mov ah, 2
    call pw
    sti
    mov si, s_after
    call puts
    call showmix
    mov cx, di
    sub cx, {BUF}
    mov dx, {BUF}
    mov bx, 1
    mov ah, 0x40
    int 0x21
    mov ax, 0x4c00
    int 0x21

dumpres:
    xor bp, bp
dr_l:
    test bp, 15
    jnz dr_nonl
    call crlf
    mov ax, bp
    call hex16
    mov al, 58
    stosb
dr_nonl:
    mov cx, 0xffff
dr_poll:
    mov al, 5
    call prd
    test al, 1
    jnz dr_rd
    loop dr_poll
    mov si, s_rto
    call puts
    ret
dr_rd:
    mov al, 4
    call prd
    call sphex
    inc bp
    cmp bp, 512
    jb dr_l
    jmp crlf

prd:
    mov dx, 0x279
    out dx, al
    mov dx, word ptr [0x0f00]
    in al, dx
    ret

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

key: .byte {','.join(str(k) for k in KEY)}
regs: .byte 0x30,0x31,0x60,0x61,0x62,0x63,0x64,0x65,0x70,0x71,0x72,0x73,0x74,0x75,0xff
s_hdr: {S('PNPDUMP 1.0 - ISA PnP card state (CSN 1-4)' + NL)}
s_before: {S('before: ')}
s_after: {S('after:  ')}
s_m80: {S('SB16 mixer 80h = ')}
s_m81: {S('  81h = ')}
s_nocsn: {S('no card answers on CSN ')}
s_csn: {S('=== CSN ')}
s_port: {S('  READ_DATA port ')}
s_res: {S('serial ID + resource data:')}
s_rto: {S(' (resource data timeout)' + NL)}
s_ldn: {S('LDN ')}
s_set: {S('set LDN 0: reg 75h now ')}
s_set30: {S('  30h now ')}
"""

code = assemble(ASM)
assert 0x100 + len(code) < 0x0F00, hex(len(code))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
with open(sys.argv[1] + '.lst', 'w') as lst:
    for i in md.disasm(code, 0x100):
        lst.write('%04x  %-16s %s %s\n' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
open(sys.argv[1], 'wb').write(code)
print('PNPDUMP.COM', len(code), 'bytes')
