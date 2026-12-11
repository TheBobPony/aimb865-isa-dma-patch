"""Build the patched ANOVO AIMB-865 BIOS (v1) from a stock image.

Stock images (checked by SHA256): 865GV00C (ANOVO-865GV00C.BIN), 865GV008 (865GV008.rom).

usage: python tools/build.py <stock image> <output> [<stock 865GV008.rom>]

  ISA DMA routing, BIOS version 08.00.13, date/copyright 2027, AMI logo, SMBIOS info, VT and
  ACPI Aware O/S in setup, onboard graphics Auto, secondary IDE UDMA33 cap, new defaults.
  865GV00C also gets 865GV008's microcode and video BIOS (so it needs the stock 865GV008 image as
  the third argument), IRQ routing masks and USB 2.0 defaults.
"""
import sys, os, struct, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lh5, ami8, dmafix_asm

PROFILES = {
    '5B23357872BB81BF6D9013725DBAFB1599A9B40FFB827F2A509C8C05EC0D9B30': dict(
        name='865GV00C',
        slab_fo=0x0306C0, lang_fo=0x02D6C0,
        hook=0x1E156, loop=0x1E139,        # hook = 7 bytes after the DMA token loop
        help_id=0x159,
        tokread=0x7283, mode_tok=0x3400, ecp_tok=0x2462,
        expect='F37DCD2A29A77EEE1FE6E1865FD9CC9FF955FFE3F598FD7A8B6FEFB7B202F1C1'),
    '3D4118F84F0150DC2CE996EB179B322C98E2788EBA5CDEEB16FB886047E24863': dict(
        name='865GV008',
        slab_fo=0x02FD28, lang_fo=0x02CCA0,
        hook=0x1DDE6, loop=0x1DDC9,
        help_id=0x166,
        tokread=0x7173, mode_tok=0x3400, ecp_tok=0x2466,
        expect='00899CE2C81F2ABF7848977D458FC1EF0B0A86A87B45EAE43158F46B2B912F2F'),
}

UCODE_SHA = '3D4118F84F0150DC2CE996EB179B322C98E2788EBA5CDEEB16FB886047E24863'   # stock 865GV008
args = sys.argv[1:]
NEW_DATE = '12/09/26'                   # MM/DD/YY
NEW_COPY = (b'1985-2004', b'1985-2027')
POST_COPY = (b'AMIBIOS(C)2005 American', b'AMIBIOS(C)2027 American')   # POST screen line
RTC_DEFAULT = (0x2027, 0x01, 0x01)      # BCD century+year, month, day set when the RTC is invalid
# SMBIOS strings: {type: {string field offset: text}}; None = no string ("Not Specified").
BIOS_VER = (b'08.00.13', b'080013')    # AMIBIOS version 08.00.12 + 1
BOARD_REV = b'1.0s1.2'                  # board revision the image was tested on
SMBIOS_SET = {
    1: {0x04: 'ANOVO', 0x05: 'AIMB-865', 0x06: '1.0s1.2', 0x07: None},       # System
    2: {0x04: 'ANOVO', 0x05: 'AIMB-865', 0x06: '1.0s1.2', 0x07: None, 0x08: None,  # Base Board
        0x0A: None},
    3: {0x04: 'ANOVO', 0x06: None, 0x07: None, 0x08: None},                  # Chassis
}
SMBIOS_IGD = (b'  To Be Filled By O.E.M.', b'Intel Extreme Graphics 2')   # type 10, same length


def smbios_strings(dmi):
    """Rewrite the SMBIOS table in the DMI module (06h) and re-pack its strings.
    Layout: "_AMIDMI_" header, word at 0Dh = table end, structures from 10h."""
    assert dmi[:8] == b'_AMIDMI_'
    end = struct.unpack_from('<H', dmi, 0x0D)[0]
    out, i, seen = bytearray(), 0x10, set()
    handle, p = 0, 0x10                 # highest handle in use; new structures get the next ones
    while p < end:
        handle = max(handle, struct.unpack_from('<H', dmi, p + 2)[0])
        q = p + dmi[p + 1]
        while dmi[q:q + 2] != b'\0\0':
            q += 1
        p = q + 2
    assert handle < 0x100
    while True:
        t, ln = dmi[i], dmi[i + 1]
        j = i + ln
        strs = []
        if dmi[j] == 0:
            k = j + 2
        else:
            while dmi[j] != 0:
                e = dmi.index(b'\0', j)
                strs.append(bytes(dmi[j:e]))
                j = e + 1
            k = j + 1
        fmt, body = bytearray(dmi[i:i + ln]), strs
        if t in SMBIOS_SET:
            seen.add(t)
            new = []
            ref = {off: fmt[off] for off in SMBIOS_SET[t]}
            assert all(body[n - 1].lower() == b'to be filled by o.e.m.' for n in ref.values() if n), (t, body)
            others = {off: fmt[off] for off in range(4, ln) if off not in SMBIOS_SET[t] and
                      off in STRING_FIELDS.get(t, ())}
            assert not others, (t, others)
            for off in sorted(SMBIOS_SET[t]):
                v = SMBIOS_SET[t][off]
                if v is None:
                    fmt[off] = 0
                else:
                    new.append(v.encode())
                    fmt[off] = len(new)
            body = new
        if t == 10:
            assert body == [SMBIOS_IGD[0]] and fmt[4] == 0x83      # enabled, video
            body = [SMBIOS_IGD[1]]
        extra = []
        if t == 5:      # memory controller: the 865G has no ECC; DDR runs at 2.5 V
            assert fmt[4] == 0x06 and fmt[0x0D] == 0x02, fmt.hex()
            fmt[4], fmt[0x0D] = 0x03, 0x04                          # error detecting None, 2.5 V
            seen.add(t)
        if t == 17:     # memory device: drop the placeholder strings,
            n = body[0][-1:]                                        # keep DIMMn / BANKn
            assert ln == 0x1B and fmt[0x12] == 0x12 and bytes(fmt[0x10:0x12]) == b'\x01\x02', fmt.hex()
            assert bytes(fmt[0x17:0x1B]) == b'\x03\x04\x05\x06' and body == [
                b'DIMM' + n, b'BANK' + n, b'Manufacturer' + n, b'SerNum' + n, b'AssetTagNum' + n, b'PartNum' + n]
            fmt[0x17:0x1B] = bytes(4)
            body = body[:2]
            seen.add(t)
        if t == 9:      # slots: AGP is 8X on the 865G; add PCI2-PCI5 and the two ISA slots
            if body == [b'AGP']:
                assert fmt[5] == 0x11
                fmt[5] = 0x13
            else:
                assert body == [b'PCI1'] and fmt[5] == 0x06 and struct.unpack_from('<H', fmt, 9)[0] == 1
                for n in range(2, 6):           # slot IDs 2-5 match the IRQ routing table
                    f = bytearray(fmt)
                    handle += 1
                    struct.pack_into('<H', f, 2, handle)
                    struct.pack_into('<H', f, 9, n)
                    extra.append(bytes(f) + b'PCI%d\0\0' % n)
                for n in (1, 2):                # ISA, 16 bit, usage unknown, long, 5 V
                    handle += 1
                    extra.append(b'\x09\x0d' + struct.pack('<H', handle) +
                                 b'\x01\x03\x04\x02\x04\x00\x00\x04\x00' + b'ISA%d\0\0' % n)
            seen.add(t)
        out += fmt + (b''.join(s + b'\0' for s in body) + b'\0' if body else b'\0\0')
        out += b''.join(extra)
        if t == 127:
            break
        i = k
    assert k == end, (hex(k), hex(end))
    assert seen == set(SMBIOS_SET) | {5, 9, 17}
    assert not any(dmi[end:]) and len(out) + 0x10 <= end    # table stays within its stock size
    res = bytearray(dmi[:0x10]) + out
    struct.pack_into('<H', res, 0x0D, len(res))
    res += bytes(len(dmi) - len(res))
    print('SMBIOS: system/board/chassis maker ANOVO, product AIMB-865, IGD name; table %X -> %X bytes'
          % (end, struct.unpack_from('<H', res, 0x0D)[0]))
    return res


# string-valued fields (SMBIOS 2.3) of the structures above
STRING_FIELDS = {1: (0x04, 0x05, 0x06, 0x07), 2: (0x04, 0x05, 0x06, 0x07, 0x08, 0x0A),
                 3: (0x04, 0x06, 0x07, 0x08)}
BIOS_ID_DATE = {'865GV00C': b'-092309-', '865GV008': b'-013108-'}   # POST bottom line MMDDYY
if len(args) not in (2, 3) or any(a.startswith('-') for a in args):
    sys.exit(__doc__)
src, dst = args[:2]
UCODE_SRC = args[2] if len(args) == 3 else None
stock = open(src, 'rb').read()
img = bytearray(stock)
h = hashlib.sha256(img).hexdigest().upper()
if h not in PROFILES:
    sys.exit('input is not a supported stock image (sha256 %s)' % h)
P = PROFILES[h]
print('stock image:', P['name'])
mods = ami8.walk(bytes(img))
by_fo = {m['fo']: m for m in mods}
slab_m, lang_m = by_fo[P['slab_fo']], by_fo[P['lang_fo']]
assert slab_m['id'] == 0x1B and lang_m['id'] == 0x21

# ------------------------------------------------------------------ SLAB patch
slab = bytearray(ami8.module_data(bytes(img), slab_m))
SEG0 = struct.unpack_from('<H', slab, 2)[0]          # file offset of F000 segment data (0x2EA)
assert SEG0 == 0x2EA
F000_SUM = sum(slab[SEG0:SEG0 + 0x10000]) & 0xFF       # kept unchanged by the compensation byte

# token reader: far entry F000:tokread is "call near; retf"
tr = SEG0 + P['tokread']
assert slab[tr] == 0xE8 and slab[tr + 3] == 0xCB, slab[tr:tr + 4].hex()

code, labels = dmafix_asm.assemble(tokread=P['tokread'], mode_tok=P['mode_tok'], ecp_tok=P['ecp_tok'])
ORG = dmafix_asm.ORG
fo = SEG0 + ORG
# padding region F000:F85C..F000:FA5F must be zero and unreferenced (checked separately)
assert slab[SEG0 + 0xF859] == 0xE9                      # INT 15h fixed entry jmp at F000:F859
assert all(b == 0 for b in slab[SEG0 + 0xF85C:SEG0 + 0xFA60]), 'padding not empty'
assert ORG + len(code) <= 0xFA40
slab[fo:fo + len(code)] = code
COMP_AT = fo + len(code) + 1        # F000 sum compensation byte (padding right after the routine)

# hook in the POST PnP routine, after the DMA Reserved bitmap is built in DL
HOOK = P['hook']
assert bytes(slab[HOOK:HOOK + 7]) == bytes.fromhex('526633d2668bda'), slab[HOOK:HOOK + 7].hex()
# sanity: preceding code is the 6-entry DMA token loop (mov si,1D42h / mov cx,6)
assert bytes(slab[P['loop']:P['loop'] + 6]) == bytes.fromhex('be421db90600')
slab[HOOK:HOOK + 7] = b'\x9a' + struct.pack('<HH', ORG, 0xF000) + b'\x90\x90'

# ------------------------------------------------------------------ help string (same length)
lang = bytearray(ami8.module_data(bytes(img), lang_m))
def str_at(i):
    o = struct.unpack_from('<H', lang, 0x18 + 2 * i)[0] + 0x18
    e = lang.index(b'\0', o)
    return o, bytes(lang[o:e])
o, old = str_at(P['help_id'])
assert old.startswith(b'Available: Specified\rDMA is available'), old
new_lines = [
    'All DMA goes to ISA',
    'slot (PC/PCI) except',
    'FDC/ECP DMA (LPC).',
    'Available: PnP cards',
    'may use it. Reserved:',
    'for non-PnP ISA card.',
]
new = '\r'.join(new_lines).encode('latin1')
assert all(len(l) <= 22 for l in new_lines)
assert len(new) <= len(old), (len(new), len(old))
new = new + b' ' * (len(old) - len(new))
lang[o:o + len(old)] = new

extra = []          # (module, data) to place besides SLAB and the strings
def str_id(text):
    first = struct.unpack_from('<H', lang, 0x18)[0]
    ids = [i for i in range((first - 0x18) // 2) if str_at(i)[1] == text]
    assert len(ids) == 1, (text, ids)
    return ids[0]
# -------------------------------------------------- BIOS date (F000 segment) and SMBIOS date
old_date = bytes(slab[SEG0 + 0xFFF5:SEG0 + 0xFFFD])
assert old_date[2:3] == b'/' and old_date[5:6] == b'/', old_date
n = 0
p = slab.find(old_date, SEG0)
while 0 <= p < SEG0 + 0x10000:
    slab[p:p + 8] = NEW_DATE.encode()
    n += 1
    p = slab.find(old_date, p + 8)
assert n >= 2 and old_date not in slab, n
print('BIOS date %s -> %s (%d places in F000)' % (old_date.decode(), NEW_DATE, n))
dmi_m = [m for m in mods if m['id'] == 0x06]
assert len(dmi_m) == 1
dmi = bytearray(ami8.module_data(bytes(img), dmi_m[0]))
old4 = old_date[:6] + b'20' + old_date[6:]
new4 = (NEW_DATE[:6] + '20' + NEW_DATE[6:]).encode()
assert dmi.count(old4) == 1, dmi.count(old4)
dmi = dmi.replace(old4, new4)
dmi[:] = smbios_strings(dmi)
extra.append((dmi_m[0], dmi))

# -------------------------------------------------- copyright year (setup footer + POST)
sc_m = [m for m in mods if m['id'] == 0x04]
assert len(sc_m) == 1
sc = bytearray(ami8.module_data(bytes(img), sc_m[0]))
assert sc.count(NEW_COPY[0]) == 1 and slab.count(NEW_COPY[0]) == 1
sc = sc.replace(*NEW_COPY)
slab[:] = slab.replace(*NEW_COPY)
extra.append((sc_m[0], sc))
print('copyright %s -> %s (setup footer, POST)' % (NEW_COPY[0].decode(), NEW_COPY[1].decode()))

# -------------------------------------------------- default system date (RTC invalid / battery)
# POST sets the date with int 1Ah AH=5 (CX=2002h, DX=0101h) when the RTC is invalid
old = bytes.fromhex('b405ba0101b90220cd1a')
assert slab.count(old) == 1, slab.count(old)
p = slab.index(old)
cy, mo, dy = RTC_DEFAULT
slab[p + 3:p + 5] = bytes([dy, mo])                  # DL = day, DH = month
slab[p + 6:p + 8] = struct.pack('<H', cy)            # CL = year, CH = century
print('default system date 01/01/2002 -> %02X/%02X/%04X (SLAB %X)' % (mo, dy, cy, p))
# POST "AMIBIOS(C)2005 American Megatrends, Inc." line (F000 segment)
assert slab.count(POST_COPY[0]) == 1
p = slab.index(POST_COPY[0])
assert SEG0 <= p < SEG0 + 0x10000
slab[p:p + len(POST_COPY[0])] = POST_COPY[1]
print('POST copyright (C)2005 -> (C)2027 (F000:%X)' % (p - SEG0))
# BIOS ID string (bottom line of the POST screen) "63-0100-000001-00101111-MMDDYY-SPDALE_G"
old_id = b'-00101111' + BIOS_ID_DATE[P['name']] + b'SPDALE_G'
assert slab.count(old_id) == 1
p = slab.index(old_id)
assert SEG0 <= p < SEG0 + 0x10000
new_id = b'-' + (NEW_DATE[:2] + NEW_DATE[3:5] + NEW_DATE[6:]).encode() + b'-'
slab[p + 9:p + 17] = new_id
print('BIOS ID string date %s -> %s (F000:%X)' % (BIOS_ID_DATE[P['name']][1:7].decode(),
                                                 new_id[1:7].decode(), p - SEG0))

# Intel Virtualization Tech: setup greys it out when MSR 3Ah is locked, which POST always does.
# Take the normal exit instead; POST applies the value at the next boot.
id_vt = str_id(b'Intel(R) Virtualization Tech')
r = [i for i in range(len(slab) - 8) if slab[i] == 1 and struct.unpack_from('<H', slab, i + 1)[0] == id_vt
     and slab[i + 5] == 0xC1]
assert len(r) == 1, r
vt_tok = struct.unpack_from('<H', slab, r[0] + 3)[0]    # 14AAh (00C) / 14B1h (008)
vt = b'\xb8' + struct.pack('<H', vt_tok) + b'\x9a'
k = [i for i in range(len(slab) - 32) if slab[i:i + 4] == vt and slab[i + 8:i + 10] == b'\x8b\xf8'
     and slab[i + 10:i + 22] == bytes.fromhex('66b93a0000000f32a8010f84')
     and slab[i + 24:i + 28] == bytes.fromhex('33c9a806')]
assert len(k) == 1, k
j = k[0] + 20                                           # jz <normal exit>  (0F 84 rel16)
rel = struct.unpack_from('<h', slab, j + 2)[0]
assert slab[j + 4 + rel:j + 4 + rel + 2] == b'\xb4\x02'  # mov ah,2
slab[j:j + 4] = b'\xe9' + struct.pack('<h', rel + 1) + b'\x90'
print('Virtualization Tech: no longer greyed out when MSR 3Ah is locked (SLAB %X)' % j)

# ACPI Aware O/S is defined but on no page. Add it to the top of Advanced ACPI Configuration,
# move the following pages down 3 bytes and fix the pointers to them.
id_aware, id_adv = str_id(b'ACPI Aware O/S'), str_id(b'Advanced ACPI Configuration')
rec = [i for i in range(len(slab) - 8) if slab[i] == 1 and struct.unpack_from('<H', slab, i + 1)[0] == id_aware
       and slab[i + 5] == 0x81 and slab[i + 4] == 0x14]      # token 14C0h (00C) / 14C7h (008)
assert len(rec) == 1, rec
rec = rec[0]
t = [i for i in range(len(slab) - 8) if slab[i:i + 4] == b'\x44\x00' + struct.pack('<H', id_adv)]
assert len(t) == 1, t
t = t[0]
pg = t - 4                                              # page: 44 01 <str> 44 00 <title> 43 01 41 ...
assert slab[pg:pg + 2] == b'\x44\x01' and slab[t + 4:t + 7] == b'\x43\x01\x41'
lk = [i for i in range(len(slab) - 8) if slab[i] == 0x42 and struct.unpack_from('<H', slab, i + 1)[0] == id_adv
      and slab[i + 3] == 1]
assert len(lk) == 1, lk
B = pg - struct.unpack_from('<H', slab, lk[0] + 4)[0]
rp = rec - B
kids = [i for i in range(rec, rec + 0x60) if slab[i:i + 3] == struct.pack('<H', rp) + b'\x80']
assert len(kids) == 4, kids                             # children: suppressed while it is "No"
assert not any(slab[i:i + 3] == b'\x41' + struct.pack('<H', rp) for i in range(B, B + 0x10000)), 'already on a page'
ins = t + 6
z = slab.index(b'\x00\x00\x00\x00', ins)                # z = terminator of the last page
code = z + 1
while slab[code] == 0:
    code += 1
assert code - (z + 1) >= 3 and (code - B) % 16 == 0, (hex(z), hex(code))
def target(i):
    return B + struct.unpack_from('<H', slab, i + 4)[0]
refs = [i for i in range(B, z) if slab[i] == 0x42 and slab[i + 3] == 1 and ins <= target(i) <= z
        and slab[target(i):target(i) + 2] == b'\x44\x01']
assert len(refs) == 6, [hex(i) for i in refs]          # Power tab, Exit tab, MPS, SMBIOS, USB, USB mass storage
# Its stock record has no option list, so setup misreads the next record. Write a complete
# No/Yes record into a 15-byte gap in the setup code and point the page item and children at it.
assert slab[rec + 5:rec + 7] == b'\x81\x00'
id_no, id_yes = str_id(b'No'), str_id(b'Yes')
pnp = [i for i in range(B, B + 0x10000) if slab[i] == 1 and struct.unpack_from('<H', slab, i + 1)[0] ==
       str_id(b'Plug & Play O/S') and slab[i + 5:i + 7] == b'\x81\x02']
assert len(pnp) == 1 and slab[pnp[0] + 9:pnp[0] + 14] == b'\x02' + struct.pack('<HH', id_no, id_yes)
new_rec = bytes(slab[rec:rec + 5]) + b'\x81\x02' + bytes(slab[rec + 7:rec + 9]) + \
    b'\x02' + struct.pack('<HH', id_no, id_yes)
gaps = []
i = z + 4
while i < B + 0x10000:
    if slab[i] == 0 and slab[i - 1] in (0xC3, 0xCB):
        e = i
        while slab[e] == 0:
            e += 1
        if e - i == 15 and (e - B) % 16 == 0:
            gaps.append(i)
        i = e
    i += 1
assert gaps, 'no 15-byte alignment gap'
nr = gaps[0] + 1                                        # keep one zero after the ret
slab[nr:nr + 14] = new_rec
nrp = nr - B
for k_ in kids:
    struct.pack_into('<H', slab, k_, nrp)
# help text (same string id, padded to the stock length)
o, old = str_at(struct.unpack_from('<H', slab, rec + 7)[0])
assert old.startswith(b'Enable / Disable\rACPI support for'), old
help_lines = ['Yes: OS uses ACPI', '(Win 2000/XP, Linux)', 'No: APM only, for',
              'DOS, Win 95/98/ME,', 'NT 4.0. Set before', 'installing the OS.']
assert all(len(l) <= 22 for l in help_lines)
h_ = '\r'.join(help_lines).encode('latin1')
assert len(h_) <= len(old)
lang[o:o + len(old)] = h_ + b' ' * (len(old) - len(h_))
for i in refs:
    struct.pack_into('<H', slab, i + 4, target(i) + 3 - B)
slab[ins:z + 4] = b'\x41' + struct.pack('<H', nrp) + slab[ins:z + 1]
print('ACPI Aware O/S added to Advanced ACPI Configuration (new No/Yes record %04X at SLAB %X, '
      '%d page pointers moved)' % (nrp, nr, len(refs)))

# The ACPI Settings submenus are hidden while ACPI Aware O/S = No, so it can't be turned back
# on. Make their visibility callback return 0 (shown).
acb = struct.unpack_from('<H', slab, lk[0] + 10)[0]
a = B + acb
assert slab[a:a + 20] == bytes.fromhex('558bec83c506837e00007402eb18531e56c57602'), slab[a:a + 20].hex()
assert slab[a + 20] == 0xB8 and slab[a + 21:a + 23] == slab[rec + 3:rec + 5]          # mov ax,<ACPI Aware token>
assert slab[a + 28:a + 39] == bytes.fromhex('5e1f5bb800c0740233c05d')
nlinks = sum(1 for i in range(B, z) if slab[i] == 0x42 and slab[i + 3] == 1 and
             struct.unpack_from('<H', slab, i + 10)[0] == acb and slab[i + 6] == 0xA1)
assert nlinks in (2, 3), nlinks                         # 008 also has General ACPI Configuration
slab[a + 33] = 0x00                                     # mov ax,0C000h -> mov ax,0
print('ACPI Settings: %d submenus stay visible with ACPI Aware O/S = No (callback %04X)' % (nlinks, acb))

# New help texts for Internal Graphics Mode, MPS Revision and SMBIOS SMI Support.
# They are longer than stock, so the string area is re-packed.
HELP = {}
for name, start, lines in (
        (b'MPS Revision', b'Select MPS\rRevision.',
         ['MP table version for', 'non-ACPI OSes (NT 4,', 'Linux acpi=off).',
          '1.4: recommended.', '1.1: if 1.4 fails.']),
        (b'Smbios Smi Support', b'SMBIOS SMI Wrapper support',
         ['DMI tool access via', 'PnP BIOS 50h-54h.',
          'Disabled: the SMBIOS', 'table is still there.']),
        (b'Internal Graphics Mode Select', b'Select the amount of',
         ['Onboard graphics RAM.', 'Auto/Disabled: none', 'if a PCI/AGP VGA card',
          'is found, else RAM is', 'used. The OS still', 'sees it.'])):
    sid = str_id(name)
    r_ = [i for i in range(B, B + 0x10000) if slab[i] == 1 and struct.unpack_from('<H', slab, i + 1)[0] == sid
          and slab[i + 5] & 0x80]
    assert len(r_) == 1, (name, r_)
    hid = struct.unpack_from('<H', slab, r_[0] + 7)[0]
    assert str_at(hid)[1].startswith(start), str_at(hid)
    assert all(len(l) <= 22 for l in lines)
    HELP[hid] = '\r'.join(lines).encode('latin1')
# item name "Internal Graphics Mode Select" -> "Internal Graphics Mode" (frees string space)
HELP[str_id(b'Internal Graphics Mode Select')] = b'Internal Graphics Mode'
first = struct.unpack_from('<H', lang, 0x18)[0]
n_str = first // 2                                      # offsets are relative to 18h
offs = [struct.unpack_from('<H', lang, 0x18 + 2 * i)[0] for i in range(n_str)]
assert min(offs) == first and lang[-1] == 0
for hid in HELP:
    assert offs.count(offs[hid]) == 1                   # not shared with another id
body, new_off, pos = bytearray(), {}, first + 0x18
for o in sorted(set(offs)):
    new_off[o] = pos - 0x18
    e = lang.index(b'\0', o + 0x18)
    s_ = bytes(lang[o + 0x18:e])
    for hid, txt in HELP.items():
        if offs[hid] == o:
            s_ = txt
    body += s_ + b'\0'
    pos += len(s_) + 1
assert first + 0x18 + sum(len(lang[o + 0x18:lang.index(b'\0', o + 0x18)]) + 1 for o in set(offs)) == len(lang)
grown = bytearray(lang[:first + 0x18]) + body
for i in range(n_str):
    struct.pack_into('<H', grown, 0x18 + 2 * i, new_off[offs[i]])
assert max(new_off.values()) < 0x10000
print('help texts: MPS Revision, SMBIOS SMI Support, Internal Graphics Mode (renamed) (strings %X -> %X bytes)'
      % (len(lang), len(grown)))
lang[:] = grown
# "Smbios" -> "SMBIOS" in the setup strings (item, submenu, page titles); same length, in place
n = 0
for old, new in ((b'Smbios Smi Support\0', b'SMBIOS SMI Support\0'), (b'Smbios Configuration', b'SMBIOS Configuration')):
    n += lang.count(old)
    lang[:] = lang.replace(old, new)
assert n == 4 and b'Smbios' not in lang, n
print('setup strings: Smbios -> SMBIOS (%d)' % n)

# Onboard graphics. The 82865GV can't hide the IGD (GC bit 3 is read-only 0), and stock Disabled
# with no add-in card leaves the screen dark. When GC is set and the value is Disabled or Auto,
# look for a VGA card behind the hub-PCI bridge (D1Eh) and the AGP bridge (D1h). None found ->
# use 8MB for this boot; the setup value doesn't change.
sid = str_id(b'Internal Graphics Mode')                 # renamed above (stock: "... Mode Select")
r_ = [i for i in range(B, B + 0x10000) if slab[i] == 1 and struct.unpack_from('<H', slab, i + 1)[0] == sid
      and slab[i + 5:i + 7] == b'\x81\x02']
assert len(r_) == 1, r_
igd_tok = struct.unpack_from('<H', slab, r_[0] + 3)[0]
assert igd_tok >> 12 == 3 and str_at(struct.unpack_from('<H', slab, r_[0] + 10)[0])[1] == b'Disabled'
k = [i for i in range(len(slab) - 16) if slab[i:i + 4] == b'\xb8' + struct.pack('<H', igd_tok) + b'\x9a'
     and slab[i + 6:i + 14] == b'\x00\xf0\xc0\xe0\x04\xb4\x52\x9a']
assert len(k) == 1, k
gms = k[0]
assert struct.unpack_from('<H', slab, gms + 4)[0] == P['tokread']
# options: Disabled, 1MB, 4MB, 8MB = GMS encodings 0..3
assert [str_at(struct.unpack_from('<H', slab, r_[0] + 10 + 2 * j)[0])[1] for j in (0, 3)] == [b'Disabled', b'Enabled, 8MB']
FS_AT = (COMP_AT + 2 - SEG0 + 0x0F) & ~0x0F
fs = bytearray(bytes.fromhex(
    'b878569a341200f03c06740408c0752c665366516652665666be18f00080e81c00720f66be18080080e811007204'
    'b003eb0230c0665e665a6659665bcb6689f0b000e86a0083f8ff74636689f0e85f006689c388e108c975196689d9'
    '6681e1000000ff6681c9000101006689f0e84b00b101660fb6d166c1e2106681ca08000080b5206689d0e8260066'
    'c1e8103d0003740e6681c200080000fecd75e6f8eb01f99c6689f06689d9e810009dc3f8c352baf80c66efb2fc66'
    'ed5ac352baf80c66efb2fc6689c866ef5ac3'))
assert len(fs) == 0xCA and fs[1:3] == b'\x78\x56' and fs[4:6] == b'\x34\x12'
struct.pack_into('<H', fs, 1, igd_tok)
struct.pack_into('<H', fs, 4, P['tokread'])
assert FS_AT + len(fs) <= 0xFA40 and not any(slab[SEG0 + FS_AT:SEG0 + FS_AT + len(fs)])
slab[SEG0 + FS_AT:SEG0 + FS_AT + len(fs)] = fs
slab[gms:gms + 8] = b'\x9a' + struct.pack('<HH', FS_AT, 0xF000) + b'\x90\x90\x90'
print('IGD failsafe: Disabled with no PCI/AGP VGA card -> Enabled, 8MB for that boot (F000:%X)' % FS_AT)

# Add "Auto" (value 6) and make it the default in both default CMOS images. The routine above
# treats it like Disabled: card found -> no stolen memory, none -> 8MB.
auto_ids = [i for i in range((struct.unpack_from('<H', lang, 0x18)[0]) // 2) if str_at(i)[1] == b'Auto']
assert auto_ids, 'Auto'
o6 = r_[0] + 10 + 2 * 6
assert slab[o6:o6 + 4] == b'\xff\xff\xff\xff' and slab[r_[0] + 9] == 8
struct.pack_into('<H', slab, o6, auto_ids[0])
bit = igd_tok & 0xFFF
byte_, sh = bit >> 3, bit & 7
mask = 7 << sh
tabs = [struct.unpack_from('<H', slab, i + 6)[0] for i in range(SEG0, SEG0 + 0x10000 - 12)
        if slab[i:i + 6] == b'\x83\xfb\x10\x72\x25\xbe' and slab[i + 8:i + 11] == b'\x83\xfa\x08']
assert len(tabs) == 2 and len(set(tabs)) == 2, [hex(t) for t in tabs]
for t in tabs:
    p = SEG0 + t + byte_ - 0x10
    assert (slab[p] & mask) >> sh == 3, (hex(t), hex(slab[p]))
    slab[p] = (slab[p] & ~mask & 0xFF) | (6 << sh)
print('Internal Graphics Mode: Auto option (value 6) added and made the default (CMOS %02Xh, tables %s)'
      % (byte_, ' '.join('F000:%X' % t for t in tabs)))

# PCIPnP: IRQ 5, DMA 1 and DMA 5 default to Reserved (Sound Blaster). Otherwise PCI routing could
# give IRQ 5 to SATA, and an ISA card on IRQ 5 would hang SATA boot. 1-bit tokens, 0 = Available.
for name in (b'IRQ5', b'DMA Channel 1', b'DMA Channel 5'):
    nid = str_id(name)
    rr = [i for i in range(B, B + 0x10000) if slab[i] == 1 and struct.unpack_from('<H', slab, i + 1)[0] == nid
          and slab[i + 5:i + 7] == b'\x81\x02']
    assert len(rr) == 1, (name, rr)
    assert slab[rr[0] + 9] == 2 and [str_at(struct.unpack_from('<H', slab, rr[0] + 10 + 2 * j)[0])[1]
                                      for j in (0, 1)] == [b'Available', b'Reserved'], name
    tk = struct.unpack_from('<H', slab, rr[0] + 3)[0]
    assert tk >> 12 == 1, hex(tk)
    by, sh = (tk & 0xFFF) >> 3, tk & 7
    for t in tabs:
        p = SEG0 + t + by - 0x10
        assert (slab[p] >> sh) & 1 == 0, (name, hex(t))
        slab[p] |= 1 << sh
    print('PCIPnP %s: default Available -> Reserved (CMOS %02Xh bit %d)' % (name.decode(), by, sh))

# 00C only: PCI IRQ routing table ($IRT) link masks. POST picks each link's IRQ from the
# priority list at F000:5990, limited by the link mask (stock DCF8h). New masks: no IRQ 7 on any
# link (left for ISA cards); PIRQA (graphics) not IRQ 11 and PIRQC (SATA) not IRQ 10, so they
# don't share an IRQ (that hung Windows Vista+ on SATA).
if P['name'] == '865GV00C':
    irt = slab.find(b'$IRT', SEG0, SEG0 + 0x10000)
    assert irt > 0 and slab.find(b'$IRT', irt + 1, SEG0 + 0x10000) < 0
    cnt = slab[irt + 5]
    tp = SEG0 + struct.unpack_from('<H', slab, irt + 8)[0]
    n_ = 0
    for k in range(cnt):
        for pin in range(4):
            o = tp + 16 * k + 2 + 3 * pin
            link, bm = slab[o], struct.unpack_from('<H', slab, o + 1)[0]
            if link == 0:
                assert bm == 0
                continue
            assert bm == 0xDCF8, (k, pin, hex(link), hex(bm))
            bm &= ~(1 << 7)
            if link == 0x60:
                bm &= ~(1 << 11)
            elif link == 0x62:
                bm &= ~(1 << 10)
            struct.pack_into('<H', slab, o + 1, bm)
            n_ += 1
    print('IRQ routing masks: %d link entries, IRQ 7 removed; PIRQA without 11, PIRQC without 10' % n_)

# 00C only: USB 2.0 Controller = Enabled and Mode = HiSpeed in both default tables.
# Controller record: 01 <str> <token> 91 02 <help> <3 bytes> <n> <options>, Enabled = 0.
# Mode options come from setup code: [FullSpeed, HiSpeed], HiSpeed = 1.
if P['name'] == '865GV00C':
    def usb_rec(name, flags):
        nid = str_id(name)
        r = [i for i in range(B, B + 0x10000) if slab[i] == 1 and struct.unpack_from('<H', slab, i + 1)[0] == nid
             and slab[i + 5:i + 7] == flags]
        assert len(r) == 1, (name, r)
        tk = struct.unpack_from('<H', slab, r[0] + 3)[0]
        assert tk >> 12 == 1, hex(tk)
        return r[0], tk
    def set_bit(tk, v, label):
        by, sh = (tk & 0xFFF) >> 3, tk & 7
        was = []
        for t in tabs:
            p = SEG0 + t + by - 0x10
            was.append((slab[p] >> sh) & 1)
            slab[p] = (slab[p] & ~(1 << sh)) | (v << sh)
        print('%s: defaults %s -> %d (CMOS %02Xh bit %d)' % (label, was, v, by, sh))
    r, tk = usb_rec(b'USB 2.0 Controller', b'\x91\x02')
    n = slab[r + 12]
    opts = [str_at(struct.unpack_from('<H', slab, r + 13 + 2 * j)[0])[1] for j in range(n)]
    assert opts == [b'Enabled', b'Disabled'], opts
    set_bit(tk, 0, 'USB 2.0 Controller = Enabled')
    r, tk = usb_rec(b'USB 2.0 Controller Mode', b'\xc1\x00')
    mt_ = struct.pack('<HH', str_id(b'FullSpeed'), str_id(b'HiSpeed'))
    assert slab.count(mt_) == 1
    set_bit(tk, 1, 'USB 2.0 Controller Mode = HiSpeed')

# SMBIOS: type 17 memory type = DDR (12h) unless the socket is empty (02h);
# type 9 AGP usage check matches AGP 8X (13h).
k = [i for i in range(len(slab) - 16) if slab[i:i + 16] ==
     b'\x88\x54\x0e\x88\x4c\x0f\x88\x6c\x12\x66\xc1\xea\x10\x89\x54\x15']
assert len(k) == 1, k
MT_AT = (FS_AT + len(fs) + 0x0F) & ~0x0F
mt = (b'\x80\xfd\x02' b'\x74\x02' b'\xb5\x12'     # cmp ch,2 / je +2 / mov ch,12h
      b'\x88\x6c\x12' b'\x66\xc1\xea\x10' b'\xcb')  # mov [si+12h],ch / shr edx,16 / retf
assert MT_AT + len(mt) <= 0xFA40 and not any(slab[SEG0 + MT_AT:SEG0 + MT_AT + len(mt)])
slab[SEG0 + MT_AT:SEG0 + MT_AT + len(mt)] = mt
slab[k[0] + 6:k[0] + 13] = b'\x9a' + struct.pack('<HH', MT_AT, 0xF000) + b'\x90\x90'
agp9 = b'\x80\x7c\x05\x0f\x74\x0e\x80\x7c\x05\x10\x74\x08\x80\x7c\x05\x11\x74\x02'
assert slab.count(agp9) == 1
p = slab.index(agp9)
slab[p + 15] = 0x13
print('SMBIOS updaters: memory type kept DDR, AGP 8X slot usage detected')

# Secondary PATA (CF slot + 44-pin header): with a drive on both, UDMA3+ gives DMA errors.
# Wrap the host cable check: on port 170h, if both drives answer, report a 40-wire cable
# (UDMA2 max) and clear the 80-wire bits in D1F1 54h that OS drivers read.
# The code goes at the end of the zero padding (up to F000:FA5F).
seg1 = SEG0 + 0x10000                                       # 4000 segment data follows F000
assert struct.unpack_from('<I', slab, 8)[0] & 0x7FFFFFFF == 0x10000
cbody = b'\x50\xb8\x04\xf2\x9a'
cb_ = [i for i in range(seg1, seg1 + 0xC000) if slab[i:i + 5] == cbody and slab[i + 7:i + 9] == b'\x00\xf0'
       and b'\x66\xbe\x00\x01\xbc\xff' in slab[i:i + 0x50]]
assert len(cb_) == 1, cb_
c_off = cb_[0] - seg1
rmw = slab.index(b'\x50\xf6\xd7\x22\xc7\x0a\xc3\xe8', SEG0) - 3   # read-modify-write byte (near)
assert SEG0 <= rmw < SEG0 + 0x10000
far_rmw = [i for i in range(rmw, rmw + 0x20) if slab[i] == 0xE8 and slab[i + 3] == 0xCB
           and i + 3 + struct.unpack_from('<h', slab, i + 1)[0] == rmw]
assert len(far_rmw) == 1
rmw_f = far_rmw[0] - SEG0
site = b'\x9a' + struct.pack('<H', c_off) + b'\x00\x40\xcb'
assert slab.count(b'\x9a' + struct.pack('<H', c_off) + b'\x00\x40') == 1 and slab.count(site) == 1
CB_AT = (MT_AT + len(mt) + 0x0F) & ~0x0F
cbl = bytearray(bytes.fromhex(
    '9a908c00407255f6c104755081ff70017549608d5506ec88c4b3a0b70088d8ee42ececececec4a3c00740a3c7f74'
    '063cff7402fec780fbb0b3b075e188e0ee42ecececec4a80ff027510b454baf900bb00c09a512b00f061f9cb61f8'
    'cb'))
assert len(cbl) == 0x5D
struct.pack_into('<H', cbl, 1, c_off)
struct.pack_into('<H', cbl, 0x53, rmw_f)
assert CB_AT + len(cbl) <= 0xFA60 and not any(slab[SEG0 + CB_AT:SEG0 + CB_AT + len(cbl)])
slab[SEG0 + CB_AT:SEG0 + CB_AT + len(cbl)] = cbl
p = slab.index(site)
slab[p:p + 5] = b'\x9a' + struct.pack('<HH', CB_AT, 0xF000)
print('IDE: secondary PATA with 2 drives -> 40-wire (UDMA33) (4000:%X wrapped, F000:%X)' % (c_off, CB_AT))

# BIOS version 08.00.12 -> 08.00.13 (setup and SMBIOS), build date 12/09/2026.
for old_v, new_v in ((b'\xe008.00.12\x00', b'\xe0' + BIOS_VER[0] + b'\x00'),
                     (b'AMIBIOS 080012\x00', b'AMIBIOS ' + BIOS_VER[1] + b'\x00')):
    assert slab.count(old_v) == 1, old_v
    p = slab.index(old_v)
    assert SEG0 <= p < SEG0 + 0x10000
    slab[p:p + len(old_v)] = new_v
    if old_v.startswith(b'\xe0'):
        q = p + len(old_v)
        dd, mm, yy, cc = slab[q:q + 4]
        assert cc == 0x20 and yy in (0x08, 0x09), slab[q:q + 4].hex()
        slab[q:q + 4] = bytes([int(NEW_DATE[3:5], 16), int(NEW_DATE[:2], 16), int(NEW_DATE[6:], 16), 0x20])
print('BIOS version 08.00.12 -> %s (setup, SMBIOS), BCD build date -> %s' % (BIOS_VER[0].decode(), NEW_DATE))

# POST sign-on: add "Rev:1.0s1.2" (the tested board revision).
sign = slab.find(b' Ver:A0\r\nBIOS Date: ', SEG0)
assert SEG0 <= sign < SEG0 + 0x10000 and slab[sign - 14:sign - 8] == b'Build:'
end = slab.index(b'\x00', sign)
assert not any(slab[end:end + 0x40])
slab[sign + 7:end + len(BOARD_REV) + 5] = b' Rev:' + BOARD_REV + slab[sign + 7:end]
print('POST sign-on: Ver:A0 Rev:%s' % BOARD_REV.decode())

# POST logo (module 1Ah): 258x76, 4bpp, 16-colour palette at 20h, pixels at 56h.
# logo/ami_logo.bin comes from tools/mklogo.py.
logo_m = [m for m in mods if m['id'] == 0x1A]
assert len(logo_m) == 1
logo = bytearray(ami8.module_data(bytes(img), logo_m[0]))
assert logo[:4] == b'GRFX' and logo[0x1D:0x20] == b'IMA' and logo[0x52:0x56] == b'SIMA'
assert struct.unpack_from('<HH', logo, 0x12) == (258, 76) and len(logo) == 0x56 + 258 * 76 // 2
pix = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logo', 'ami_logo.bin'), 'rb').read()
assert len(pix) == 258 * 76 // 2
assert set(b >> 4 for b in pix) | set(b & 15 for b in pix) <= {0, 10, 11, 14, 15}
logo[0x56:] = pix
logo[0x20 + 3 * 10:0x20 + 3 * 12] = bytes([0x19, 0, 0, 0x33, 0, 0])   # 10 = #660000, 11 = #CC0000
extra.append((logo_m[0], logo))
print('POST logo replaced (logo/ami_logo.bin)')

# CPU microcode (00C only): replace 00C's 2008 updates with 865GV008's final ones.
# Module 11h is uncompressed; updates sit on 2 KB slots from fo+0Ch.
if P['name'] == '865GV00C':
    if not UCODE_SRC:
            sys.exit('865GV00C needs the stock 865GV008 image for its microcode:\n'
                     '  python tools/build.py ANOVO-865GV00C.BIN <output> 865GV008.rom')
    u_img = open(UCODE_SRC, 'rb').read()
    assert hashlib.sha256(u_img).hexdigest().upper() == UCODE_SHA, 'not the stock 865GV008 image'
    def ucode_area(im):
        m = [m for m in ami8.walk(im) if m['id'] == 0x11]
        assert len(m) == 1
        fo = m[0]['fo']
        slot = struct.unpack_from('<I', im, fo - 8)[0]
        lo, hi = fo + 0x0C, fo + 0x0C + slot - 8          # last 8 bytes: next module pre-header
        assert sum(struct.unpack_from('<%dI' % ((hi - fo + 8) // 4), im, fo - 8)) & 0xFFFFFFFF == 0
        return lo, hi
    def ucode_list(im, lo, hi):
        out, i = [], lo
        while i < hi and struct.unpack_from('<I', im, i)[0] == 1:
            ts = struct.unpack_from('<I', im, i + 32)[0] or 2048
            assert sum(struct.unpack_from('<%dI' % (ts // 4), im, i)) & 0xFFFFFFFF == 0
            out.append((struct.unpack_from('<I', im, i + 12)[0], struct.unpack_from('<I', im, i + 4)[0]))
            i += (ts + 0x7FF) & ~0x7FF
        assert not any(im[i:hi]), 'data after the last update'
        return out, i
    dlo, dhi = ucode_area(bytes(img))
    slo, shi = ucode_area(u_img)
    new, end = ucode_list(u_img, slo, shi)
    n = end - slo
    assert n <= dhi - dlo
    img[dlo:dhi] = u_img[slo:end] + bytes(dhi - dlo - n)
    assert ucode_list(bytes(img), dlo, dhi)[0] == new
    print('microcode: %d updates from 865GV008 (%s)' % (len(new), ' '.join('%X/%X' % u for u in new[11:])))

    # Use 865GV008's video BIOS (build 3409). 00C's (build 1236) hangs VBE callers:
    # Windows Vista+ at a blinking cursor, syslinux menus.
    def vga(im):
        m = [m for m in ami8.walk(im) if m['id'] == 0x20]
        m = [(m_, ami8.module_data(im, m_)) for m_ in m]
        m = [(m_, d_) for m_, d_ in m if d_[:2] == b'\x55\xaa'
             and d_[struct.unpack_from('<H', d_, 0x18)[0]:][:8] == b'PCIR\x86\x80\x72\x25']
        assert len(m) == 1
        return m[0]
    vm, vd = vga(bytes(img))
    _, sd = vga(u_img)
    assert b'Build Number: 1236 ' in vd and b'Build Number: 3409 ' in sd and len(sd) == len(vd)
    assert sum(sd[:sd[2] * 512]) & 0xFF == 0
    extra.append((vm, bytearray(sd)))
    print('video BIOS: Intel build 3409 from 865GV008 (was build 1236)')
# keep the F000 segment 8-bit sum unchanged
slab[COMP_AT] = 0
slab[COMP_AT] = (F000_SUM - sum(slab[SEG0:SEG0 + 0x10000])) & 0xFF
assert sum(slab[SEG0:SEG0 + 0x10000]) & 0xFF == F000_SUM


# ------------------------------------------------------------------ recompress + place
def place(m, data, block):
    comp_ = lh5.encode(bytes(data), block=block)
    assert lh5.decode(comp_, len(data)) == bytes(data), 'roundtrip failed'
    fo = m['fo']
    slot, _ = struct.unpack_from('<II', img, fo - 8)       # module pre-header: [slot size][checksum]
    # slot = ROMSize rounded up to a dword
    assert slot == (m['romsize'] + 3) & ~3, (hex(slot), hex(m['romsize']))
    # The last 8 bytes of the slot are the next module's pre-header: don't touch them.
    room = slot - 8
    assert len(comp_) <= room, ('module grows', hex(len(comp_)), hex(room))
    start = fo + 0x14
    # Keep ROMSize at stock (AFUDOS walks modules by size); zero-pad the stream.
    img[start:start + room] = comp_ + b'\x00' * (room - len(comp_))
    assert struct.unpack_from('<I', img, fo + 12)[0] == m['romsize']
    if len(data) != m['expsize']:                          # the string module grows: header expanded size
        assert struct.unpack_from('<I', img, fo + 16)[0] == m['expsize']
        struct.pack_into('<I', img, fo + 16, len(data))
    # Module checksum: dword sum of [pre-header, next pre-header) == 0.
    a, b = fo - 8, fo + 0x14 + slot - 8
    struct.pack_into('<I', img, fo - 4, 0)
    s_ = sum(struct.unpack_from('<%dI' % ((b - a) // 4), img, a)) & 0xFFFFFFFF
    struct.pack_into('<I', img, fo - 4, (-s_) & 0xFFFFFFFF)
    print('module %02x: %x -> %x bytes (slot %x)' % (m['id'], m['romsize'], len(comp_), room))

place(slab_m, slab, 0x2800)
place(lang_m, lang, 0x2800)
for m_, data_ in extra:
    place(m_, data_, 0x2800)

# ------------------------------------------------------------------ image checksum: dword sum of [start, 60000h) == 0
hdr = bytes(img).find(b'AMIBIOSC0800')
crclen = struct.unpack_from('<H', img, hdr + 12)[0]
start = 0x60000 - crclen * 8
assert start == min(m['fo'] for m in mods) - 8, hex(start)   # 1CA8h (00C) / 7C98h (008)
assert sum(struct.unpack_from('<%dI' % ((0x60000 - start) // 4), stock, start)) & 0xFFFFFFFF == 0
fld = hdr + 14
assert fld % 4 == 0
struct.pack_into('<I', img, fld, 0)
s = sum(struct.unpack_from('<%dI' % ((0x60000 - start) // 4), img, start)) & 0xFFFFFFFF
struct.pack_into('<I', img, fld, (-s) & 0xFFFFFFFF)
assert sum(struct.unpack_from('<%dI' % ((0x60000 - start) // 4), img, start)) & 0xFFFFFFFF == 0

h = hashlib.sha256(img).hexdigest().upper()
open(dst, 'wb').write(img)
print('written', dst, 'balance dword %08x' % struct.unpack_from('<I', img, fld)[0])
exp = P['expect']
if exp:
    print('sha256', h, '(matches release)' if h == exp else '(DIFFERS from release!)')
else:
    print('sha256', h)
