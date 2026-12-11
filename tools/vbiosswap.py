"""Replace the onboard video BIOS in an 865GV00C image with 865GV008's.

865GV00C's Intel video BIOS (build 1236) hangs VESA (VBE) callers: Windows Vista to 11 stop at a
blinking cursor and Linux live USB menus never draw. Its font is also damaged. 865GV008's build
3409 works. This script puts vbios/intel_865g_vbios_3409.bin into the video BIOS module (20h,
8086:2572), recompresses it into the same slot and fixes the checksums. Nothing else changes.
Use it on the stock 865GV00C image; build.py images already have build 3409.

usage: python tools/vbiosswap.py <865GV00C image> <output image>
       python tools/vbiosswap.py --extract <stock 865GV008 image> <output .bin>   (re-create the .bin)

Flash at your own risk and keep a recovery option.
"""
import sys, os, struct, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lh5, ami8

VBIOS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'vbios', 'intel_865g_vbios_3409.bin')
VBIOS_SHA = 'E5D972A329B651EC9C684F5A54F3B2E5B20C9567002DBAC27F5A3578EBA7E64C'
STOCK_008_SHA = '3D4118F84F0150DC2CE996EB179B322C98E2788EBA5CDEEB16FB886047E24863'
IGD = 0x25728086                      # module 20h "realcs": PCI device 2572h, vendor 8086h


def vga_module(img):
    m = [m for m in ami8.walk(img) if m['id'] == 0x20 and m['realcs'] == IGD]
    assert len(m) == 1, 'no single Intel 865G video BIOS module (20h, 8086:2572) in this image'
    return m[0]


def build_of(rom):
    i = rom.find(b'Build Number: ')
    return rom[i + 14:i + 18].decode('latin1') if i >= 0 else '?'


if len(sys.argv) != 3 and not (len(sys.argv) == 4 and sys.argv[1] == '--extract'):
    sys.exit(__doc__)

if sys.argv[1] == '--extract':
    img = open(sys.argv[2], 'rb').read()
    assert hashlib.sha256(img).hexdigest().upper() == STOCK_008_SHA, 'not the stock 865GV008 image'
    rom = ami8.module_data(img, vga_module(img))
    assert hashlib.sha256(rom).hexdigest().upper() == VBIOS_SHA
    open(sys.argv[3], 'wb').write(rom)
    print('written', sys.argv[3], '(Intel 865G video BIOS build %s, %d bytes)' % (build_of(rom), len(rom)))
    sys.exit(0)

src, dst = sys.argv[1], sys.argv[2]
new = open(VBIOS, 'rb').read()
assert hashlib.sha256(new).hexdigest().upper() == VBIOS_SHA, VBIOS + ' is not the expected build-3409 ROM'
assert new[:2] == b'\x55\xaa' and new[2] * 512 == len(new) and sum(new) & 0xFF == 0

img = bytearray(open(src, 'rb').read())
assert bytes(img).find(b'AMIBIOSC0800') >= 0, 'not an AMIBIOS8 image'
mods = ami8.walk(bytes(img))
m = vga_module(bytes(img))
old = ami8.module_data(bytes(img), m)
assert len(old) == len(new) == m['expsize'] and old[:2] == b'\x55\xaa'
if old == new:
    sys.exit('this image already has video BIOS build 3409: nothing to do')
assert build_of(old) == '1236', 'expected the 865GV00C video BIOS (build 1236), found build %s' % build_of(old)

# recompress into the same slot (same LH5 settings as build.py) and zero-pad;
# the next module's pre-header (last 8 bytes of the slot) stays as it is
comp = lh5.encode(new, block=0x2800)
assert lh5.decode(comp, len(new)) == new, 'LH5 round trip failed'
fo = m['fo']
slot = struct.unpack_from('<I', img, fo - 8)[0]
assert slot == (m['romsize'] + 3) & ~3
room = slot - 8
assert len(comp) <= room, ('compressed video BIOS does not fit', hex(len(comp)), hex(room))
img[fo + 0x14:fo + 0x14 + room] = comp + b'\0' * (room - len(comp))

# module checksum: dword sum of [pre-header, next pre-header) == 0
a, b = fo - 8, fo + 0x14 + slot - 8
struct.pack_into('<I', img, fo - 4, 0)
s = sum(struct.unpack_from('<%dI' % ((b - a) // 4), img, a)) & 0xFFFFFFFF
struct.pack_into('<I', img, fo - 4, (-s) & 0xFFFFFFFF)

# image checksum: dword sum of [first module pre-header, 60000h) == 0
hdr = bytes(img).find(b'AMIBIOSC0800')
crclen = struct.unpack_from('<H', img, hdr + 12)[0]
start = 0x60000 - crclen * 8
assert start == min(x['fo'] for x in mods) - 8
fld = hdr + 14
struct.pack_into('<I', img, fld, 0)
s = sum(struct.unpack_from('<%dI' % ((0x60000 - start) // 4), img, start)) & 0xFFFFFFFF
struct.pack_into('<I', img, fld, (-s) & 0xFFFFFFFF)
assert sum(struct.unpack_from('<%dI' % ((0x60000 - start) // 4), img, start)) & 0xFFFFFFFF == 0

assert ami8.module_data(bytes(img), vga_module(bytes(img))) == new
open(dst, 'wb').write(img)
print('video BIOS: build 1236 -> 3409 (module 20h: %x -> %x bytes, slot %x)' % (m['romsize'], len(comp), room))
print('written', dst, 'sha256', hashlib.sha256(img).hexdigest().upper())
