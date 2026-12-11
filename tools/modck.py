"""Check every AMIBIOS8 module checksum (dword sum of [pre-header, next pre-header) == 0) and pre-header sizes."""
import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ami8
ok = True
for path in sys.argv[1:]:
    d = open(path, 'rb').read()
    for m in ami8.walk(d):
        fo = m['fo']
        sz, ck = struct.unpack_from('<II', d, fo - 8)
        a, b = fo - 8, fo + 0x14 + sz - 8
        s = sum(struct.unpack_from('<%dI' % ((b - a) // 4), d, a)) & 0xffffffff
        good = s == 0
        ok &= good
        print('%s id %02x fo %06x slot %6x ck %08x sum %08x %s' % (os.path.basename(path), m['id'], fo, sz, ck, s, 'ok' if good else 'BAD'))
print('ALL OK' if ok else 'FAILURES')
