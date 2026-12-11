import sys, struct, re
d = open(sys.argv[1], 'rb').read()
first = struct.unpack_from('<H', d, 0x18)[0]
n = (first - 0x18) // 2
offs = struct.unpack_from('<%dH' % n, d, 0x18)
def s(i):
    o = offs[i] + 0x18
    e = d.index(b'\0', o)
    return d[o:e].decode('latin1')
pat = re.compile(sys.argv[2]) if len(sys.argv) > 2 else None
for i in range(n):
    t = s(i)
    if pat is None or pat.search(t):
        print('%04x @%04x %r' % (i, offs[i], t[:70]))
