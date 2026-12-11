import struct, sys
d = open(sys.argv[1], 'rb').read()
cnt, x = struct.unpack_from('<HH', d, 0)
print('count', cnt, 'x %x' % x)
off = 4 + cnt * 8
off2 = off
segs = []
for i in range(cnt):
    addr, sz = struct.unpack_from('<II', d, 4 + i * 8)
    flag = sz >> 31
    size = sz & 0x7fffffff
    segs.append((addr, size, flag))
    print('%2d addr %06x size %06x flag %d  fileoff %06x' % (i, addr, size, flag, off))
    if flag:
        off += size
print('end', hex(off), 'len', hex(len(d)))
