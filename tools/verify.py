import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lh5, ami8
a = open(sys.argv[1], 'rb').read()
b = open(sys.argv[2], 'rb').read()
assert len(a) == len(b)
ma, mb = ami8.walk(a), ami8.walk(b)
assert [(m['fo'], m['id']) for m in ma] == [(m['fo'], m['id']) for m in mb], 'module chain changed'
print('module chain identical:', len(mb), 'modules')
for x, y in zip(ma, mb):
    if x['comp'] == 0x80 and x['id'] != 0x1b:
        continue
    try:
        da = ami8.module_data(a, x)
        db = ami8.module_data(b, y)
    except Exception as e:
        print('skip', hex(x['fo']), e); continue
    if da == db:
        print('id %02x @%06x: identical (%x bytes)' % (x['id'], x['fo'], len(da)))
    else:
        diffs = [i for i in range(len(da)) if da[i] != db[i]]
        # group
        runs = []
        for i in diffs:
            if runs and i <= runs[-1][1] + 8:
                runs[-1][1] = i
            else:
                runs.append([i, i])
        print('id %02x @%06x: %d bytes differ in %d runs:' % (x['id'], x['fo'], len(diffs), len(runs)))
        for r0, r1 in runs:
            print('    %06x-%06x  old %s' % (r0, r1, da[r0:r1 + 1][:48].hex()))
            print('    %22s new %s' % ('', db[r0:r1 + 1][:48].hex()))
# raw image differences outside the SLAB (1Bh) and string (21h) module slots
slots = []
for m in mb:
    if m['id'] in (0x1b, 0x21):
        sz = struct.unpack_from('<I', b, m['fo'] - 8)[0]
        slots.append((m['fo'] - 8, m['fo'] + 0x14 + sz - 8))
out = [i for i in range(len(a)) if a[i] != b[i] and not any(s <= i < e for s, e in slots)]
hdr = b.find(b'AMIBIOSC0800')
print('raw diffs outside SLAB/lang slots:', [hex(i) for i in out],
      '(AMIBIOSC balance dword at %x)' % (hdr + 14))
print('boot block 70000-80000 identical:', a[0x70000:] == b[0x70000:])
print('NVRAM 60000-70000 identical:', a[0x60000:0x70000] == b[0x60000:0x70000])
start = 0x60000 - struct.unpack_from('<H', b, hdr + 12)[0] * 8
s = sum(struct.unpack_from('<%dI' % ((0x60000 - start) // 4), b, start)) & 0xffffffff
print('dword sum [%X,60000) = %08x' % (start, s))
