"""AMIBIOS8 module walker / extractor."""
import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lh5

NAMES = {
    0x00: 'POST', 0x01: 'Setup Server', 0x02: 'RunTime', 0x03: 'DIM', 0x04: 'Setup Client',
    0x05: 'Remote Server', 0x06: 'DMI Data', 0x07: 'Green PC', 0x08: 'Interface',
    0x09: 'MP', 0x0A: 'Notebook', 0x0B: 'Int-10', 0x0C: 'ROM-ID', 0x0D: 'Int-13',
    0x0E: 'OEM Logo', 0x0F: 'ACPI Table', 0x10: 'ACPI AML', 0x11: 'P6 Microcode',
    0x12: 'Configuration', 0x13: 'DMI Code', 0x14: 'System Health', 0x15: 'Memory Sizing',
    0x16: 'Memory Test', 0x17: 'Debug', 0x18: 'ADM (Display MGR)', 0x19: 'ADM Font',
    0x1A: 'Small Logo', 0x1B: 'SLAB', 0x1C: 'BCP Info', 0x1D: 'Dual Logo',
    0x1E: 'Intel OSB', 0x20: 'PCI AddOn ROM', 0x21: 'Multilanguage', 0x22: 'UserDefined',
    0x23: 'ASCII Font', 0x24: 'BIG5 Font', 0x25: 'OEM Logo', 0x2A: 'User ROM',
    0x2B: 'PXE Code', 0x2C: 'AMI Font', 0x2E: 'User ROM', 0x2D: 'Battery Mgmt',
    0x30: 'Font Database', 0x31: 'OEM Logo Data', 0x32: 'Graphic Logo Code',
    0x33: 'Graphic Logo Data', 0x34: 'Action Logo Code', 0x35: 'Action Logo Data',
    0x36: 'Virus', 0x37: 'Online Menu', 0x38: 'Lang1 as ROM', 0x39: 'Lang2 as ROM',
    0x3A: 'Lang3 as ROM', 0x70: 'OSD Bitmaps',
}


def walk(d):
    base = 0x100000 - len(d)
    i = d.find(b'AMIBIOSC0800')
    lo, hi = struct.unpack_from('<HH', d, i + 0x12)
    off = (hi << 4) + lo
    mods = []
    while True:
        fo = off - base
        hdr = struct.unpack_from('<HHHBBIII', d, fo)
        plo, phi, csize, pid, comp, realcs, romsize, expsize = hdr
        mods.append(dict(fo=fo, prev=(plo, phi), csize=csize, id=pid, comp=comp,
                         realcs=realcs, romsize=romsize, expsize=expsize))
        if plo == 0xFFFF and phi == 0xFFFF:
            break
        off = (phi << 4) + plo
    return mods


def module_data(d, m):
    start = m['fo'] + 0x14
    if m['comp'] != 0x80:
        raw = d[start:start + m['romsize']]
        return lh5.decode(raw, m['expsize'])
    return d[start:start + m['romsize']]


if __name__ == '__main__':
    d = open(sys.argv[1], 'rb').read()
    out = sys.argv[2] if len(sys.argv) > 2 else None
    for n, m in enumerate(walk(d)):
        print('%2d fo=%06x id=%02x %-18s comp=%02x csize=%04x realcs=%08x rom=%06x exp=%06x' % (
            n, m['fo'], m['id'], NAMES.get(m['id'], '?'), m['comp'], m['csize'], m['realcs'],
            m['romsize'], m['expsize']))
        if out:
            try:
                data = module_data(d, m)
                open(os.path.join(out, '%02d_%02x_%06x.bin' % (n, m['id'], m['fo'])), 'wb').write(data)
            except Exception as e:
                print('   decode error', e)
