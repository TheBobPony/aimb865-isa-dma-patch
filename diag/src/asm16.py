"""Tiny two-pass 16-bit assembler: branches/ret/data encoded here, the rest via Keystone (checked)."""
import re, struct, keystone

ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_16)
JCC = {'jz': 0x84, 'je': 0x84, 'jnz': 0x85, 'jne': 0x85, 'jb': 0x82, 'jc': 0x82,
       'jnc': 0x83, 'jae': 0x83, 'jbe': 0x86, 'ja': 0x87}


def sbytes(s):
    return '.byte ' + ','.join(str(b) for b in s.encode('latin1') + b'\0')


def assemble(src, org=0x100):
    items = []
    for ln in src.splitlines():
        l = ln.split(';')[0].strip() if not ln.strip().startswith('.byte') else ln.strip()
        m = re.match(r'^(\w+):\s*(.*)$', l)
        if m:
            items.append(('label', m.group(1)))
            l = m.group(2).strip()
        if l:
            items.append(('ins', l))
    labels = {}
    names = {v for k, v in items if k == 'label'}
    for npass in range(3):
        pc, out = org, bytearray()
        for kind, v in items:
            if kind == 'label':
                labels[v] = pc
                continue
            op = v.split()[0]
            tgt = v.split()[1] if len(v.split()) > 1 else None
            if op == '.byte':
                b = bytes(int(x, 0) for x in v[5:].split(','))
            elif op == 'ret':
                b = b'\xc3'
            elif op in ('call', 'jmp'):
                assert tgt in names, v
                rel = labels.get(tgt, pc) - (pc + 3)
                b = bytes([0xE8 if op == 'call' else 0xE9]) + struct.pack('<h', rel)
            elif op in JCC:
                assert tgt in names, v
                rel = labels.get(tgt, pc) - (pc + 4)
                b = bytes([0x0F, JCC[op]]) + struct.pack('<h', rel)
            else:
                s = re.sub(r'\b([A-Za-z_]\w*)\b', lambda mm: '0x%04x' % labels.get(mm.group(1), 0x1234)
                           if mm.group(1) in names else mm.group(1), v)
                b = bytes(ks.asm(s, pc)[0])
                wide = re.search(r'\be[a-d]x\b|\be[sd]i\b|\besp\b|\bebp\b|dword', s)
                if not wide:
                    assert b[0] not in (0x66, 0x67), (v, b.hex())
            out += b
            pc += len(b)
    return bytes(out)

