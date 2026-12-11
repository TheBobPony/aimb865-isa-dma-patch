"""Raw LH5 (LHA -lh5-) decoder/encoder, as used by AMIBIOS8 modules."""

DICBIT = 13
DICSIZ = 1 << DICBIT
NC = 255 + 256 + 2 - 3  # 510
NP = DICBIT + 1          # 14
NT = 19
TBIT = 5
PBIT = 4
CBIT = 9
THRESHOLD = 3
MAXMATCH = 256


class BitReader:
    def __init__(self, data):
        self.d = data
        self.pos = 0  # bit position

    def peek(self, n):
        v = 0
        p = self.pos
        for _ in range(n):
            byte = p >> 3
            b = (self.d[byte] >> (7 - (p & 7))) & 1 if byte < len(self.d) else 0
            v = (v << 1) | b
            p += 1
        return v

    def get(self, n):
        v = self.peek(n)
        self.pos += n
        return v


def _make_decode(lens):
    """Return dict (len, code)->symbol canonical decoding helper: list of (code,len,sym)."""
    n = len(lens)
    maxl = max(lens) if lens else 0
    if maxl == 0:
        return None
    count = [0] * (maxl + 2)
    for l in lens:
        if l:
            count[l] += 1
    code = 0
    start = [0] * (maxl + 2)
    for l in range(1, maxl + 1):
        start[l] = code
        code = (code + count[l]) << 1
    table = {}
    nextc = start[:]
    for sym in range(n):
        l = lens[sym]
        if l:
            table[(l, nextc[l])] = sym
            nextc[l] += 1
    return (table, maxl)


def _decode_sym(br, dec):
    table, maxl = dec
    code = 0
    for l in range(1, maxl + 1):
        code = (code << 1) | br.get(1)
        s = table.get((l, code))
        if s is not None:
            return s
    raise ValueError('bad huffman code at bit %d' % br.pos)


def decode(data, outsize):
    br = BitReader(data)
    out = bytearray()
    while len(out) < outsize:
        blocksize = br.get(16)
        # read pt_len for T
        def read_pt_len(nn, nbit, i_special):
            n = br.get(nbit)
            if n == 0:
                c = br.get(nbit)
                return ('const', c, nn)
            lens = [0] * nn
            i = 0
            while i < n:
                c = br.get(3)
                if c == 7:
                    while br.get(1):
                        c += 1
                lens[i] = c
                i += 1
                if i == i_special:
                    c = br.get(2)
                    for _ in range(c):
                        lens[i] = 0
                        i += 1
            return ('tab', lens)

        def mk(r):
            if r[0] == 'const':
                return ('const', r[1])
            return ('dec', _make_decode(r[1]))

        def dsym(t):
            if t[0] == 'const':
                return t[1]
            return _decode_sym(br, t[1])

        tt = mk(read_pt_len(NT, TBIT, 3))
        # read c_len
        n = br.get(CBIT)
        if n == 0:
            c = br.get(CBIT)
            ct = ('const', c)
        else:
            clen = [0] * NC
            i = 0
            while i < n:
                c = dsym(tt)
                if c <= 2:
                    if c == 0:
                        c = 1
                    elif c == 1:
                        c = br.get(4) + 3
                    else:
                        c = br.get(CBIT) + 20
                    for _ in range(c):
                        clen[i] = 0
                        i += 1
                else:
                    clen[i] = c - 2
                    i += 1
            ct = ('dec', _make_decode(clen))
        pt = mk(read_pt_len(NP, PBIT, -1))
        for _ in range(blocksize):
            c = dsym(ct)
            if c < 256:
                out.append(c)
            else:
                length = c - 256 + THRESHOLD
                p = dsym(pt)
                if p != 0:
                    p = (1 << (p - 1)) + br.get(p - 1)
                start = len(out) - p - 1
                for k in range(length):
                    out.append(out[start + k])
            if len(out) >= outsize:
                break
    return bytes(out[:outsize])


# ---------------------------------------------------------------- encoder

class BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, n, v):
        for i in range(n - 1, -1, -1):
            self.acc = (self.acc << 1) | ((v >> i) & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                self.acc = 0
                self.n = 0

    def flush(self):
        if self.n:
            self.out.append(self.acc << (8 - self.n))
            self.acc = 0
            self.n = 0
        return bytes(self.out)


def _huff_lengths(freq, maxlen=16):
    """Length-limited Huffman code lengths (package-merge)."""
    syms = [i for i, f in enumerate(freq) if f]
    lens = [0] * len(freq)
    if not syms:
        return lens
    if len(syms) == 1:
        return None  # caller uses const form
    # package-merge
    items = sorted((freq[s], (s,)) for s in syms)
    packages = list(items)
    for _ in range(maxlen - 1):
        merged = []
        for i in range(0, len(packages) - 1, 2):
            a, b = packages[i], packages[i + 1]
            merged.append((a[0] + b[0], a[1] + b[1]))
        packages = sorted(items + merged, key=lambda x: x[0])
    for w, ss in packages[:2 * len(syms) - 2]:
        for s in ss:
            lens[s] += 1
    return lens


def _codes(lens):
    maxl = max(lens)
    count = [0] * (maxl + 2)
    for l in lens:
        if l:
            count[l] += 1
    code = 0
    start = [0] * (maxl + 2)
    for l in range(1, maxl + 1):
        start[l] = code
        code = (code + count[l]) << 1
    codes = [0] * len(lens)
    for s, l in enumerate(lens):
        if l:
            codes[s] = start[l]
            start[l] += 1
    return codes


def _all_matches(data, maxchain=4096):
    """For each position, list of (len, dist) Pareto-best matches (longest for each dist bucket)."""
    n = len(data)
    head = {}
    prev = [-1] * n
    res = [None] * n
    for i in range(n):
        ms = []
        if i + 3 <= n:
            k = data[i:i + 3]
            cand = head.get(k, -1)
            chain = 0
            maxl = min(MAXMATCH, n - i)
            best = 2
            while cand >= 0 and chain < maxchain:
                dist = i - cand - 1
                if dist >= DICSIZ:
                    break
                if data[cand + best] == data[i + best] if best < maxl else False:
                    l = 0
                    while l < maxl and data[cand + l] == data[i + l]:
                        l += 1
                    if l > best:
                        best = l
                        ms.append((l, dist))
                        if l == maxl:
                            break
                cand = prev[cand]
                chain += 1
            prev[i] = head.get(k, -1)
            head[k] = i
        res[i] = ms
    return res


def _find_matches(data, cost_c=None, cost_p=None, matches=None):
    """Optimal parse (shortest path) given per-symbol bit costs. Returns tokens."""
    n = len(data)
    if matches is None:
        matches = _all_matches(data)
    if cost_c is None:
        cost_c = [9.0] * NC
        cost_p = [4.0] * NP
    INF = float('inf')
    cost = [INF] * (n + 1)
    choice = [None] * (n + 1)
    cost[0] = 0.0
    for i in range(n):
        ci = cost[i]
        if ci == INF:
            continue
        # literal
        v = ci + cost_c[data[i]]
        if v < cost[i + 1]:
            cost[i + 1] = v
            choice[i + 1] = (i, None)
        ms = matches[i]
        if not ms:
            continue
        # ms sorted by increasing length, increasing dist
        lo = THRESHOLD
        for (ml, dist) in ms:
            pl = dist.bit_length()
            dcost = cost_p[pl] + (pl - 1 if pl > 1 else 0)
            for l in range(lo, ml + 1):
                v = ci + cost_c[l - THRESHOLD + 256] + dcost
                if v < cost[i + l]:
                    cost[i + l] = v
                    choice[i + l] = (i, (l, dist))
            lo = ml + 1
    toks = []
    p = n
    while p > 0:
        i, t = choice[p]
        toks.append(data[i] if t is None else t)
        p = i
    toks.reverse()
    return toks


def _plen(dist):
    return dist.bit_length()  # 0 for dist 0


def _costs_from(toks):
    cfreq = [0] * NC
    pfreq = [0] * NP
    for t in toks:
        if isinstance(t, int):
            cfreq[t] += 1
        else:
            cfreq[t[0] - THRESHOLD + 256] += 1
            pfreq[t[1].bit_length()] += 1
    cl = _huff_lengths([f + 0 for f in cfreq], 16) or [1] * NC
    pl = _huff_lengths(pfreq, 16) or [1] * NP
    cost_c = [float(l) if l else 18.0 for l in cl]
    cost_p = [float(l) if l else 18.0 for l in pl]
    return cost_c, cost_p


def encode(data, iters=3, block=0x4000):
    data = bytes(data)
    matches = _all_matches(data)
    toks = _find_matches(data, matches=matches)
    best = None
    for _ in range(iters):
        cc, cp = _costs_from(toks)
        toks = _find_matches(data, cc, cp, matches)
        out = _emit(toks, block)
        if best is None or len(out) < len(best):
            best = out
    return best


def _emit(toks, BLOCK):
    bw = BitWriter()
    for b0 in range(0, len(toks), BLOCK):
        block = toks[b0:b0 + BLOCK]
        cfreq = [0] * NC
        pfreq = [0] * NP
        for t in block:
            if isinstance(t, int):
                cfreq[t] += 1
            else:
                cfreq[t[0] - THRESHOLD + 256] += 1
                pfreq[_plen(t[1])] += 1
        bw.put(16, len(block))
        clens = _huff_lengths(cfreq, 16)
        if clens is None:
            # single symbol c-table
            sym = cfreq.index(max(cfreq))
            # T table const 0, then c const
            bw.put(TBIT, 0); bw.put(TBIT, 0)
            bw.put(CBIT, 0); bw.put(CBIT, sym)
            ccodes = None
        else:
            # trim trailing zeros
            n = NC
            while n > 0 and clens[n - 1] == 0:
                n -= 1
            # build t-symbols for c_len
            tsyms = []  # (sym, extra_bits, extra_val)
            i = 0
            while i < n:
                if clens[i] == 0:
                    j = i
                    while j < n and clens[j] == 0:
                        j += 1
                    run = j - i
                    while run > 0:
                        if run <= 2:
                            for _ in range(run):
                                tsyms.append((0, 0, 0))
                            run = 0
                        elif run <= 18:
                            tsyms.append((1, 4, run - 3)); run = 0
                        elif run == 19:
                            tsyms.append((0, 0, 0)); tsyms.append((1, 4, 15)); run = 0
                        else:
                            r = min(run, 20 + 511)
                            tsyms.append((2, CBIT, r - 20)); run -= r
                    i = j
                else:
                    tsyms.append((clens[i] + 2, 0, 0))
                    i += 1
            tfreq = [0] * NT
            for s, _, _ in tsyms:
                tfreq[s] += 1
            tlens = _huff_lengths(tfreq, 16)
            if tlens is None:
                bw.put(TBIT, 0); bw.put(TBIT, tfreq.index(max(tfreq)))
                tcodes = None
            else:
                _write_pt_len(bw, tlens, NT, TBIT, 3)
                tcodes = _codes(tlens)
            bw.put(CBIT, n)
            for s, eb, ev in tsyms:
                if tcodes is not None:
                    bw.put(tlens[s], tcodes[s])
                if eb:
                    bw.put(eb, ev)
            ccodes = _codes(clens)
        plens = _huff_lengths(pfreq, 16)
        if plens is None or not any(pfreq):
            sym = pfreq.index(max(pfreq)) if any(pfreq) else 0
            bw.put(PBIT, 0); bw.put(PBIT, sym)
            pcodes = None
        else:
            _write_pt_len(bw, plens, NP, PBIT, -1)
            pcodes = _codes(plens)
        for t in block:
            if isinstance(t, int):
                if ccodes is not None:
                    bw.put(clens[t], ccodes[t])
            else:
                c = t[0] - THRESHOLD + 256
                if ccodes is not None:
                    bw.put(clens[c], ccodes[c])
                pl = _plen(t[1])
                if pcodes is not None:
                    bw.put(plens[pl], pcodes[pl])
                if pl > 1:
                    bw.put(pl - 1, t[1] - (1 << (pl - 1)))
    return bw.flush()


def _write_pt_len(bw, lens, nn, nbit, i_special):
    n = nn
    while n > 0 and lens[n - 1] == 0:
        n -= 1
    bw.put(nbit, n)
    i = 0
    while i < n:
        l = lens[i]
        if l <= 6:
            bw.put(3, l)
        else:
            bw.put(3, 7)
            for _ in range(l - 7):
                bw.put(1, 1)
            bw.put(1, 0)
        i += 1
        if i == i_special:
            z = 0
            while i + z < n and z < 3 and lens[i + z] == 0:
                z += 1
            bw.put(2, z)
            i += z
