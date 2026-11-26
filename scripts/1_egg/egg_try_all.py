import json, struct, capstone, itertools, bisect, collections, re
img = open('s12.bin', 'rb').read()
meta = json.load(open('egg_meta.json'))
done = {int(x, 16) for x in re.findall(r'site (0x[0-9a-f]+) ->', open('applied.txt').read())}
RAW = [0xcf0b31d4, 0xc71f6de0, 0x00c62476, 0x59659351, 0xb56b2457]
def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff; S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for c in data:
        i = (i + 1) & 0xff; j = (j + S[i]) & 0xff; S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) & 0xff])
    return out
def pp(b):
    n = len(b)
    for i in range(1, n): b[n-1-i] = (b[n-1-i] - b[n-i]) & 0xff
    for i in range(1, n): b[i-1] = (b[i-1] - b[i]) & 0xff
def dec(key, data):
    b = bytearray(data); pp(b); b = rc4(key, b); pp(b); return bytes(b)
X = capstone.x86
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True; md.skipdata = True
ins = [i for i in md.disasm(img, 0) if i.id]
fst = sorted({i.address for k, i in enumerate(ins[:-1]) if i.mnemonic == 'push' and i.op_str == 'ebp'
              and ins[k+1].mnemonic == 'mov' and ins[k+1].op_str == 'ebp, esp'})
def fs(a):
    k = bisect.bisect_right(fst, a) - 1; return fst[k] if k >= 0 else 0
def fe(a):
    k = bisect.bisect_right(fst, a); return fst[k] if k < len(fst) else len(img)
callers = collections.defaultdict(set)
for i in ins:
    if i.mnemonic == 'call' and i.operands and i.operands[0].type == X.X86_OP_IMM:
        callers[i.operands[0].imm].add(fs(i.address))
def consts(f):
    s = set()
    for i in md.disasm(img[f:fe(f)], f):
        for o in (i.operands if i.id else []):
            if o.type == X.X86_OP_IMM and abs(o.imm) > 0xffff: s.add(o.imm & 0xffffffff)
    return s
for mi, m in enumerate(meta):
    if m['site'] in done: continue
    w = fs(m['site']); t = m['target']
    cs = consts(w)
    for c in callers.get(w, ()): cs |= consts(c)
    cands = cs | {x ^ y for x, y in itertools.combinations(cs, 2)}
    found = False
    for mask in cands:
        key = b''.join(struct.pack('<I', r ^ mask) for r in RAW)
        for wi, (o, h) in enumerate(m['wins']):
            q = img.find(dec(key, bytes.fromhex(h)), t, t + 0x60)
            if q >= 0:
                print(f"[HIT] mask={mask:#010x} meta={mi} win={wi} egg@{q:#x}"); found = True; break
        if found: break
    if not found:
        print(f"# meta {mi} site {m['site']:#x} -> {t:#x}: no hit ({len(cands)} cands, callers {[hex(c) for c in callers.get(w, ())]})")

