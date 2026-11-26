import struct, capstone, re, itertools
d = open('s7.bin', 'rb').read()
KB = bytes.fromhex('29aa540361b46b6681b67842208259139a94e950')
KR = b''.join(KB[i:i+4][::-1] for i in range(0, 20, 4))
ok = re.compile(rb'^[a-z0-9]{4}$')
def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff; S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for c in data:
        i = (i + 1) & 0xff; j = (j + S[i]) & 0xff; S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)
def pp(b):
    n = len(b)
    for i in range(1, n): b[n-1-i] = (b[n-1-i] - b[n-i]) & 0xff
    for i in range(1, n): b[i-1] = (b[i-1] - b[i]) & 0xff
def custom(key, data):
    b = bytearray(data); pp(b); b = bytearray(rc4(key, b)); pp(b); return bytes(b)
def keys(n):
    for tag, K in (('', KB), ('rev-', KR)):
        yield tag + 'byte^n', bytes(x ^ n for x in K)
        yield tag + 'dword^n', b''.join(struct.pack('<I', struct.unpack('<I', K[i:i+4])[0] ^ n) for i in range(0, 20, 4))
CIPH = {'custom': custom, 'rc4': rc4, 'xor': lambda k, c: bytes(a ^ b for a, b in zip(c, k))}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
tab = []
for i in md.disasm(d[0x1b00:0x2400], 0x1b00):
    if i.mnemonic == 'mov' and len(i.operands) == 2 and i.operands[0].type == capstone.x86.X86_OP_MEM \
       and i.operands[1].type == capstone.x86.X86_OP_IMM and i.operands[0].size == 4:
        tab.append((i.operands[0].mem.disp, i.operands[1].imm & 0xffffffff))
orders = {'code': [v for _, v in tab], 'stack': [v for _, v in sorted(tab)]}
print(f"[i] decoder immediate dwords: {len(tab)}")
best = None
for oname, vals in orders.items():
    KN = [k for k, _ in keys(1)]
    for (kname, cname), base, skip in itertools.product(
            [(k, c) for k in KN for c in CIPH], (1,), range(0, max(1, len(vals) - 63))):
        res = []
        for n in range(base, base + 64):
            t = n - base + skip
            if t >= len(vals): break
            res.append(CIPH[cname](dict(keys(n))[kname], struct.pack('<I', vals[t])))
        score = sum(bool(ok.match(r)) for r in res)
        if best is None or score > best[0]:
            best = (score, oname, kname, cname, base, skip, res)
score, oname, kname, cname, base, skip, res = best
print(f"[i] best: table={oname} key={kname} cipher={cname} n_start={base} skip={skip} -> {score}/64 valid")
for r in range(16):
    print('   '.join(f"{r+1+16*c:2d} /{res[r+16*c].decode('latin1')}/" for c in range(4) if r + 16*c < len(res)))
