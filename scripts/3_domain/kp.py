exec(open('dom_dec3.py').read().split('for n, f in sorted')[0])
import itertools
c, bl = slot(slots[41]); l1 = custom(bytes(x ^ bl for x in T1), c).split(b'\0')[0]
C41 = custom(bytes(t ^ 41 for t in K0), base64.b64decode(l1)); P = b'sednin.top'
print("slot41", l1, C41.hex(), len(C41))
def ppf(b):
    b = bytearray(b); pp(b); return bytes(b)
def pp_inv(b):
    b = bytearray(b); n = len(b)
    for i in range(n - 1, 0, -1): b[i-1] = (b[i-1] + b[i]) & 0xff
    for i in range(n - 1, 0, -1): b[n-1-i] = (b[n-1-i] + b[n-i]) & 0xff
    return bytes(b)
KS = bytes(a ^ b for a, b in zip(ppf(C41), pp_inv(P)))
def ks(key, n):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff; S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xff; j = (j + S[i]) & 0xff; S[i], S[j] = S[j], S[i]; out.append(S[(S[i] + S[j]) & 0xff])
    return bytes(out)
tabs = {}
for p in range(0, len(img) - 3):
    if img[p:p+3] != b'\x55\x8b\xec': continue
    x, s, xb = None, {}, 0
    for i in md.disasm(img[p:p+0x90], p):
        if i.mnemonic == 'ret': break
        if len(i.operands) != 2: continue
        a, b = i.operands
        if i.mnemonic == 'mov' and a.type == X.X86_OP_REG and b.type == X.X86_OP_IMM and x is None: x = b.imm & 0xffffffff
        elif i.mnemonic == 'mov' and a.type == X.X86_OP_MEM and b.type == X.X86_OP_IMM and a.size == 4: s[a.mem.disp] = b.imm & 0xffffffff
        elif i.mnemonic == 'xor' and a.type == X.X86_OP_MEM and a.size == 1 and b.type == X.X86_OP_IMM: xb = b.imm & 0xff
    if x is not None and len(s) == 5:
        tabs[p] = bytes(v ^ xb for v in b''.join(struct.pack('<I', s[k] ^ x) for k in sorted(s)))
print(f"[i] tables {len(tabs)}: {[hex(t) for t in tabs]}")
cands = list(tabs.items()) + [((a, b), bytes(x ^ y for x, y in zip(ta, tb))) for (a, ta), (b, tb) in itertools.combinations(tabs.items(), 2)]
hits = 0
for name, T in cands:
    for x in range(256):
        if ks(bytes(t ^ x for t in T), 10) == KS:
            print("[HIT]", hex(name) if isinstance(name, int) else tuple(hex(v) for v in name), f"^ {x:#04x}"); hits += 1
print("done, hits", hits)
