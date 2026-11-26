import sys, struct, collections, json, bisect, capstone
src = sys.argv[1] if len(sys.argv) > 1 else 's7.bin'
img = open(src, 'rb').read()
X = capstone.x86
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True; md.skipdata = True
ins = [i for i in md.disasm(img, 0) if i.id]
EGGF = 0x1660
def tgt(i):
    if i.mnemonic == 'call' and i.operands and i.operands[0].type == X.X86_OP_IMM: return i.operands[0].imm
md2 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
EW = set()
for t in {tgt(i) for i in ins if tgt(i) is not None}:
    if 0 <= t < len(img) and img[t:t+3] == b'\x55\x8b\xec':
        for j in md2.disasm(img[t:t+0x30], t):
            if j.mnemonic == 'call' and j.op_str == hex(EGGF): EW.add(t); break
print("[i] egg wrappers:", [hex(x) for x in sorted(EW)])
def pp(b):
    b = bytearray(b); n = len(b)
    for i in range(1, n): b[n-1-i] = (b[n-1-i] - b[n-i]) & 0xff
    for i in range(1, n): b[i-1] = (b[i-1] - b[i]) & 0xff
    return bytes(b)
def pp_inv(b):
    b = bytearray(b); n = len(b)
    for i in range(n - 1, 0, -1): b[i-1] = (b[i-1] + b[i]) & 0xff
    for i in range(n - 1, 0, -1): b[n-1-i] = (b[n-1-i] + b[n-i]) & 0xff
    return bytes(b)
assert pp_inv(pp(b'\x01\x02\x03\x04\x05\x06')) == b'\x01\x02\x03\x04\x05\x06'
fstarts = sorted(i.address for k, i in enumerate(ins[:-1])
                 if i.mnemonic == 'push' and i.op_str == 'ebp' and ins[k+1].mnemonic == 'mov' and ins[k+1].op_str == 'ebp, esp')
def fstart(a):
    k = bisect.bisect_right(fstarts, a) - 1
    return fstarts[k] if k >= 0 else 0
pos = {i.address: k for k, i in enumerate(ins)}
targets, meta = [], []
for k, i in enumerate(ins):
    if tgt(i) not in EW: continue
    W = fstart(i.address)
    st = {}
    for j in ins[pos.get(W, k):k]:
        if j.mnemonic == 'mov' and len(j.operands) == 2:
            a, b = j.operands
            if a.type == X.X86_OP_MEM and b.type == X.X86_OP_IMM and a.mem.base == X.X86_REG_EBP:
                for n, by in enumerate((b.imm & ((1 << 8 * a.size) - 1)).to_bytes(a.size, 'little')):
                    st[a.mem.disp + n] = by
    wins = []
    for o in sorted(st):
        w = [st.get(o + n) for n in range(6)]
        if None not in w: wins.append((o, bytes(w)))
    T = None
    for j in ins[k + 1:k + 12]:
        if tgt(j) is not None and tgt(j) not in EW: T = tgt(j); break
    if T is None or not (0 <= T < len(img)): continue
    if b'\x90' * 6 in img[T:T + 0x48] and T not in (0x13030, 0x47a0, 0xeb50, 0x16340, 0x4530, 0x5bc0, 0x6310, 0x6cb0, 0x23fb0): continue
    mi = len(meta)
    meta.append({'site': i.address, 'wrapper': W, 'target': T, 'wins': [(o, w.hex()) for o, w in wins]})
    for wi, (o, w) in enumerate(wins):
        pw = pp(w)
        for p in range(T + 3, T + 0x48):
            ks = bytes(x ^ y for x, y in zip(pw, pp_inv(img[p:p+6])))
            targets.append((ks, mi, wi, p))
print(f"[i] unopened egg functions {len(meta)}, targets {len(targets)}")
for m in meta: print(f"   site {m['site']:#07x}  wrapper {m['wrapper']:#07x}  target {m['target']:#07x}  windows {len(m['wins'])}")
targets.sort(key=lambda t: t[0])
start = [0] * 65537
for ks, *_ in targets: start[(ks[0] << 8 | ks[1]) + 1] += 1
for b in range(65536): start[b + 1] += start[b]
with open('targets_all.h', 'w') as f:
    f.write(f"#define NT {len(targets)}\n")
    f.write("static const unsigned char tks[NT][6]={" + ",".join("{" + ",".join(str(x) for x in t[0]) + "}" for t in targets) + "};\n")
    f.write("static const unsigned int tinfo[NT][3]={" + ",".join(f"{{{t[1]},{t[2]},{t[3]}}}" for t in targets) + "};\n")
    f.write("static const unsigned int bstart[65537]={" + ",".join(map(str, start)) + "};\n")
json.dump(meta, open('egg_meta.json', 'w'))
print("[+] targets_all.h, egg_meta.json written")
