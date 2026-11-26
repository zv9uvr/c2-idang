# 영역 여는 코드를 자동 해석: 2차 호출(push 1; call 0x12ea0)마다 고정 키·XOR 상수·시작/끝 마커를 뽑아 해제
import sys, struct, math, collections, capstone
src = sys.argv[1] if len(sys.argv) > 1 else 's11.bin'; dst = sys.argv[2] if len(sys.argv) > 2 else 's12.bin'
d = open(src, 'rb').read(); img = bytearray(d)
BASE = 0xfee8405a
K1 = bytes.fromhex('3da3d1512367624f5d66a021806c7a0e8c107e79')
def rc4(key, data):
    s = list(range(256)); j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xff; s[i], s[j] = s[j], s[i]
    out = bytearray(); i = j = 0
    for c in data:
        i = (i + 1) & 0xff; j = (j + s[i]) & 0xff; s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 0xff])
    return out
def pp(b):
    n = len(b)
    for i in range(1, n): b[n-1-i] = (b[n-1-i] - b[n-i]) & 0xff
    for i in range(1, n): b[i-1] = (b[i-1] - b[i]) & 0xff
def dec(key, data):
    b = bytearray(data); pp(b); b = rc4(key, b); pp(b); return bytes(b)
def ent(b):
    c = collections.Counter(b); n = len(b)
    return -sum(x / n * math.log2(x / n) for x in c.values()) if n else 0
X = capstone.x86
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True; md.skipdata = True
def is2(L, k): return any(j.mnemonic == 'push' and j.op_str == '1' for j in L[max(0, k-12):k])
sites = [p for p in range(len(d) - 5) if d[p] == 0xe8 and (p + 5 + struct.unpack_from('<i', d, p + 1)[0]) & 0xffffffff == 0x12ea0]
found = []
for p in sites:
    L = None
    for st in range(max(0, p - 0x300), p):            # p에 정확히 맞물리는 시작점으로 디스어셈블
        T = [i for i in md.disasm(d[st:p + 5], st) if i.id]
        if any(i.address == p for i in T): L = T; break
    if L is None: continue
    k = next(n for n, i in enumerate(L) if i.address == p)
    if not is2(L, k): continue
    cut = max([n + 1 for n in range(k) if L[n].mnemonic == 'call' and L[n].op_str == '0x12ea0' and is2(L, n)] + [0])
    win = L[max(cut, k - 160):k]
    ins = L
    keybase = None
    for i in reversed(win[-8:]):
        if i.mnemonic == 'lea' and i.operands[1].mem.base == X.X86_REG_EBP and keybase is None:
            keybase = i.operands[1].mem.disp
    bm, xorc, mk = {}, None, []
    for a, i in enumerate(win):
        if i.mnemonic == 'mov' and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_MEM \
           and i.operands[1].type == X.X86_OP_IMM and i.operands[0].mem.base == X.X86_REG_EBP:
            for n, by in enumerate((i.operands[1].imm & ((1 << 8 * i.operands[0].size) - 1)).to_bytes(i.operands[0].size, 'little')):
                bm[i.operands[0].mem.disp + n] = by
        if i.mnemonic == 'mov' and i.operands[0].type == X.X86_OP_REG and i.operands[1].type == X.X86_OP_IMM \
           and a + 1 < len(win) and win[a+1].mnemonic == 'xor' and win[a+1].operands[0].type == X.X86_OP_MEM:
            xorc = i.operands[1].imm & 0xffffffff
        if i.mnemonic == 'add' and i.operands[1].type == X.X86_OP_IMM and i.operands[1].imm & 0xffffffff == BASE:
            for j in win[a+1:a+5]:
                if j.mnemonic == 'xor' and j.operands[1].type == X.X86_OP_IMM: mk.append(j.operands[1].imm & 0xffffffff); break
    miss = [n for n in range(20) if keybase is not None and bm.get(keybase + n) is None]
    if keybase is None or len(mk) < 2 or len(miss) > 1:
        print(f"  [skip] call@{ins[k].address:#x} keybase={keybase} mk={[hex(m) for m in mk]} missing={[n for n in range(20) if keybase is not None and bm.get(keybase + n) is None]}"); continue
    me = struct.pack('<I', BASE ^ mk[-1]); best = None
    for fill, cs in [(f, c) for f in (range(256) if miss else [0]) for c in reversed(mk[:-1])]:
        K = bytes(bm.get(keybase + n, fill) for n in range(20))
        if xorc is not None: K = b''.join(struct.pack('<I', struct.unpack_from('<I', K, i)[0] ^ xorc) for i in range(0, 20, 4))
        s = d.find(struct.pack('<I', BASE ^ cs))
        if s < 0: continue
        e = d.find(me, s + 4)
        if e < 0 or e - s > 0x4000: continue
        o = dec(K, dec(K1, d[s+4:e]))
        g = o[:2] in (b'\x81\xec', b'\x83\xec') or ent(o) < 6.5
        if best is None or g: best = (s, e, o, g)
        if g: break
    if best and best[3] and miss: print(f"     (missing key byte {miss} = {fill:#04x})")
    tag = f"call@{ins[k].address:#x} key={K.hex()} xor={xorc and hex(xorc)} mk={[hex(m) for m in mk]}"
    if best is None: print("  [?]", tag, "marker not found"); continue
    s, e, o, good = best; tag += f" start={s:#x} end={e:#x}"
    print(f"  [{'+' if good else '-'}] {tag} ent {ent(d[s+4:e]):.2f}->{ent(o):.2f} {o[:12].hex()}")
    if good:
        img[s+4:e] = o; img[s+1:s+4] = b'\x55\x8b\xec'; img[e:e+4] = b'\x90' * 4; found.append(s)
open(dst, 'wb').write(img); print(f"[+] {len(found)} regions -> {dst}")
