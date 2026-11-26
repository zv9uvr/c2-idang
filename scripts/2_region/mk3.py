import struct, math, collections, capstone
d = open('s7.bin', 'rb').read()
X = capstone.x86
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True; md.skipdata = True
im = []
for i in md.disasm(d, 0):
    if not i.id: continue
    for o in i.operands:
        if o.type == X.X86_OP_IMM:
            v = o.imm & 0xffffffff
            if 0xffff < v < 0xffffff00: im.append((i.address, v))
dw = collections.defaultdict(list)
for o in range(len(d) - 3):
    dw[struct.unpack_from('<I', d, o)[0]].append(o)
def ent(b):
    c = collections.Counter(b); n = len(b)
    return -sum(x / n * math.log2(x / n) for x in c.values()) if n else 0
nop, mk = [], {}
for a in range(len(im)):
    for b in range(a + 1, min(a + 16, len(im))):
        (pa, va), (pb, vb) = im[a], im[b]
        if pb - pa > 96: break
        v = va ^ vb
        if v == 0x90909090: nop.append((pa, va, vb))
        hits = dw.get(v)
        if hits and len(hits) <= 2 and v not in (va, vb):
            for h in hits:
                eb, ea = ent(d[max(0, h - 256):h]), ent(d[h + 4:h + 260])
                if max(eb, ea) > 7.0 and abs(ea - eb) > 0.7:
                    mk.setdefault(h, (v, pa, va, vb, eb, ea))
print("[i] 90909090 만드는 코드 (영역 여는 함수 후보):")
for pa, va, vb in nop: print(f"   @{pa:#x}: {va:#010x} ^ {vb:#010x}")
print("[i] 마커 후보:")
for h in sorted(mk):
    v, pa, va, vb, eb, ea = mk[h]
    print(f"   {h:#07x}: {v:#010x} = {va:#010x}^{vb:#010x} (code @{pa:#x})  ent {eb:.1f}->{ea:.1f}")
