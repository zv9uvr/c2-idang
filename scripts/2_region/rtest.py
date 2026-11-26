import math, collections, sys
d = open('s9.bin', 'rb').read()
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
    return -sum(x / n * math.log2(x / n) for x in c.values())
K1 = bytes.fromhex('3da3d1512367624f5d66a021806c7a0e8c107e79')
for name, s, e in (('A', 0x479f, 0x4d43), ('B', 0xeb4f, 0xf60e), ('C', 0x1633f, 0x1683a)):
    C = d[s+4:e]; K2 = d[s:s+4] + bytes(16)
    print(f"== {name} {s:#x}-{e:#x} ({len(C)} B) orig ent {ent(C):.2f}")
    for tag, o in (('K1>K2', dec(K2, dec(K1, C))), ('K2>K1', dec(K1, dec(K2, C))),
                   ('K1', dec(K1, C)), ('K2', dec(K2, C))):
        print(f"   {tag:6} ent {ent(o):.2f}  {o[:20].hex()}")
