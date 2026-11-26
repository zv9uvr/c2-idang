import struct
exec(open('rtest.py').read().split('K1 =')[0])
def mk(ws, x): return b''.join(struct.pack('<I', w ^ x) for w in ws)
K1 = bytes.fromhex('3da3d1512367624f5d66a021806c7a0e8c107e79')
R = {
 'A': (0x479f, 0x4d43, mk([0x36ceed83, 0x612b77ce, 0x93cf599d, 0xf2fd6fb3, 0x2ebb41c9], 0x8503f1b8)),
 'B': (0xeb4f, 0xf60e, mk([0xb862c82e, 0xb5e4c432, 0x399a62e4, 0x40309123, 0x15bb676c], 0x884ce4d0)),
 'C': (0x1633f, 0x1683a, mk([0xe8eab55b, 0xd82ddc74, 0xf403431a, 0xe4423e21, 0xe052e515], 0xa9c16838)),
 '1': (0xae6f, 0xb67c, mk([0x6d84ced2, 0x75631d22, 0xd4ea8718, 0xf779d871, 0x36a5173a], 0x2b66c734)),
}
for name, (s, e, K) in R.items():
    C = d[s+4:e]; M = d[s:s+4]
    V = {'K': dec(K, C), 'M+K[4:]': dec(M + K[4:], C), 'K^M': dec(bytes(a ^ b for a, b in zip(K, M * 5)), C),
         'K1>K': dec(K, dec(K1, C)), 'K>K1': dec(K1, dec(K, C)), 'K1>M0': dec(M + bytes(16), dec(K1, C)),
         'K1>M+K': dec(M + K[4:], dec(K1, C))}
    print(f"== {name} {s:#x}-{e:#x} ({len(C)} B) orig {ent(C):.2f}")
    for t, o in sorted(V.items(), key=lambda x: ent(x[1])):
        print(f"   {t:8} ent {ent(o):.2f}  {o[:20].hex()}")
