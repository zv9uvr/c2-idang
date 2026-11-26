exec(open('rc2.py').read().split('X = dict')[0])
import struct
T = tabs[0x1350]
k = bytes(x ^ 0x95 for x in T)
k = b''.join(struct.pack('<I', struct.unpack_from('<I', k, i)[0] ^ 0xd5489348) for i in range(0, 20, 4))
k = bytes(x ^ 0x21 for x in k)
print("T1350", T.hex(), "key", k.hex())
print("REAL C2 →", custom(k, C))
kctx = bytes(x ^ 0x21 for x in k)
o1 = custom(k, C)
for name, out in (("local>ctx", custom(kctx, o1)), ("ctx only", custom(kctx, C)), ("ctx>local", custom(k, custom(kctx, C)))):
    print(name, out)
print("== brute: T1350 ^ byte(b) ^ dword(d)")
for d in (0xd5489348, 0):
    for b in range(256):
        kk = b''.join(struct.pack('<I', struct.unpack_from('<I', T, i)[0] ^ d) for i in range(0, 20, 4))
        kk = bytes(x ^ b for x in kk)
        o = custom(kk, C)
        if sum(32 <= c < 127 for c in o) >= 17: print(f"  d={d:#x} b={b:#04x} {o}")
print("== cipher variants")
def ppadd(b):
    n = len(b)
    for i in range(n - 1, 0, -1): b[i-1] = (b[i-1] + b[i]) & 0xff
    for i in range(n - 1, 0, -1): b[n-1-i] = (b[n-1-i] + b[n-i]) & 0xff
def enc(key, data):
    b = bytearray(data); ppadd(b); b = bytearray(rc4(key, b)); ppadd(b); return bytes(b)
for kn, kk in (("local", k), ("ctx", kctx)):
    for vn, f in (("rc4only", lambda K, D: bytes(rc4(K, D))), ("enc-dir", enc),
                  ("pp>rc4", lambda K, D: (lambda b: (pp(b), bytes(rc4(K, b)))[1])(bytearray(D))),
                  ("rc4>pp", lambda K, D: (lambda b: (pp(b), bytes(b))[1])(bytearray(rc4(K, D))))):
        print(f"  {kn:5} {vn:8} {f(kk, C)}")
print("== REAL C2 (2-pass)")
K2 = bytes(x ^ 0x86 for x in tabs[0x12f0])
print("K2", K2.hex())
print("  A>H :", custom(K2, custom(k, C)))
print("  H>A :", custom(k, custom(K2, C)))
