exec(open('dom_dec3.py').read().split('for n, f in sorted')[0])
c, bl = slot(slots[41]); l1 = custom(bytes(x ^ bl for x in T1), c).split(b'\0')[0]
L3 = custom(bytes(t ^ 41 for t in K0), base64.b64decode(l1)); P = b'sednin.top'
def ppf(b):
    b = bytearray(b); pp(b); return bytes(b)
def pp_inv(b):
    b = bytearray(b); n = len(b)
    for i in range(n - 1, 0, -1): b[i-1] = (b[i-1] + b[i]) & 0xff
    for i in range(n - 1, 0, -1): b[n-1-i] = (b[n-1-i] + b[n-i]) & 0xff
    return bytes(b)
KS = bytes(a ^ b for a, b in zip(ppf(L3), pp_inv(P)))
print("L3", L3.hex(), "KS", KS.hex())
open('seed_ks.h', 'w').write("static const unsigned char KS[10]={" + ",".join(str(x) for x in KS) + "};\n")
