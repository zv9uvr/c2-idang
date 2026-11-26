import re, json, struct
img = bytearray(open('s12.bin', 'rb').read())
meta = json.load(open('egg_meta.json'))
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
hits = [tuple(int(x, 16) if x.startswith('0x') else int(x) for x in m)
        for m in re.findall(r'mask=(0x[0-9a-f]+) meta=(\d+) win=(\d+) egg@(0x[0-9a-f]+)', (open('sweep_all.txt').read() + open('hits_extra.txt').read()))]
print(f"[i] {len(hits)} hits")
opened = 0
for mask, mi, wi, p in hits:
    m = meta[mi]; key = b''.join(struct.pack('<I', r ^ mask) for r in RAW)
    s_ct = bytes.fromhex(m['wins'][wi][1])
    if dec(key, s_ct) != bytes(img[p:p+6]):
        print(f"  site {m['site']:#x}: start egg mismatch"); continue
    ok = False
    for wj, (o, h) in enumerate(m['wins']):
        if wj == wi: continue
        e2 = dec(key, bytes.fromhex(h))
        q = bytes(img).find(e2, p + 6)
        if q < 0 or q - p > 0x8000: continue
        body = dec(key, bytes(img[p+6:q]))
        pass
        img[p+6:q] = body; img[p:p+6] = b'\x90' * 6; img[q:q+6] = b'\x90' * 6
        print(f"  [+] site {m['site']:#x} -> func {m['target']:#x}  mask {mask:#010x}  body {p+6:#x}-{q:#x} ({q-p-6} B)")
        opened += 1; ok = True; break
    if not ok: print(f"  [-] site {m['site']:#x} mask {mask:#010x} egg@{p:#x}: end egg not found (false hit)")
open('s13.bin', 'wb').write(img)
print(f"[+] {opened} functions opened -> s8.bin")
