import struct
exec(open('rtest3.py').read().split('for name, (s, e, K)')[0])
img = bytearray(d)
for name, (s, e, K) in R.items():
    img[s+4:e] = dec(K, dec(K1, d[s+4:e]))
    img[s+1:s+4] = b'\x55\x8b\xec'; img[e:e+4] = b'\x90' * 4
    print(f"[+] region {name}: func @{s+1:#x}, {e-s-4} B")
open('s10.bin', 'wb').write(img); print('s10.bin written')
