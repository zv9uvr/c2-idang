import sys
exec(open('dom_dec3.py').read().split('for n, f in sorted')[0])
seed = int(sys.argv[1], 16)
KS = b''.join(struct.pack('<I', t ^ seed) for t in (0x9446495f, 0x9580140f, 0xdd851bf9, 0x627f9296, 0xe43fc7f7))
print("shared key", KS.hex())
out = []
for n, f in sorted(slots.items()):
    c, bl = slot(f)
    try:
        l1 = custom(bytes(x ^ bl for x in T1), c).split(b'\0')[0]
        l3 = custom(bytes(t ^ n for t in K0), base64.b64decode(l1 + b'=' * (-len(l1) % 4)))
        dom = custom(KS, l3).decode('latin1')
    except Exception as e: dom = f'? {e}'
    out.append(f"{n:2d}  {dom}"); print(out[-1])
open('domains.txt', 'w').write('\n'.join(out) + '\n'); print("-> domains.txt")
