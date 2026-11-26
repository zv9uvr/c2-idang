import re
src = open('dom_dec3.py').read().replace("open('s11.bin'", "open('s14.bin'")
exec(src.split('for n, f in sorted')[0])
img = open('s14.bin','rb').read(); md.skipdata = True
L = [i for i in md.disasm(img, 0) if i.id]
import bisect
fst = sorted({i.address for k, i in enumerate(L[:-1]) if i.mnemonic == 'push' and i.op_str == 'ebp' and L[k+1].mnemonic == 'mov' and L[k+1].op_str == 'ebp, esp'})
def fs(a): return fst[bisect.bisect_right(fst, a) - 1]
users = {}
for i in L:
    if i.mnemonic == 'call' and i.op_str in ('0x8750', '0x29990', '0x14c00', '0x15580'):
        users.setdefault(i.op_str, set()).add(fs(i.address))
slotf = set(slots.values())
print("== 0x8750 callers (not slots):")
for f in sorted(users.get('0x8750', set()) - slotf):
    try:
        c, bl = slot(f)
        if bl is None or not c: continue
        p = custom(bytes(x ^ bl for x in T1), c).split(b'\0')[0]
        tag = 'B64?' if re.fullmatch(rb'[A-Za-z0-9+/=]{8,}', p) else ''
        print(f"  {f:#07x} bl={bl:#04x} {tag:5} {p[:60]}")
    except Exception as e: pass
for k in ('0x29990', '0x14c00', '0x15580'):
    print(f"== {k} users:", [hex(f) for f in sorted(users.get(k, set()))])
