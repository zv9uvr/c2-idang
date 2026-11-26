import struct, re, base64, capstone
exec(open('dom_dec.py').read().split('def run(f)')[0])
src = open('dom_dec.py').read(); exec(src[src.index('T = b'):src.index('dom = re')])
def tab(a):
    x, s = None, {}
    for i in md.disasm(img[a:a+0x80], a):
        if i.mnemonic == 'ret': break
        if i.mnemonic == 'mov' and len(i.operands) == 2 and i.operands[1].type == X.X86_OP_IMM:
            if i.operands[0].type == X.X86_OP_REG and x is None: x = i.operands[1].imm & 0xffffffff
            elif i.operands[0].type == X.X86_OP_MEM and i.operands[0].size == 4: s[i.operands[0].mem.disp] = i.operands[1].imm & 0xffffffff
    return b''.join(struct.pack('<I', s[k] ^ (x or 0)) for k in sorted(s))[:20]
T1 = bytes(x ^ 0x4c for x in tab(0x1220)); print("T1220", T1.hex(), " K0", K0.hex())
def slot(f):
    s, bl = {}, None
    for i in md.disasm(img[f:f+0x80], f):
        if i.mnemonic == 'ret': break
        if i.mnemonic == 'mov' and i.op_str.startswith('bl, '): bl = i.operands[1].imm & 0xff
        elif i.mnemonic == 'mov' and i.operands[0].type == X.X86_OP_MEM and i.operands[1].type == X.X86_OP_IMM and i.operands[0].size == 4:
            s[i.operands[0].mem.disp] = i.operands[1].imm & 0xffffffff
    return b''.join(struct.pack('<I', s[k]) for k in sorted(s)), bl
for n, f in sorted(slots.items()):
    c, bl = slot(f)
    if bl is None: print(f"{n:3d} {f:#x} bl?"); continue
    l1 = custom(bytes(x ^ bl for x in T1), c).split(b'\0')[0]
    try:
        l2 = base64.b64decode(l1 + b'=' * (-len(l1) % 4))
        l3 = custom(bytes(x ^ n for x in K0), l2)
    except Exception as e: l3 = b'?' + str(e).encode()
    print(f"{n:3d} {l1.decode('latin1'):28} {l3.decode('latin1')}")
