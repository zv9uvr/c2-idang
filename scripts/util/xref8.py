import sys, capstone
d = open('s14.bin', 'rb').read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True; md.skipdata = True
X = capstone.x86
OFF = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x374
ins = [i for i in md.disasm(d, 0) if i.id]
for k, i in enumerate(ins):
    hit = any((o.type == X.X86_OP_MEM and o.mem.disp == OFF and o.mem.base != X.X86_REG_EBP) or
              (o.type == X.X86_OP_IMM and o.imm == OFF) for o in i.operands)
    if not hit: continue
    s = d.rfind(b'\x55\x8b\xec', 0, i.address + 1)
    print(f"----- {i.address:#07x} (function {s:#x}) -----")
    for j in ins[max(0, k - 10):k + 8]:
        mark = '>>' if j.address == i.address else '  '
        print(f"{mark} {j.address:#07x} {j.mnemonic} {j.op_str}")
