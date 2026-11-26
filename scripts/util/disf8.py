import sys, capstone
d = open('s8.bin', 'rb').read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for a in [int(x, 16) for x in sys.argv[1:]]:
    s = d.rfind(b'\x55\x8b\xec', 0, a + 1)
    print(f"===== function {s:#x} (contains {a:#x}) =====")
    n = 0
    for i in md.disasm(d[s:s + 0x600], s):
        print(f"{i.address:#07x} {i.mnemonic} {i.op_str}")
        n += 1
        if i.mnemonic == 'ret' and i.address > a: break
        if n > 260: print('...'); break
