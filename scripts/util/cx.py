import capstone
d = open('s14.bin','rb').read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.skipdata = True
for a, b in ((0x87e0, 0x8850),):
    print(f"===== {a:#x} - {b:#x} =====")
    for i in md.disasm(d[a:b], a):
        print(f"{i.address:#07x}  {i.mnemonic:8} {i.op_str}")

