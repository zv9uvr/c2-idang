import sys, bisect, collections, capstone
d = open('s8.bin', 'rb').read()
X = capstone.x86
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True; md.skipdata = True
ins = [i for i in md.disasm(d, 0) if i.id]
fst = sorted(i.address for k, i in enumerate(ins[:-1])
             if i.mnemonic == 'push' and i.op_str == 'ebp' and ins[k+1].mnemonic == 'mov' and ins[k+1].op_str == 'ebp, esp')
def fs(a):
    k = bisect.bisect_right(fst, a) - 1
    return fst[k] if k >= 0 else 0
callers = collections.defaultdict(set)
for i in ins:
    if i.mnemonic == 'call' and i.operands and i.operands[0].type == X.X86_OP_IMM:
        callers[i.operands[0].imm].add((fs(i.address), i.address))
def up(f, depth=0, seen=set()):
    if f in seen or depth > 8: return
    seen.add(f)
    cs = callers.get(f, set())
    if not cs: print("  " * depth + f"{f:#07x}  <- (no caller: top or egg/indirect)")
    for c, site in sorted(cs):
        print("  " * depth + f"{f:#07x}  <- {c:#07x} (call @{site:#x})")
        up(c, depth + 1, seen)
for start in (0x26f80, 0x27430):
    print(f"== {start:#x} ==")
    up(start)
