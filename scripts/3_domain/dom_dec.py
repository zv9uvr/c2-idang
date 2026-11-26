# 0x1b00(C2 디코더)의 슬롯별 문자열 함수를 unicorn으로 실행 → 도메인 키(T13b0^0xfa^n)로 복호화
import struct, re, base64, capstone
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_MEM_INVALID
from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EBP
img = open('s11.bin', 'rb').read()
BASE, STK, BUF, RET = 0x1000000, 0x3000000, 0x4000000, 0x5000000
X = capstone.x86
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
# 1) 슬롯 표: cmp bl, N  ->  다음 call F
slots, cur = {}, None
for i in md.disasm(img[0x1b00:0x2290], 0x1b00):
    if i.mnemonic == 'cmp' and i.op_str.startswith('bl, '):
        cur = i.operands[1].imm & 0xff
    elif i.mnemonic == 'call' and cur is not None and i.operands[0].type == X.X86_OP_IMM:
        slots.setdefault(cur, i.operands[0].imm); cur = None
print(f"[i] slots {len(slots)}: {min(slots)}..{max(slots)}")
def run(f):
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    mu.mem_map(BASE, 0x50000); mu.mem_write(BASE, img)
    mu.mem_map(STK, 0x100000); mu.mem_map(BUF, 0x10000); mu.mem_map(RET, 0x1000)
    sp = STK + 0x80000
    sp -= 4; mu.mem_write(sp, struct.pack('<I', BUF))
    sp -= 4; mu.mem_write(sp, struct.pack('<I', RET))
    mu.reg_write(UC_X86_REG_ESP, sp); mu.reg_write(UC_X86_REG_EBP, sp + 0x100)
    try: mu.emu_start(BASE + f, RET, count=200000)
    except Exception as e: return None
    return bytes(mu.mem_read(BUF, 0x200)).split(b'\0')[0]
T = b''.join(struct.pack('<I', x ^ 0x82502b5c) for x in (0x3dcd6bdc, 0xe26ea8ce, 0xfa400dc5, 0xcf0adf78, 0x1a996cdb))
K0 = bytes(c ^ 0xfa for c in T)
def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff; S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for c in data:
        i = (i + 1) & 0xff; j = (j + S[i]) & 0xff; S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)
def pp(b):
    n = len(b)
    for i in range(1, n): b[n-1-i] = (b[n-1-i] - b[n-i]) & 0xff
    for i in range(1, n): b[i-1] = (b[i-1] - b[i]) & 0xff
def custom(key, data):
    b = bytearray(data); pp(b); b = bytearray(rc4(key, b)); pp(b); return bytes(b)
dom = re.compile(rb'^[a-z0-9\-\.]+\.[a-z]{2,10}[/a-z0-9\-]*$')
raw = {n: run(f) for n, f in sorted(slots.items())}
print("[i] sample raw:", [(n, raw[n]) for n in list(raw)[:3]])
best = None
for keyfn in ('K^n', 'K^(n-1)', 'K'):
    for prep in ('b64', 'raw'):
        out = {}
        for n, r in raw.items():
            if not r: continue
            try: c = base64.b64decode(r + b'=' * (-len(r) % 4)) if prep == 'b64' else r
            except Exception: continue
            k = {'K^n': bytes(x ^ n for x in K0), 'K^(n-1)': bytes(x ^ (n - 1) for x in K0), 'K': K0}[keyfn]
            out[n] = custom(k, c)
        sc = sum(bool(dom.match(v)) for v in out.values())
        print(f"   {keyfn:8} {prep:4} -> {sc}/{len(out)} domain-like")
        if best is None or sc > best[0]: best = (sc, keyfn, prep, out)
sc, keyfn, prep, out = best
print(f"[+] best {keyfn} {prep}: {sc}")
for n in sorted(out): print(f"{n:3d}  {out[n].decode('latin1')}")
