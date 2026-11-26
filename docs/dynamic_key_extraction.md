# Dynamic Analysis Log - Extracting the Primary Region Key `ctx+0x374` (2026-11-27 02:35-03:02 KST)

**English** | [한국어](dynamic_key_extraction.ko.md)

## Why go dynamic
- The code that **writes** the primary key `ctx+0x374`, which opens the marker regions, was never found statically (hypotheses 6-27: 520k table combinations, every 20 B window in the file, zero key, indirect writes, eggs on the init path, all rejected)
- Emulation (speakeasy) runs from the entry point but stops at the second API resolution (`0x2bd20`, the `ctx+0x724` path, which likely uses a copy of ntdll) because it receives address 0. The emulator has no real ntdll on disk, so patching one spot would only lead to the next failure
- Earlier, attaching a debugger killed the process immediately because of **anti-debugging in loader layers 1 and 2** → **loading only the layer-3 payload into memory and running it from an entry point** skips those loaders
- Static analysis showed that the four anti-analysis checks inside the payload (path, computer name, user name, DLLs) **only set a flag and do not exit**

## Environment
| Step | Details |
|---|---|
| Snapshot | VM1 snapshot taken before execution |
| Network | Internal Network `intnet1` (no internet), VM1 and VM2 only |
| Clipboard | Host → Guest only, drag and drop disabled |
| File transfer | `python3 -m http.server 8000` on VM2 (`172.16.1.1`) → VM1 PowerShell `Invoke-WebRequest http://172.16.1.1:8000/stage5.bin -OutFile C:\Users\Public\stage5.bin` → SHA256 checked |
| Tools | BlobRunner (32-bit), x32dbg |

## Procedure
```
blobrunner.exe C:\Users\Public\stage5.bin --offset 0x2c7ff
```
- `0x2c7ff` = entry point that opens region ② (thread-style function with no callers: zero ctx → init `0x4770` → open region ② via `0x27430`)
- BlobRunner prints the base address and waits for a key → x32dbg `File → Attach` → set breakpoints → `F9` → press a key in the BlobRunner window
- Breakpoint address = base printed by BlobRunner + offset (the base changes every run: `0xcc0000`, `0xa50000`, `0xcb0000`, ...)

## Attempts
| # | Base | Breakpoint | Result | Conclusion |
|---|---|---|---|---|
| 0 | `0xcc0000` | Example address entered as-is | `memread` error | Must use the actual base |
| 1 | `0xcc0000` | `+13850`, `+16b73`, `+2683d` | **Crash at `+0x13672`** (`0xC0000005`); code there is garbage (`iretd`, `salc`, ...) | Region ② opener `0x13660` ran while still partly encrypted |
| 2 | `0xa50000` | `+477d` (right after init `0x148c0`) | `[esi+0x71c]` = base (normal) → crash at `+0x13672` again | **Rejected the hypothesis "anti-analysis detection overwrites `ctx+0x71c` and corrupts the egg key"** |
| 3 | `0xcb0000` | `+27474` (just before the egg call `call 0x18e0`) | After `F8`, `+0x13660` = `55 8B EC 81 EC 08 02 00 00 53 56 57 90 90 90 90 ...`, EAX=1 | **The egg decrypts correctly** → the crash happens later during execution |
| 3 (cont.) | `0xcb0000` | `+13850` | **Stopped successfully** just before `lea edx,[esi+0x374]` | ↓ |

## Result
```
[esi+0x374] = 3D A3 D1 51 23 67 62 4F 5D 66 A0 21 80 6C 7A 0E 8C 10 7E 79
```
- Registers at the breakpoint match static analysis: **EAX = `0x1D7375C8` (region ② end marker)**, **EBX = `0x1302F` (region ② start offset)**, ECX = image base
- Static verification (`scripts/2_region/kt.py`): decrypting region ② with this key and then the secondary key (start marker + 16 zero bytes) yields `55 8b ec | 81 ec 9c 0a 00 00 | 53 56 | 90×6` = **a valid function prologue**. Any other order yields garbage

## Afterwards
- This single key opened **all 10 regions** (①, ②, A-H); every region uses primary key `ctx+0x374` → fixed secondary key
- A breakpoint at `+0x13041` to dump function `0x13030` inside region ② at runtime ended with **normal process exit**: entry `0x2c7ff` only opens the region and returns, and BlobRunner exits when the shellcode returns → the function was later opened statically (egg sweep)

## Lessons
- **When full execution is blocked, partial execution may still work**: the anti-debugging lives in the outer layers, so running the recovered inner payload from a chosen entry point with a shellcode runner bypasses it
- **Take one value dynamically, verify it statically**: the dynamically obtained key was trusted only after static decryption produced a valid prologue
- **Observe rather than guess**: the crash was first blamed on anti-analysis detection, but checking the actual value and the egg result rejected that idea
- Remaining gap: the code that **writes** the key is still unidentified (a hardware write breakpoint on `ctx+0x374` would find it)
