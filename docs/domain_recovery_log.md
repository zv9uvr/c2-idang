# C2 Domain Recovery - Hypothesis and Result Log (2026-11-27 01:00-05:15 KST)

**English** | [한국어](domain_recovery_log.ko.md)

## ✅ Final Results
- **Real C2 (high-confidence assessment): `www[.]jts6831897[.]casa`** (05:00) - static decryption only, not observed in live traffic; WHOIS created 2026-07-06 (3 months before the campaign, privacy-protected). Public-intel status: no record in ThreatFox, URLhaus, VirusTotal or web search when checked on 2026-11-26 ~20:10 UTC (before my report); reported to ThreatFox 2026-11-26 21:09 UTC, published on ThreatFox 2026-11-27 06:52 UTC as [IOC 2054533](https://threatfox.abuse.ch/ioc/2054533/) (domain) and [IOC 2054534](https://threatfox.abuse.ch/ioc/2054534/) (URL)
- **All 64 decoy domains decrypted statically** (04:45) - verified by slot 41 = `sednin.top`; shared-key seed `0x80127ef0`
- Timeline: 01:00 start → 02:58 primary region key → 03:48 10 regions open → 03:52 shared-key structure → 04:44 seed → 04:45 64 decoys → 05:00 real C2 → 05:15 WHOIS check

Goal: the domain key and the shared key are built by code inside the **marker regions** (a second protection, separate from eggs; prior research §5.5-5.7). → Open the marker regions one by one and find the key-generation code.

File chain (VM2): `stage5.bin` (original, sha256 `ca7ad313d0f4cff4...`, 0x43000 B) → `s7.bin` (33 eggs + C2 decoder) → `s8.bin` (27 more eggs via sweep and constants) → `s9.bin` (region ②) → `s10.bin` (regions ①, A, B, C) → `s11.bin` (`~/s10w`, eggs inside A, B, C, ②) → `s12.bin` (`ropen.py`: regions D, E, F, G, H) → `s13.bin` (`~/s12w`, eggs inside E, G, H) → `s14.bin`

---

## 🧭 Overview (how it was found)

1. **Finding the marker base (01:00-02:00)** - none of the prior research's marker values exist in this build → searched directly with the condition "XOR of two nearby code constants equals a file dword, and entropy changes sharply around it" → found `0xfee8405a`, located regions ① and ②
2. **Understanding how regions are opened** - the opener calls `0x12ea0` twice: primary key `ctx+0x374` → secondary key. No code writing the primary key was visible
3. **Static search for the primary key fails → elimination (hypotheses 6-27)** - 520k key-table combinations, every 20 B window in the file, zero key, indirect writes, eggs on the init path: all rejected. Along the way: a joint 2³² search over 53 eggs, a static egg-mask derivation method, the entry/init call chain, and 5 anti-analysis techniques
4. **From emulation to real execution (02:30-02:58)** - speakeasy stopped at API resolution (ntdll copy path) → on VM1, **ran only the layer-3 payload from entry `0x2c7ff` with BlobRunner** (bypassing layer 1/2 anti-debugging) → dumped `[esi+0x374]` at x32dbg `+0x13850` → **primary key obtained**, verified by static decryption
5. **Unrolling the region chain (03:00-03:48)** - code in region ② opens A, B and C, which in turn open G, D, E, F and H. Rule = primary key → fixed secondary key. Moved from manual reading to **automation with `ropen.py`** (3 bugs fixed). The second protection layer (eggs inside regions) was removed by rerunning the egg search → **10 regions opened**
6. **Domain decoder structure (03:20-03:52)** - `0x1b00` (decoder) only handles 3 layers and re-encodes to Base64 → found code in regions E and H that takes this result and does the final decryption with key `ctx+0x3F3B` → in region H, shared key = **5 table dwords ^ runtime seed**
7. **Exhaustive seed search (03:54-04:44)** - known plaintext slot 41 = `sednin.top` (path and length match the prior-research build) gives a 10 B target keystream → full 2³² search in OpenMP C → `0x80127ef0`
8. **Decrypting the 64 decoys (04:45)** - `dom_final.py 0x80127ef0` → all 64 are domains, slot 41 = `sednin.top`
9. **Real C2 (04:51-05:00)** - decrypted every call site of string function `0x8750` that is not a slot → found a Base64 string at `0x87e0` → region A holds the first key (table and constants embedded in code), but the first stage alone gives binary → traced uses of `ctx+0x298c` → found the second key in region H → **`www[.]jts6831897[.]casa`**. Also found the code in region H that swaps it into slot 6
10. **Cross-checks (05:04-05:15)** - not found in ThreatFox, URLhaus, VirusTotal, the web or prior research; WHOIS created 2026-07-06 (Dynadot privacy, name servers `dnsip.com`)

---

## 🧅 How Each Layer Was Removed (for reproduction)

| Layer | Protection | Removal method | Scripts (VM2) | Input → output |
|---|---|---|---|---|
| 0 | .NET loader → native loader → payload (3-layer packing) | Dynamic unpacking (x32dbg + pe-sieve), static decryption of layer 2 | (earlier stages) | sample → `stage5.bin` |
| 1 | **Eggs** (function bodies encrypted, 6 B start/end markers, key = `0x1150` table ^ runtime mask) | (1) Joint 2³² mask search: 6 B windows from wrapper frames → bucket index of target keystreams → OpenMP C sweep (2) **Static derivation**: try constant combinations (single + pairwise XOR) from wrapper and caller functions as mask candidates | `egg_prep_all.py <img>` → `sweep_all.c` (`gcc -O2 -fopenmp`, `nohup ./sweep_all > sweep_all.txt 2> sweep_all.log &`) / `egg_try_all.py` → `egg_apply_all.py` | `s7`→`s8`, `s10`→`s11`, `s12`→`s13` |
| 2 | **Marker regions** (start/end markers = `0xfee8405a` ^ constant; data = delta → RC4 → delta) | (1) Marker search (2) Opener calls `0x12ea0` twice: **primary key `ctx+0x374` → secondary key (5 dwords ^ constant; for region ② only, start marker + zeros)** (3) Primary key extracted dynamically | `mk3.py`, `cx.py`, `kt.py`, `rtest3.py`, `rapply.py` | `s8`→`s9`→`s10` |
| 2-auto | Same as above (region D onward) | Find every `call 0x12ea0` by E8 rel32 byte pattern → re-disassemble from an aligned start → a `push 1` within the previous 12 instructions marks the 2nd call → collect immediate byte map, XOR constant and marker constants → 20 B at the key address ^ XOR constant = secondary key → try every marker pair and apply when output starts with `81 ec`/`83 ec`. A single missing key byte is brute-forced (256) | `ropen.py <in> <out>` | `s11`→`s12` |
| 2-key | Primary key `ctx+0x374` (built at runtime) | VM1 **BlobRunner** (`--offset 0x2c7ff`) → attach x32dbg → BP at `base+0x13850` → `dump esi+374` | BlobRunner, x32dbg | `3da3d151 2367624f 5d66a021 806c7a0e 8c107e79` |
| 3 | **Eggs inside regions** | Missed because `egg_prep_all.py` skipped targets that already looked open (`90×6`) → force-include those targets and restart the sweep on the decrypted file (a sweep on the locked file cannot work) | `egg_prep_all.py` (modified), `egg_try_all.py`, `sweep_all.c` | A `0xadf4b9d0`, B `0x2e319454`, E `0x824ae9de`, G `0x2d1bfe38`, H `0x4dc0a822` (constants) / C `0x00e14b98`, ② `0x209e9894` (sweep) |
| 4 | **Decoy layer 1**: 64 slot functions decrypt a 24 B constant with `0x8750` | Key = `0x1220` table (5 dwords ^ `0xf0201238`, bytes ^ `0x4c`) ^ per-slot `bl` | `dom_dec.py` (slot table), `dom_dec3.py` | → Base64 text ✅ |
| 5 | **Layer 2**: Base64 (`0x15580`, reverse table ^ `0x5d`) | Standard Base64 decode | `dom_dec3.py` | → ciphertext bytes ✅ |
| 6 | **Layer 3**: `0x1b00`, key = `ctx+0x3F20` ^ n | `ctx+0x3F20` = `0x13b0` table (5 dwords ^ `0x82502b5c`) → `0x1110(ptr, 0xfa)` = `7aba6745 6879c49a 63dcea82 de0ea0b7 7dbd3362` | `dom_dec3.py` | ✅ |
| 7 | **Layer 4 (shared key)**: regions E and H Base64-decode the `0x28050` output → decrypt with `ctx+0x3F3B` | `ctx+0x3F3B` = `9446495f 9580140f dd851bf9 627f9296 e43fc7f7` ^ seed (`[[ctx+0xb18]+0x2570]`, runtime) → **seed `0x80127ef0`** | `seed_prep.py` → `seed.c` → `dom_final.py <seed>` | **64 decoys** ✅ |
| 8 | **Real C2**: Base64 string `0x87e0` → region A key → region H key | A: `0x1350` table (5 dwords ^ `0x71e949ae`) ^ `0x95` ^ dword `0xd5489348` ^ `0x21` / H: `0x12f0` table ^ `0x86` | `realc2.py` (candidate strings), `rc3.py` (decryption) | **`www[.]jts6831897[.]casa`** ✅ |

---

## 🔑 Breakthrough 1 (02:58) - Primary region key
```
ctx+0x374 = 3D A3 D1 51 23 67 62 4F 5D 66 A0 21 80 6C 7A 0E 8C 10 7E 79
```
- On VM1 (FLARE, isolated on intnet1), ran only `stage5.bin` with BlobRunner → stopped at x32dbg `base+0x13850` → dumped `[esi+0x374]`
- First attempt crashed at `+0x13672` → hypothesis "anti-analysis detection corrupts `ctx+0x71c`" → checked at `+0x477d`, value was normal → rejected. Watching the egg call (`+0x27474`) showed the egg decrypts correctly → key obtained on the third attempt
- Registers at the breakpoint match static analysis (EAX = region ② end marker, EBX = region ② start); `kt.py` static verification succeeded
- Details: [`dynamic_key_extraction.md`](dynamic_key_extraction.md)

## 🔓 Breakthrough 2 (03:00-03:48) - Unrolling the region chain
| Region | Location | Opener / secondary key | Result |
|---|---|---|---|
| ② | `0x1302f`→`0x135e9` | `0x13660` / start marker + 0×16 | Function `0x13030` (inner egg). **Start of the chain that opens G** |
| ① | `0xae6f`→`0xb67c` | `0x16850` / `6d84ced2 ...` ^ `0x2b66c734` | **Junk decoy function** |
| A | `0x479f`→`0x4d43` | `0x13a5f` / `36ceed83 ...` ^ `0x8503f1b8` | Function `0x47a0`: **builds domain key `ctx+0x3F20`, first-stage real C2 decryption** |
| B | `0xeb4f`→`0xf60e` | `0x18aa6` / `b862c82e ...` ^ `0x884ce4d0` | Function `0xeb50` |
| C | `0x1633f`→`0x1683a` | `0x13ba1` / `e8eab55b ...` ^ `0xa9c16838` | Function `0x16340`: **code that opens D, E, F, H** |
| D | `0x452f`→`0x465d` | `0x16740` / XOR `0x16862640`, key index 5 = `0x43` | Function `0x4530` |
| E | `0x5bbf`→`0x5f64` | `0x1682c` / XOR `0x1aa845d2` | Function `0x5bc0`: **final domain stage** |
| F | `0x630f`→`0x6c5d` | `0x1659c` / XOR `0x4efb54f0` | Function `0x6310` |
| G | `0x23faf`→`0x2456c` | `0x131f0` / XOR `0x173f0e52` | Function `0x23fb0` |
| H | `0x6caf`→`0x73a1` | `0x16461` / XOR `0x6ff35150` | Function `0x6cb0`: **builds the shared key + final domain stage + second-stage real C2 decryption and slot-6 swap** |

## 🌐 Breakthroughs 3 and 4 (03:20-03:52) - 5-stage decoy domain scheme
```
slot n constant 24B ─(T1220^0x4c^slot byte)→ Base64 → decode ─(ctx+0x3F20 ^ n)→ [0x1b00 output: Base64] → decode ─(ctx+0x3F3B = T ^ seed)→ domain
```
- `0x1b00(ctx, out, n, mode)`: mode `0xde` = path (key `KB` ^ n), otherwise = domain
- At first the layer-3 output was assumed to be the domain and the key search failed (hypotheses 38-40) → because the output is Base64-encoded again, concluded "there is one more layer"
- The callers of `0x28050` (the `0x1b00` wrapper) were inside locked code and could not be traced statically → opening the eggs inside regions D-H revealed **calls in region E `0x5dcc/0x5df6` and region H `0x7035/0x7061`**
- `xref8.py 3f3b` → region H `0x6d01-0x6d59`: 5 immediate dwords ^ `[[esi+0xb18]+0x2570]` → `memcpy(ctx+0x3F3B, ..., 0x14)`. No code writes `+0x2570` → runtime seed
- Layer-3 XOR byte `0xfa` confirmed by seeing `0x1110` read it with `mov dl,[ebp+0xc]` (a stack argument)

## 🎯 Breakthrough 5 (03:54-04:45) - Seed search and the 64 decoys
- **Known plaintext**: slot 41 path `/srwn/` and decoded length 10 match the prior-research build's decoy `sednin.top` → assume slot 41 = `sednin.top`
- Target RC4 keystream (10 B) from slot 41 bytes after layer 3 (`L3`) and the plaintext: `KS = pp(L3) ^ pp⁻¹("sednin.top")` → `seed_ks.h`
- `seed.c`: for each seed in 0..2³², key = table ^ seed → RC4 KSA + compare 10 B (early exit on the first byte), OpenMP. About 5-6 minutes per 1/16 of the space
- Pre-checks: decoded lengths of all 64 slots are 8-21 B / as a fallback, targets for the other 10 B slots (14, 43, 52) were prepared
- **04:44 `[SEED] 0x80127ef0`** → `dom_final.py` → **all 64 are domains, slot 41 = `sednin.top`** → assumption, key, order and structure all verified
- The 64 entries are a **decoy list** (including 7 legitimate sites) → the IOC file lists the remaining 57 with a classification

## 🏁 Breakthrough 6 (04:51-05:15) - Real C2
- **Finding the string**: decrypted every `0x8750` call site other than the 64 slots (`realc2.py`; first run found 0 because `skipdata` was missing → fixed) → `0x87e0` = `lWJMOnvRTkf2FZmqLRIm0f038A==` (19 B)
- **Region A** `0x47e9-0x48ca`: string → Base64 decode → key = `0x1350` table ^ `0x95` ^ dword `0xd5489348` (stored at `ctx+0x4d14`) ^ `0x21` (local) → first-stage decryption with `0x14c00` (length `0x13`)
- First stage alone gives binary → variants R1-R5 all failed → concluded "this is the input to a later stage" → `xref8.py 298c`
- **Region H** `0x6e18-0x6e57`: `0x12f0` table ^ `0x86` → `ctx+0x24fc` → second-stage decryption with `0x14c00` → **`www[.]jts6831897[.]casa`**
- Region H sets `ctx+0x24f4 = 6` at `0x6d2d`, and at `0x70f1` uses the real C2 when the slot number == 6 → URL likely `hxxp://www[.]jts6831897[.]casa/jarc/`
- Cross-checks: absent from ThreatFox, URLhaus, VirusTotal, the web and prior research / WHOIS created 2026-07-06, updated 2026-09-04, Dynadot privacy, `dnsip.com` name servers → high-confidence assessment (confidence 75)

## Summary of This Session
1. Found marker base `0xfee8405a` (own method)
2. Fully understood region decryption + verified the cipher implementation
3. Joint 2³² egg search + **static egg-mask derivation**
4. Entry and init call chain (`0x2c750`/`0x2c7ff` → `0x4770` → `0x148c0` → region opening)
5. **Primary key extracted dynamically and verified statically**
6. **10 regions opened** (①, ②, A-H) + **automatic region opener `ropen.py`**
7. **Recovered the 5-stage decoy scheme + exhaustive seed search → all 64 decrypted**
8. **Recovered the real C2 `www[.]jts6831897[.]casa` (high-confidence assessment) - first in public sources**; WHOIS timing matches the campaign
9. Anti-analysis techniques

| Function / location | Technique | When triggered |
|---|---|---|
| `0x13e60` | Execution path and module checks | Analysis-environment flag |
| `0x14260` | Computer name length and whitespace check | `+0x71c = 0x2b97a2` |
| `0x14330` | Compares `USERNAME` against 7 hashes | `+0x71c = 0x2b97a2` |
| `0x14500` | Compares loaded DLL names (PEB) against 7 hashes | `+0x71c = 0x2b97a2` |
| `0x149b0` | Loaded DLL name check (only in a clean environment) | - |
| Region ① | Junk decoy function (meaningless loops, opaque predicates, fake pointers) | Wastes analysis time |
| Regions A-H, ② | Double encryption: eggs inside marker regions | Hinders static analysis |
| Openers | Some key bytes filled from registers (D) | Hinders automatic extraction |
| Domains | 5 nested encryption stages + runtime seed + legitimate sites mixed into decoys + real C2 hidden in a separate string with two keys in different regions, swapped into slot 6 at runtime | Hinders static extraction and blocking |
| Global | Module addresses hidden by XOR with base, hash-based API resolution (likely via an ntdll copy) | Evades emulators and hooks |

10. Newly identified functions: Base64 encoder `0x15410` and decoder `0x15580`, C2 communication `0x1fdb0`, stolen-credential handling `0x22430`, self-location `0x2c680`, API resolution `0x2bd20`/`0x23aa0`

## Hypothesis and Result Table

| # | Hypothesis | Method (script) | Result | Conclusion |
|---|---|---|---|---|
| 1 | Marker = common base XOR code constant | `region_find.py` | Search space explodes | Too broad |
| 2 | Reuse prior-research marker values | `mk.py` | 0 | Differs per build |
| 3, 4 | Narrow by XOR constant / `0x1374aa92` | `rf2.py`, `mk2.py` | 0 markers | Rejected |
| 5 | XOR of nearby constant pair + sharp entropy change | `mk3.py` | **Base `0xfee8405a`** | **Success** |
| 6 | Primary key = table ^ byte | `rg2.py` | Failed | - |
| 7 | Read the opener directly | `disf.py` | Primary key = `ctx+0x374` | - |
| 8, 9 | Code writing `ctx+0x374` / table callers | `xref.py`, `callers.py` | None | Hidden |
| 10 | `0x15c0` = key generation | `disf.py` | API hash decryption function | Rejected |
| 11, 12 | 27 tables ^ byte / any 20 B in the file | `rg3.py`, `win20.c` | 0 | Rejected |
| 13, 14 | Bulk fill / indirect calls | `xr2.py`, `fref.py` | None | - |
| 15, 16 | Data corruption / implementation mismatch | `rg4.py`, `rawdis.py` | Normal, matching | Rejected |
| 17 | Layer-2 loader key | `rg5.py` | Failed | Rejected |
| 18 | Joint 2³² search over 53 eggs | `egg_prep_all.py` + `sweep_all.c` + `egg_apply_all.py` | 27 functions opened | Method validated |
| 19-22 | 519,993 table combinations | `gen_keys.py` + `keytest.c` | 0 | Rejected |
| 23 | Trace the call chain backwards | `upchain.py`, `cx.py` | 2 entry points | - |
| 24, 25 | Zero key / indirect write | `zk.py`, `xr3.py` | Failed | Rejected |
| 26, 27 | Static egg-mask derivation / speakeasy | `egg_try.py`, `egg_try_all.py`, `emu.py` | Masks derived; speakeasy stops at API resolution | Switch to real Windows |
| 28 | Run only the layer-3 payload and read the key | BlobRunner + x32dbg | **Key obtained** (detection hypothesis rejected) | **Success 🔑** |
| 29 | Eggs inside region ② based on s9 | `egg_try_s9.py` | Constants failed; a sweep on the locked file cannot work → restarted | Partial |
| 30 | Region ② contains code that opens further regions | `mk3_s9.py` diff | **Regions A, B, C** | **Success** |
| 31, 32 | A, B, C = primary + marker / fixed key once | `rtest.py`, `rtest2.py` | Failed | Rejected |
| 33 | Primary key → fixed key | `rtest3.py` → `rapply.py` | **①, A, B, C opened** | **Success** |
| 34 | Eggs inside regions were excluded because of `90×6` | modified `egg_prep_all.py` + sweep | **A, B, C, ② opened** | **Success** |
| 35 | Search domain-related offsets | `xref8.py 3f20` | `ctx+0x3F20` used by `0x1b00`, region A | In progress |
| 36 | Slot string = emulator output | `dom_dec.py` (unicorn) | Binary → layer 1 missing | Fixed |
| 37 | Slot layer 1 = `0x1220` table ^ slot byte | `dom_dec3.py` | Found byte ^ `0x4c` → **64 Base64 strings** | **Success** |
| 38 | Layer-3 key = `0x13b0` ^ any byte | `dom_dec4.py` | 0/64 | Rejected (layer 4 exists) |
| 39, 40 | Known plaintext: layer 3/4 = table or pair ^ byte | `kp.py` | 0 | Rejected |
| 41 | Trace callers of `0x28050` | Call and address search | Inside locked code | → #49 |
| 42 | `0x13030` opened → new markers | `mk3_s11.py` diff | 4 new marker pairs | In progress |
| 43 | Automatic opener v1 | `ropen.py` v1 | Only E; window for ① cut after the first call | Fixed |
| 44 | v2: bound by previous 2nd call + try all marker pairs | `ropen.py` v2 | E, G; linear disassembly of ② desynced | Fixed |
| 45 | v3: E8 rel32 pattern + aligned start | `ropen.py` v3 | `push 1` 9-10 instructions earlier | Fixed |
| 46 | `push 1` window of 12 | `ropen.py` v3 | **E, F, G, H opened** | **Success** |
| 47 | Brute-force D's missing key byte (256) | `ropen.py` v4 | **D opened** (`0x43`) | **Success** |
| 48 | Eggs inside D-H (re-prepared on s12) | `~/s12w` | **E, G, H opened via constants** | **Success** |
| 49 | `call 0x28050` in opened code | Call search (s14) | **Found in regions E and H**, uses key `ctx+0x3F3B` | **Success** |
| 50 | Where `ctx+0x3F3B` is written | `xref8.py 3f3b` | Region H: 5 table dwords ^ runtime seed | Structure confirmed |
| 51 | Assume layer-3 XOR byte `0xfa` | `cx.py 0x1110` | Uses a stack argument → confirmed | Confirmed |
| 52 | Full 2³² seed search (slot 41 = `sednin.top`) | `seed_prep.py` + `seed.c` | **`0x80127ef0`** (04:44) | **Success 🎯** |
| 53 | Decrypt all 64 with the seed | `dom_final.py 0x80127ef0` | **64/64 domains, slot 41 `sednin.top`** | **Success ✅** |
| 54 | Real C2 string = `0x8750` call sites that are not slots | `realc2.py` | 0 due to missing `skipdata` → after fix, **`0x87e0` = `lWJMOnvR...==`** | **Success** |
| 55 | Real C2 key = 33 combinations (R1) / region A key once (R2) / ctx and local key combinations (R3) / byte and dword brute force (R4) / cipher variants (R5) | `rc2.py`, `rc3.py` | All binary | Rejected → "input to a later stage" |
| 56 | Second key where `ctx+0x298c` is processed next | `xref8.py 298c` | **Region H**: second-stage decryption with `0x12f0` ^ `0x86` → **`www[.]jts6831897[.]casa`** (R6), slot-6 swap logic found | **Success 🏁** |
| 57 | Public reporting and infrastructure check | ThreatFox, URLhaus, VT, web, prior research, ICANN WHOIS | Not reported before my report / created 2026-07-06, Dynadot privacy | First in public sources; high-confidence assessment (confidence 75) |

## Next Steps
1. Run the seed search to completion to confirm the solution is unique
2. ~~ThreatFox report~~ submitted 2026-11-26 21:09 UTC, published 2026-11-27 06:52 UTC (IOC 2054533, 2054534) + optional report to `abuse@dynadot.com`
3. Update the final report and seminar slides
4. (Optional) inner egg of region D, marker `^0x0f0fc41f` region, third region (`0x266f0`)
