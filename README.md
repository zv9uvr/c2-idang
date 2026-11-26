# C2 IDAng - Unpacking a Real XLoader (FormBook) 8.x Sample, Breaking Its Protection Layers, and Recovering C2

> Reference sample SHA256 `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` (MalwareBazaar, 2026-10-01)
> Author: Kim Nayeon · **English** | [한국어](README.ko.md)

⚠️ **This repository contains no malware samples, memory dumps, or reconstructed payloads.** Only hashes are listed. The scripts are for reproducing the analysis and must only be used in an isolated lab environment.

---

## Contents
1. [At a Glance](#1-at-a-glance)
2. [Sample](#2-sample)
3. [Lab Environment](#3-lab-environment)
4. [Analysis Flow](#4-analysis-flow)
5. [First-Stage Unpacking and Anti-Analysis](#5-first-stage-unpacking-and-anti-analysis)
6. [Static Decryption of Layers 2 and 3](#6-static-decryption-of-layers-2-and-3)
7. [Breaking Payload Protections: Strings · Eggs · Marker Regions](#7-breaking-payload-protections-strings--eggs--marker-regions)
8. [C2 Communication](#8-c2-communication)
9. [IOCs · YARA · Cross-Validation](#9-iocs--yara--cross-validation)
10. [Comparison with Prior Research](#10-comparison-with-prior-research)
11. [Reproduction · Repository Layout](#11-reproduction--repository-layout)
12. [Limitations](#12-limitations)

---

## 1. At a Glance

| Item | Result |
|---|---|
| Packing | 3 layers: .NET loader (Bitmap pixels → assembly) → native loader (0 imports) → double-RC4 payload, `0x43000` B |
| Payload protection | String encryption (175) · **eggs** (encrypted function bodies) · a chain of 10 **marker regions** · eggs nested inside regions · junk decoy function |
| Anti-analysis | Immediate exit under Frida, non-standard process hollowing (auto-attach fails), crash even without a debugger, checks on execution path / computer name / user name / loaded DLLs, hash-based API resolution |
| C2 | `http://<domain>/<4-char path>/` · 64 slots · POST `application/x-www-form-urlencoded` · **all 64 paths recovered** |
| **Real C2** | **`www[.]jts6831897[.]casa`** - recovered by static decryption; not reported in public threat intel or prior research. WHOIS: registered 2026-07-06 (3 months before the campaign, privacy-protected) |
| Decoy domains | Full 5-stage scheme recovered · **all 64 decrypted statically** (shared-key seed `0x80127ef0`) |
| Detection | 6 YARA rules · 3/3 positives (2 not used for rule writing) · **0 false positives on 418,202 clean files** |

## 2. Sample

| Field | Value |
|---|---|
| SHA256 | `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` |
| MD5 / SHA1 | `1dffdcc1f6a5cf3e7dfe90493cacf741` / `b6c1e9f485ef7a3a2caea2f4f94f7b6db1af6d8a` |
| Distribution name | `mv TOI CHALLENGER SHIP INFORMATION.com.exe` - lure aimed at the shipping industry using a real cargo ship name, double extension |
| Format | PE32 .NET, 854,016 B, protected with .NET Reactor 6.X |
| Disguise | Turkish optical telegraph simulator app `SemaphoreLine` |
| Reconstructed payload | `stage5.bin` SHA256 `ca7ad313d0f4cff457c9d1ea766b61c765e694028e22085da6a3c79ac3e55862` (0x43000 B, memory-only) |

## 3. Lab Environment

| VM | Setup | Role |
|---|---|---|
| VM1 | Windows 10 + FLARE-VM (x32dbg, ScyllaHide, pe-sieve, IDA Free, BlobRunner) | Execution and debugging |
| VM2 | REMnux (INetSim, Python + capstone, gcc/OpenMP, speakeasy, YARA) | Traffic, static decryption, brute-force searches |

- Isolated from the internet on a VirtualBox internal network (`intnet1`); snapshots before and after each experiment
- IDAPython is unavailable in IDA Free, so all automation was written as standalone capstone-based scripts

## 4. Analysis Flow

```mermaid
flowchart TD
    S["Sample (.NET loader)<br/>Bitmap pixels → assembly"] --> L2["Layer 2: native loader<br/>0 imports · double RC4"]
    L2 --> P["Layer 3: payload stage5<br/>0x43000 B · memory-only"]

    P --> E["Egg decryption<br/>2³² joint search / masks from constants"]
    P --> R["Marker region chain"]
    P --> C["Strings · C2 decoding"]

    R --> R1["Find marker base 0xfee8405a"]
    R1 --> R2["Primary key ctx+0x374<br/>BlobRunner + x32dbg dynamic extraction"]
    R2 --> R3["Automatic extraction of secondary keys<br/>ropen.py"]
    R3 --> R4["Regions ①·②·A–H decrypted"]
    R4 --> E2["Eggs inside regions (double protection)"]
    E --> E2

    C --> C1["175 strings"]
    C --> C2["64 C2 paths"]
    E2 --> D["5-stage domain scheme recovered"]
    C2 --> D
    D --> D1["Shared-key seed 0x80127ef0 → 64 decoy domains"]
    R4 --> RC["Real C2 string + two table keys<br/>(region A → region H)"]
    RC --> RC2["www[.]jts6831897[.]casa"]
```

## 5. First-Stage Unpacking and Anti-Analysis

Using x32dbg + ScyllaHide, the self-hollowing sequence (`VirtualAllocEx` → `WriteProcessMemory` → `SetThreadContext` → `ResumeThread`) was traced, and pe-sieve was used to dump the child process image (`400000.exe`). The dump has no imports, no plaintext strings, a command-number dispatcher `sub_4010A0`, and starts with `MZER` + `call $+5; pop eax` - a reflective loader.

| Dynamic attempt | Result |
|---|---|
| Frida | Exits right after spawn. All anti-debugging APIs were hooked, but none of the common debugger checks are used → detection that API hooking does not catch |
| DbgChild | Parent directly controls the child's thread (non-standard hollowing) → auto-attach fails |
| Run without debugger + INetSim | Loader crashes with `0xC0000005` (dynamically allocated memory), no C2 traffic |
| Triage sandbox | Config extraction failed, no C2 observed |

Entropy analysis showed ~96% of `400000.exe` is an entropy-8.00 blob → the first dump is not the payload but an **intermediate loader carrying the encrypted payload** → switched to static decryption.

## 6. Static Decryption of Layers 2 and 3

The structure follows prior research; every key and constant was recovered independently from this build.

| Item | Value | Evidence |
|---|---|---|
| String key | 20 B table ^ `0x274FAF88` | Known plaintext `NtAllocateVirtualMemory`, verified by decrypting `ntdll.dll` |
| Key A | String key ^ `0xC65785CC` | IDA xref (written exactly twice to the constant slot) |
| Payload | File offset `0x2bb1`, length `0x43000` | RC4 length argument `43000h` |
| Blocks | `0x6B33` × 10 | Estimated by autocorrelation → confirmed by `imul edx, 6B33h` |
| Key B | Second 20 B table ^ `0x0BFB13D8` | Traced the `rep movsd` copy path |
| Entry point | Payload + `0x2E120` | `add edx, 2E120h; call eax` |

The reconstructed entry point `55 8B EC 83 EC 64 E8 …` matches the prior research's stage 5 entry instruction by instruction; 734 function prologues found.

## 7. Breaking Payload Protections: Strings · Eggs · Marker Regions

### 7-1. How each layer was broken

| Layer | Protection | Method | Scripts |
|---|---|---|---|
| Strings | `0x8750` (175 calls); key = `0x1220` table (dword ^ `0xF0201238`, byte ^ `0x4C`) ^ caller `bl`; delta → RC4 → delta | Re-implemented key table and cipher | `3_domain/dom_dec3.py` |
| Eggs | Encrypted function bodies, 6 B start/end markers, key = `0x1150` table ^ runtime mask | ① Build target keystreams from 6 B windows in each wrapper frame and test **all eggs in one 2³² search** (OpenMP) ② **Derive masks statically** from constant combinations (single + pairwise XOR) in wrapper/caller functions | `1_egg/` |
| Marker regions | Start/end marker = base `0xfee8405a` ^ constant; data = delta → RC4 → delta | **Found the marker base** via XOR of nearby code-constant pairs + entropy jumps → each opener calls `0x12ea0` twice: **primary key `ctx+0x374` → secondary fixed key** | `2_region/mk3.py`, `ropen.py` |
| Primary key | Generated at runtime; the writing code was not found statically | **Ran only the payload with BlobRunner from entry `0x2c7ff`** (bypassing layer 1/2 anti-debugging) → dumped `[esi+0x374]` in x32dbg at `base+0x13850` → verified by static decryption | - |
| Secondary keys | 5 dwords ^ constant embedded in each opener | **Automatic opener parsing**: find `call 0x12ea0` by byte pattern, re-disassemble from an aligned start, extract key / XOR constant / markers | `2_region/ropen.py` |
| Eggs inside regions | Function bodies are eggs again after the region is decrypted | Re-run the egg search on the region-decrypted image | `1_egg/` |

### 7-2. Eggs and the C2 decoder

- Egg decryptor `0x1660` (wrappers `0x18e0`/`0x1900`). Wrapper pattern: open egg → run the real function → re-lock with `0x26bd0`
- The C2 decoder `0x1b00` is wrapped by `0x28050`, whose mask half is a runtime argument → a C (OpenMP) 2³² brute force found the unique mask `0xE0A5F73A` in about 55 minutes
- A joint searcher that tests **53 eggs at once** plus the **constant-combination method** then unlocked dozens more functions (Base64 encoder/decoder, C2 request handler, credential formatting, anti-analysis checks, …)

### 7-3. Marker region chain

| Region | Location | Role |
|---|---|---|
| ② | `0x1302f` | Start of the chain; opens A, B, C, G |
| ① | `0xae6f` | Junk decoy function (pointless loops, opaque predicates, fake pointers) |
| A | `0x479f` | Builds the domain key `ctx+0x3F20` |
| B | `0xeb4f` | - |
| C | `0x1633f` | Opens D, E, F, H |
| D | `0x452f` | One key byte filled from a register to defeat automated extraction |
| E | `0x5bbf` | Final domain decoding stage |
| F | `0x630f` | - |
| G | `0x23faf` | - |
| H | `0x6caf` | Builds the shared key `ctx+0x3F3B` + final domain decoding stage |

### 7-4. Behavior observed in the payload

| Category | Details |
|---|---|
| Injection targets | `SyncHost.exe`, `dialer.exe`, `getmac.exe`, `regini.exe`, `typeperf.exe`, `wusa.exe`, `sdiagnhost.exe`, `extrac32.exe`, `rekeywiz.exe`, `netbtugc.exe`, `systeminfo.exe` (differs from the prior-research build → build identifier) |
| Credential theft | Outlook profiles, Mozilla `\logins.json`, `\Foxmail`, browser DBs (`sqlite3.dll`, `nss3.dll`), Windows credentials (`vaultcli.dll`) |
| Anti-analysis checks | Execution path / modules (`0x13e60`), computer name (`0x14260`), `USERNAME` hash (`0x14330`), loaded DLL hashes (`0x14500`, `0x149b0`) → flag `0x2b97a2` on detection |
| Other | Module addresses hidden by XOR with the image base, hash-based API resolution (likely via a separate ntdll copy), self-location by scanning back for a signature at the image start |

## 8. C2 Communication

- Transport: HTTP over raw sockets (`ws2_32.dll`) + WinINet, `POST`/`GET`
- Headers: `Host`, `Connection: close`, `Content-Type: application/x-www-form-urlencoded`, `Origin: http://`, `Referer: http://`, … → stolen data is sent as a form POST
- URL: `http://<domain>/<4-char path>/`; decoder `0x1b00(ctx, out, n, mode)` - mode `0xde` = path, otherwise = domain

**All 64 paths (recovered)**
`/3bi3/ /53bx/ /11k6/ /2s7s/ /t5jq/ /jarc/ /h3kv/ /s62i/ /56cp/ /j0ka/ /bfx1/ /zmb6/ /2oft/ /79lv/ /n9q0/ /d56e/ /qudc/ /wo2n/ /wiow/ /rftk/ /rc57/ /3l0u/ /ta18/ /vt05/ /hzd5/ /t966/ /cdjq/ /yjzx/ /bi55/ /zj49/ /3gsy/ /24ga/ /bc2c/ /nuka/ /51oh/ /c7t8/ /7l6n/ /9eyr/ /0lg5/ /zvv9/ /srwn/ /tyyk/ /c3r6/ /rm4d/ /k7om/ /o1qe/ /7tic/ /xpst/ /n7h9/ /13uh/ /wsu6/ /8r6i/ /vwl4/ /ybip/ /npyq/ /rxy5/ /36m6/ /2flf/ /ak6l/ /bzyi/ /ebno/ /4h4x/ /99ed/ /yzgv/`

Slot 41 `/srwn/` matches the prior-research build's decoy `sednin.top` in both path and length (10) → the builds likely share part of their decoy list.

**5-stage domain decryption**

```mermaid
flowchart LR
    A["Slot n<br/>24 B constant"] -->|"key: T1220 ^ 0x4c ^ slot byte"| B["Base64 text"]
    B -->|"Base64 decode"| C["Ciphertext"]
    C -->|"key: ctx+0x3F20 ^ n<br/>(0x13b0 table ^ 0xfa)"| D["0x1b00 output<br/>(Base64)"]
    D -->|"Base64 decode"| E["Ciphertext"]
    E -->|"key: ctx+0x3F3B<br/>(table ^ runtime seed)"| F["Domain"]
```

**64 domains (recovered)** - shared-key seed `0x80127ef0`, verified by slot 41 = `sednin.top`. The 57 remaining after removing 7 legitimate sites, with classification (look-alike / high suspicion / likely decoy): [`ioc/IOC.md`](ioc/IOC.md) §7

⚠️ These 64 are XLoader's **decoy list** and include **legitimate sites** such as `avianca.com`, `hola.com`, `tecmint.com` and `whatismyipaddress.com`. Do not block on domain alone; detect `domain + /4-char path/ + POST form-urlencoded` together.

**Real C2**

```mermaid
flowchart LR
    S["0x87e0 string<br/>lWJMOnvRTkf2FZmqLRIm0f038A=="] -->|"Base64 decode (19 B)"| A["Ciphertext"]
    A -->|"Region A key<br/>0x1350 table ^ 0x95 ^ 0xd5489348 ^ 0x21"| B["Intermediate"]
    B -->|"Region H key<br/>0x12f0 table ^ 0x86"| C["www[.]jts6831897[.]casa"]
```

- Region H substitutes this value for the decoy when the slot number equals 6 → actual request likely `hxxp://www[.]jts6831897[.]casa/jarc/`
- Not present in public threat intel (ThreatFox, URLhaus, VirusTotal) or the prior research as of 2026-11-27. The prior-research build's real C2 was `www.minha.cc`
- WHOIS: registered 2026-07-06 (3 months before the sample was first seen), updated 2026-09-04, Dynadot privacy service, name servers `dnsip.com`
- ⚠️ Result of static decryption; live traffic was not observed
- **Reported to ThreatFox** (2026-11-26 21:09 UTC): domain and URL, `botnet_cc` / `win.formbook` / confidence 75 - pending review

## 9. IOCs · YARA · Cross-Validation

- Full IOCs: [`ioc/IOC.md`](ioc/IOC.md) - hashes, distribution name, disguise app/GUID, packing structure, hollowing, injection targets, theft paths, C2 structure/paths, code constants (imphash excluded: it is a generic .NET value)
- YARA: [`yara/c2idang_formbook.yar`](yara/c2idang_formbook.yar)

| Rule | Target | Basis | Positives | False positives |
|---|---|---|---|---|
| A1 SemaphoreLine_Loader | Disk | ≥3 of disguise-app strings, GUID, … | 3/3 | 0 |
| A2 DotNet_Bitmap_Pixel_Loader | Disk | .NET EXE + Bitmap pixels + reflection APIs | 3/3 | 0 (4 MS framework DLLs before the fix → EXE-only condition added) |
| B1 Stage4_BuildConstants | Memory dump | Key constants, `6B33h`, `43000h`, `+2E120h` | 1/1 | 0 |
| B2 Stage4_Structure | Memory dump | Executable code inside the MZ header + XOR stub | 1/1 | 0 |
| C1 Stage5_BuildKeys | Memory | String/egg key constants, cipher parameters | 9/9 | 0 |
| C2 Stage5_Egg_Structure | Memory | Egg NOP patch, 5-dword key table pattern | 9/9 | 0 |

Negative set: 417,188 clean REMnux files + 1,014 clean Windows .NET files = **418,202**. Two of the three disk positives are same-campaign samples that were not used to write the rules.

## 10. Comparison with Prior Research

Prior research: Weirdlogic, *xloader-static* - https://github.com/Weirdlogic/xloader-static (sample from 2026-10-12, same reporter, same ship-themed lure)

| Item | Prior-research build | This build (recovered independently) |
|---|---|---|
| Layer-2 junk stub | 68 B, XOR 7 | 72 B, XOR `0xD5` |
| Layer-2 string key | - | Table ^ `0x274FAF88` |
| Marker base | 24 known markers | None match → **`0xfee8405a` found independently** |
| Domain-key XOR byte | `0xe7` | `0xfa` |
| Shared-key seed | `0x99db1354` | `0x80127ef0` (2³² brute force) |
| Real C2 | `www.minha.cc/36vc/` | **`www[.]jts6831897[.]casa`** |
| Injection targets | - | 11 processes, different list |

- Taken from prior research: the 5-stage chain and the **structure** of eggs, marker regions and domain keys
- Done independently: every key and constant, the marker-base search, joint egg search and static mask derivation, automatic opener parsing (`ropen.py`), primary-key extraction by partial execution, the 64 paths and the domain scheme, YARA and cross-validation

## 11. Reproduction · Repository Layout

```
c2-idang/
├── README.md / README.ko.md                  # English / Korean
├── docs/domain_recovery_log.md / .ko.md     # full hypothesis → result → next-hypothesis log
├── docs/dynamic_key_extraction.md / .ko.md  # dynamic primary-key extraction with BlobRunner + x32dbg
├── ioc/IOC.md / IOC.ko.md
├── yara/c2idang_formbook.yar
└── scripts/
    ├── 1_egg/      egg_prep_all.py · sweep_all.c · egg_try_all.py · egg_apply_all.py
    ├── 2_region/   mk3.py · kt.py · rtest.py · rtest3.py · rapply.py · ropen.py
    ├── 3_domain/   dom_dec.py · dom_dec3.py · kp.py · seed_prep.py · seed.c · dom_final.py · show_paths.py
    ├── 4_realc2/   realc2.py · rc2.py · rc3.py
    └── util/       cx.py · xref8.py · disf8.py · upchain.py
```

```bash
# 1) Eggs (the payload dump is not included in this repository)
python3 scripts/1_egg/egg_prep_all.py s7.bin
gcc -O2 -fopenmp -o sweep_all scripts/1_egg/sweep_all.c && ./sweep_all > sweep_all.txt
python3 scripts/1_egg/egg_apply_all.py

# 2) Marker regions, automatically
python3 scripts/2_region/ropen.py s11.bin s12.bin

# 3) Domains
python3 scripts/3_domain/dom_dec3.py           # stages 1–3
python3 scripts/3_domain/seed_prep.py && gcc -O2 -fopenmp -o seed scripts/3_domain/seed.c && ./seed
python3 scripts/3_domain/dom_final.py <seed>

# 4) Real C2
python3 scripts/4_realc2/realc2.py   # decrypt non-slot string candidates
python3 scripts/4_realc2/rc3.py      # two-stage decrypt: region A key -> region H key
```

## 12. Limitations

- The code that writes the primary region key `ctx+0x374` was not found statically → extracted dynamically, then verified statically
- Live C2 traffic was never observed (every execution environment crashed before networking)
- The real C2 is confirmed only by static decryption + WHOIS; live traffic was not observed
- Structural rules B2/C2 are untested on other builds, A2 is untested on other families, and false-positive rates on third-party .NET apps on ordinary user PCs were not measured
- The egg inside region D, the region with marker `^0x0f0fc41f`, and the third region (`0x266f0`) remain encrypted
