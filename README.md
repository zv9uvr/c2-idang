# C2 IDAng - Unpacking a Real XLoader (FormBook) 8.x Sample, Breaking Its Protection Layers, and Recovering C2

> Reference sample SHA256 `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` (MalwareBazaar, 2026-10-01)
> Author: Kim Nayeon · **English** | [한국어](README.ko.md)

⚠️ **This repository contains no malware samples, memory dumps, or reconstructed payloads.** Only hashes are listed. The scripts are for reproducing the analysis and must only be used in an isolated lab environment. See [Safe Use · License](#15-safe-use--license).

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
10. [MITRE ATT&CK Mapping](#10-mitre-attck-mapping)
11. [Timeline](#11-timeline)
12. [Comparison with Prior Research](#12-comparison-with-prior-research)
13. [Reproduction · Repository Layout](#13-reproduction--repository-layout)
14. [Limitations](#14-limitations)
15. [Safe Use · License](#15-safe-use--license)

---

## 1. At a Glance

| Item | Result |
|---|---|
| Packing | 3 layers: .NET loader (Bitmap pixels → assembly) → native loader (0 imports) → double-RC4 payload, `0x43000` B |
| Payload protection | String encryption (175) · **eggs** (encrypted function bodies) · a chain of 10 **marker regions** · eggs nested inside regions · junk decoy function |
| Anti-analysis | Immediate exit under Frida, non-standard process hollowing (auto-attach fails), crash even without a debugger, checks on execution path / computer name / user name / loaded DLLs, hash-based API resolution |
| C2 | `http://<domain>/<4-char path>/` · 64 slots · POST `application/x-www-form-urlencoded` · **all 64 paths recovered** |
| Real C2 (assessed) | `www[.]jts6831897[.]casa` - **high-confidence assessment based on static decryption; not observed in live traffic.** Evidence in [§8](#8-c2-communication) |
| Decoy domains | Full 5-stage scheme recovered · **all 64 decrypted statically** (shared-key seed `0x80127ef0`) |
| Detection | 6 YARA rules · disk rules 3/3 samples (2 not used for rule writing) · 0 hits on 418,202 clean files. Per-rule counts in [§9](#9-iocs--yara--cross-validation) |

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

**Real C2 - high-confidence assessment (static decryption only)**

```mermaid
flowchart LR
    S["0x87e0 string<br/>lWJMOnvRTkf2FZmqLRIm0f038A=="] -->|"Base64 decode (19 B)"| A["Ciphertext"]
    A -->|"Region A key<br/>0x1350 table ^ 0x95 ^ 0xd5489348 ^ 0x21"| B["Intermediate"]
    B -->|"Region H key<br/>0x12f0 table ^ 0x86"| C["www[.]jts6831897[.]casa"]
```

Assessment: `www[.]jts6831897[.]casa` is **assessed with high confidence (ThreatFox confidence 75)** to be this build's real C2. It was **not observed in live traffic** and no server response was seen.

| # | Evidence | Type |
|---|---|---|
| 1 | **Slot-6 substitution logic**: region H sets `ctx+0x24f4 = 6` (`0x6d2d`), and at `0x70f1` uses this decrypted string instead of the decoy when the slot number equals `ctx+0x24f4` → request URL likely `hxxp://www[.]jts6831897[.]casa/jarc/` (slot 6 path) | Code (static) |
| 2 | **Decryption result**: two keys from two different regions (A then H) yield a clean 19-byte hostname that matches the length argument `0x13`; the reverse order or either key alone yields binary | Code (static) |
| 3 | **Registration date**: created 2026-07-06, about 3 months before the sample was first seen (2026-10-01); updated 2026-09-04, just before the campaign; 1-year registration | WHOIS (ICANN lookup, 2026-11-27) |
| 4 | **Live infrastructure**: at ThreatFox publication the domain resolved to hosting in AS134548 (DXTL-HK, Hong Kong) | ThreatFox enrichment |
| 5 | **WHOIS privacy**: registrant, admin and tech contacts all hidden behind Dynadot Privacy Service; random-looking name on a low-cost TLD | WHOIS |
| 6 | **Same mechanism in another build**: the prior-research build hides its real C2 (`www.minha.cc/36vc/`) the same way (separate string + two table keys) | Prior research |

Not established: live C2 traffic, server behavior, attribution.

**Public-intel status** (single reference point used throughout this repository): no record in ThreatFox, URLhaus, VirusTotal or web search when checked on 2026-11-26 ~20:10 UTC, before my report. I reported the domain and URL to ThreatFox on 2026-11-26 21:09 UTC (`botnet_cc`, `win.formbook`, confidence 75); after review it was **published on ThreatFox 2026-11-27 06:52 UTC as [IOC 2054533](https://threatfox.abuse.ch/ioc/2054533/) (domain) and [IOC 2054534](https://threatfox.abuse.ch/ioc/2054534/) (URL)**. ThreatFox enrichment shows the domain resolving to hosting in **AS134548 (DXTL-HK, Hong Kong)**. The prior-research build's real C2 was `www.minha.cc`.

## 9. IOCs · YARA · Cross-Validation

- Full IOCs: [`ioc/IOC.md`](ioc/IOC.md) - hashes, distribution name, disguise app/GUID, packing structure, hollowing, injection targets, theft paths, C2 structure/paths, code constants (imphash excluded: it is a generic .NET value)
- YARA: [`yara/c2idang_formbook.yar`](yara/c2idang_formbook.yar)

**Per-rule results** (file-level hits; `yara -r`)

| Rule | Target | Positive set | Detected / samples | Clean set 1: REMnux | Clean set 2: Windows .NET |
|---|---|---|---|---|---|
| A1 SemaphoreLine_Loader | Disk | Campaign samples (1 reference + 2 not used for writing) | **3 / 3** | 0 / 417,188 | 0 / 1,014 |
| A2 DotNet_Bitmap_Pixel_Loader | Disk | Same 3 campaign samples | **3 / 3** | 0 / 417,188 | 0 / 1,014 (4 / 1,014 before the EXE-only fix) |
| B1 Stage4_BuildConstants | Memory dump | Layer-2 loader dump `400000.exe` | **1 / 1** | 0 / 417,188 | 0 / 1,014 |
| B2 Stage4_Structure | Memory dump | Same dump | **1 / 1** | 0 / 417,188 | 0 / 1,014 |
| C1 Stage5_BuildKeys | Memory | `stage5.bin` + 8 egg-decryption intermediates of the same build | **9 / 9** | 0 / 417,188 | 0 / 1,014 |
| C2 Stage5_Egg_Structure | Memory | Same 9 images | **9 / 9** | 0 / 417,188 | 0 / 1,014 |

**Where the sets come from**

| Set | Source | Size |
|---|---|---|
| Disk positives | MalwareBazaar: reference sample `786169a7…c87a` + two same-campaign samples `3bb89c9e…c16c` and `4cbe6995…61f3` (shared disguise app, GUID and pixel-loader APIs; **not used to write the rules**) | 3 |
| Memory positives | Produced in this analysis from the reference sample: pe-sieve dump of the child process, reconstructed payload and its intermediates | 1 + 9 |
| Clean set 1 | Every file on the REMnux analysis VM (VM2) except the analysis working folders; includes about 6,900 PE files | 417,188 |
| Clean set 2 | Clean FLARE-VM snapshot taken before any sample was introduced: `C:\Windows\Microsoft.NET\assembly` + `C:\Windows\Microsoft.NET\Framework\v4.0.30319` | 1,014 |

Caveats: memory positives all come from **one build**, so B/C results show the rules match this build, not that they generalize. Neither clean set represents a typical user PC with third-party .NET applications.

## 10. MITRE ATT&CK Mapping

Evidence: **Observed** = seen while executing the sample · **Static** = found in decrypted code or strings, not executed · **Inferred** = from the lure or distribution context only.

| Tactic | Technique | Evidence | Basis |
|---|---|---|---|
| Initial Access | T1566.001 Phishing: Spearphishing Attachment | Inferred | Shipping-themed lure `mv TOI CHALLENGER SHIP INFORMATION.com.exe` |
| Execution | T1204.002 User Execution: Malicious File | Inferred | Requires the victim to open the lure |
| Execution | T1106 Native API | Static | Direct ntdll calls resolved by hash |
| Persistence | T1547.001 Registry Run Keys / Startup Folder | Static (strings only) | `\CurrentVersion\Run` path strings; not confirmed by execution |
| Defense Evasion | T1036.007 Masquerading: Double File Extension | Observed | `.com.exe` |
| Defense Evasion | T1027.002 Software Packing | Observed + Static | .NET Reactor, 3-layer crypter, double RC4 |
| Defense Evasion | T1027.003 Steganography | Static | Next stage rebuilt from Bitmap pixels |
| Defense Evasion | T1027.007 Dynamic API Resolution | Static | Hash-based API resolution, 0 imports |
| Defense Evasion | T1027.009 Embedded Payloads | Static | Encrypted payload inside the layer-2 loader |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information | Static | String decryption, eggs, marker regions |
| Defense Evasion | T1620 Reflective Code Loading | Observed + Static | Assembly loaded in memory; reflective native loader (`MZER` + `call $+5`) |
| Defense Evasion | T1055.012 Process Injection: Process Hollowing | Observed | `VirtualAllocEx` → `WriteProcessMemory` → `SetThreadContext` → `ResumeThread` |
| Defense Evasion | T1497.001 Virtualization/Sandbox Evasion: System Checks | Static | Computer name, `USERNAME` hash, loaded-DLL hash checks |
| Defense Evasion | T1622 Debugger Evasion | Observed (indirect) | Self-terminates under Frida instrumentation; needed ScyllaHide under x32dbg. The exact check was not identified |
| Discovery | T1082 System Information Discovery | Static | Computer name and user name collected for checks |
| Credential Access | T1555.003 Credentials from Web Browsers | Static (strings only) | `\logins.json`, `nss3.dll`, `sqlite3.dll` |
| Credential Access | T1555.004 Windows Credential Manager | Static (strings only) | `vaultcli.dll` |
| Credential Access | T1552.002 Credentials in Registry | Static (strings only) | Outlook profile registry paths |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols | Static | HTTP POST/GET over raw sockets and WinINet |
| Command and Control | T1132.001 Data Encoding: Standard Encoding | Static | Base64 encoder/decoder used in the C2 path |
| Exfiltration | T1041 Exfiltration Over C2 Channel | Static | Stolen data sent as `application/x-www-form-urlencoded` POST |

Decoy C2 list (64 entries mixing real C2 with legitimate sites) has no exact ATT&CK technique; it is described in §8.

## 11. Timeline

All times UTC (KST = UTC+9).

| Date (UTC) | Event | Source |
|---|---|---|
| 2026-07-06 13:19 | Real C2 domain registered (Dynadot, privacy service) | WHOIS |
| 2026-09-04 13:19 | Domain record updated | WHOIS |
| 2026-10-01 | Reference sample first seen | MalwareBazaar |
| 2026-10-02 | Analysis started: sample acquired, hash verified, first unpacking | This project |
| 2026-10-12 | Prior-research sample (`0404070c…`, same reporter and lure theme) first seen | Weirdlogic/xloader-static |
| 2026-11-04 | Payload (`stage5.bin`) reconstructed statically | This project |
| 2026-11-23 | Eggs and C2 decoder opened, 64 paths recovered, YARA rules and cross-validation | This project |
| 2026-11-26 17:58 | Primary region key extracted by partial execution | This project |
| 2026-11-26 19:44 | Shared-key seed found → 64 decoy domains | This project |
| 2026-11-26 ~20:00 | Real C2 decrypted | This project |
| 2026-11-26 ~20:10 | Public-intel check: no record in ThreatFox, URLhaus, VirusTotal or web search | This project |
| 2026-11-26 21:09 / 21:11 | Domain and URL reported to ThreatFox | ThreatFox |
| 2026-11-26 ~21:40 | This repository published | GitHub |
| 2026-11-26 ~21:50 | Abuse report filed with the registrar (Dynadot) | Dynadot |
| 2026-11-27 06:52 | ThreatFox entries published after review (IOC 2054533, 2054534; AS134548, HK) | ThreatFox |

## 12. Comparison with Prior Research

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

## 13. Reproduction · Repository Layout

Step-by-step instructions, requirements, input hashes and the exact script order are in **[REPRODUCE.md](REPRODUCE.md)**.

```
c2-idang/
├── README.md / README.ko.md                  # English / Korean
├── REPRODUCE.md / REPRODUCE.ko.md            # how to reproduce, step by step
├── requirements.txt                          # Python dependencies
├── LICENSE                                   # MIT + safe-use notice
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

## 14. Limitations

- The code that writes the primary region key `ctx+0x374` was not found statically → extracted dynamically, then verified statically
- Live C2 traffic was never observed (every execution environment crashed before networking)
- The real C2 is a high-confidence assessment from static decryption + WHOIS only; no live traffic or server response was observed
- Scripts are research-grade: fixed file names, one flat working directory, and some steps chain into each other with `exec` (see REPRODUCE.md)
- Scripts for the earliest steps (layer-2 decryption, first egg round) are not yet included; their keys and constants are documented in §6-7
- Structural rules B2/C2 are untested on other builds, A2 is untested on other families, and false-positive rates on third-party .NET apps on ordinary user PCs were not measured
- The egg inside region D, the region with marker `^0x0f0fc41f`, and the third region (`0x266f0`) remain encrypted

## 15. Safe Use · License

- **No live samples here.** Get the sample from MalwareBazaar by its SHA256 only if you have a legitimate reason and an isolated lab.
- Run the sample, dumps and scripts only inside an isolated VM with no internet access and with snapshots. Never run them on a host or production machine.
- **Do not connect to, scan or attack the C2 or any decoy domain.** IOCs are written defanged (`[.]`, `hxxp`); keep them defanged when you share them.
- Some decoy domains are legitimate websites. Do not block domains from the decoy list on their own.
- These scripts only decrypt and analyze; they contain no infection, propagation or C2 server code.
- Code and documentation are released under the [MIT License](LICENSE). The author is not responsible for misuse.
