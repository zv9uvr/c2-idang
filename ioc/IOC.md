# IOCs - FormBook/XLoader (C2 IDAng)

**English** | [한국어](IOC.ko.md)

> Reference sample: `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` (first seen 2026-10-01)
> Source labels: **Direct** = confirmed by my own analysis, **Sandbox** = public results (MalwareBazaar/Triage, etc.), **Strings** = based on decrypted stage 5 strings (not confirmed by execution)

## 1. Files

| Item | Value | Source |
|---|---|---|
| Original SHA256 | `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` | Direct (hash verified) |
| Original MD5 | `1dffdcc1f6a5cf3e7dfe90493cacf741` | Sandbox |
| Original SHA1 | `b6c1e9f485ef7a3a2caea2f4f94f7b6db1af6d8a` | Sandbox |
| Distribution name | `mv TOI CHALLENGER SHIP INFORMATION.com.exe` (double extension; lure aimed at the shipping industry using a real cargo vessel's name) | Sandbox |
| File type | PE32 .NET, 854,016 bytes | Direct + Sandbox |
| Reconstructed payload (stage 5) SHA256 | `ca7ad313d0f4cff457c9d1ea766b61c765e694028e22085da6a3c79ac3e55862` (0x43000 bytes, memory-only, never written to disk) | Direct |
| Real C2 (assessed) | `www[.]jts6831897[.]casa` (swapped into slot 6 at runtime → likely `hxxp://www[.]jts6831897[.]casa/jarc/`) - **high-confidence assessment from static decryption; not observed in live traffic.** Public-intel status: no record in ThreatFox, URLhaus, VirusTotal or web search when checked on 2026-11-26 ~20:10 UTC (before my report); reported to ThreatFox 2026-11-26 21:09 UTC, published on ThreatFox 2026-11-27 06:52 UTC as [IOC 2054533](https://threatfox.abuse.ch/ioc/2054533/) (domain) and [IOC 2054534](https://threatfox.abuse.ch/ioc/2054534/) (URL); resolved to AS134548 (DXTL-HK, HK) at publication | Direct (static) |
| Decoy domains | **All 64 decrypted** (shared-key seed `0x80127ef0`) - 57 listed in §7 after removing 7 legitimate sites | Direct |

## 2. Packing and Loaders

| Item | Details | Source |
|---|---|---|
| Layer 1 | .NET loader protected with .NET Reactor + SmartAssembly; loads an assembly from bitmap pixels (YARA `HUNT_NET_Loader_ImagePixel_To_AssemblyLoad`) | Sandbox (UnpacMe, YARA) + Direct (DIE) |
| Layer 2 | Native loader (0 imports, single `.text`, mapped at 0x400000), command-number dispatcher | Direct (IDA) |
| Layer 3 | Payload encrypted with double RC4 (0x43000), blocks of 0x6B33 × 10 | Direct |
| Payload protection | 175 encrypted strings (delta + RC4), function egg encryption, 10 marker regions (base `0xfee8405a`), eggs nested inside regions, junk decoy function | Direct |

## 3. Behavior

| Item | Details | Source |
|---|---|---|
| Process hollowing | Spawns itself as a child → `VirtualAllocEx` → `WriteProcessMemory` → `SetThreadContext` → `ResumeThread` | Direct (x32dbg) + Sandbox (Triage) |
| Injection targets | `SyncHost.exe`, `dialer.exe`, `getmac.exe`, `regini.exe`, `typeperf.exe`, `wusa.exe`, `sdiagnhost.exe`, `extrac32.exe`, `rekeywiz.exe`, `netbtugc.exe`, `systeminfo.exe` | Strings |
| Credential theft | Outlook profiles (`Office\15.0\Outlook\Profiles\Outlook\`, `Windows Messaging Subsystem\Profiles\Outlook\`), Mozilla (`\logins.json`), Foxmail (`\Foxmail`), browser DBs (`sqlite3.dll`, `winsqlite3.dll`, `nss3.dll`), Windows credentials (`vaultcli.dll`) | Strings |
| Registry | `\SOFTWARE\Microsoft\Windows\CurrentVersion` + `\Run`, `\Policies\Explorer` path strings (likely autorun persistence) | Strings |
| Anti-analysis | Exits immediately when Frida attaches; loader crashes (0xC0000005) even without a debugger; checks execution path, computer name, `USERNAME`, and hashes of loaded DLLs (flag `0x2b97a2` on detection); hash-based API resolution | Direct |
| Network | No C2 traffic observed in the isolated VM or Triage (crashes before networking). Protocol format in §5 | Direct + Sandbox |

## 4. Code Signature Candidates (for YARA)

| Target | Pattern | Source |
|---|---|---|
| Layer-2 loader PE header | Executable code inside the MZ header `E8 00 00 00 00 58 83 E8 09 8B C8 83 C0 3C` (file offset 0x4) | Direct |
| Layer-2 loader key constants | `0x274FAF88`, `0xC65785CC`, `0x0BFB13D8` (build-specific) | Direct |
| Layer-2 loader structure | `imul edx, 6B33h`, payload length `43000h`, entry offset `2E120h` | Direct |
| Layer-2 loader dummy code | 72-byte stub XORed with 0xD5 (`sub_401000`) | Direct |
| Payload key tables | String key `0xF0201238` (+ byte `0x4C`), egg key base `0x9C39D638` | Direct |
| Payload marker regions | Marker base `0xfee8405a` (`add reg, 0FEE8405Ah; xor reg, C`) | Direct |

## 5. C2 Protocol Structure

| Item | Details | Source |
|---|---|---|
| Transport | (1) HTTP over raw sockets (`ws2_32.dll`), (2) WinINet (`HttpOpenRequestA`, `HttpSendRequestA`) | Strings |
| Requests | `POST`/`GET`, headers `Host`, `Connection: close`, `Content-Length`, `Cache-Control`, `Origin: http://`, `Content-Type: application/x-www-form-urlencoded`, `Accept`, `Referer: http://`, `Accept-Encoding`, `User-Agent` | Strings |
| URL format | `http://<domain>/<4-char path>/` - domain and path are generated back-to-back with the same slot number n (regions E and H) | Direct |
| C2 list | 64 slots. Domain = slot constant → (T1220 ^ slot byte) → Base64 → (ctx+0x3F20 ^ n) → Base64 → (shared key = table ^ seed `0x80127ef0`) | Direct |
| Decoys | The 64 entries are XLoader's **decoy list** - legitimate sites are mixed in | Direct |
| Real C2 | String `lWJMOnvRTkf2FZmqLRIm0f038A==` (`0x87e0`) → Base64 decode → region A key (`0x1350` table ^ `0x95` ^ dword `0xd5489348` ^ `0x21`) → region H key (`0x12f0` table ^ `0x86`) = `www[.]jts6831897[.]casa`. Region H uses it instead of the decoy when the slot number == `ctx+0x24f4` (6) | Direct |

## 6. Real C2 Infrastructure (WHOIS, ICANN lookup on 2026-11-27)

| Field | Value |
|---|---|
| Domain | `www[.]jts6831897[.]casa` |
| Created | **2026-07-06 13:19:12 UTC** (about 3 months before the sample was first seen on 2026-10-01) |
| Updated | 2026-09-04 13:19:16 UTC (right before the campaign) |
| Expires | 2027-07-06 (1-year registration) |
| Registrar | DYNADOT LLC (IANA 472), abuse: `abuse@dynadot.com` |
| Registrant | Dynadot Privacy Service (identity hidden) |
| Name servers | `ns1.dnsip.com`, `ns2.dnsip.com` |
| Status | clientTransferProhibited, DNSSEC unsigned |
| Assessment | **High-confidence assessment, not confirmed by traffic** (ThreatFox confidence 75). Evidence: (1) slot-6 substitution logic in region H (`0x6d2d`, `0x70f1`); (2) two keys from two regions decrypt to a clean 19-byte hostname; (3) registered 2026-07-06, about 3 months before the sample was first seen; (4) WHOIS privacy service, random-looking name, cheap TLD. Not established: live traffic, server behavior, attribution |
| Public-intel status | No record in ThreatFox, URLhaus, VirusTotal or web search when checked on 2026-11-26 ~20:10 UTC (before my report); reported to ThreatFox 2026-11-26 21:09 UTC, published on ThreatFox 2026-11-27 06:52 UTC as [IOC 2054533](https://threatfox.abuse.ch/ioc/2054533/) (domain) and [IOC 2054534](https://threatfox.abuse.ch/ioc/2054534/) (URL); resolved to AS134548 (DXTL-HK, HK) at publication (domain and URL, `botnet_cc` / `win.formbook` / confidence 75) |

## 6-1. The 64 C2 URL Paths

`/3bi3/ /53bx/ /11k6/ /2s7s/ /t5jq/ /jarc/ /h3kv/ /s62i/ /56cp/ /j0ka/ /bfx1/ /zmb6/ /2oft/ /79lv/ /n9q0/ /d56e/ /qudc/ /wo2n/ /wiow/ /rftk/ /rc57/ /3l0u/ /ta18/ /vt05/ /hzd5/ /t966/ /cdjq/ /yjzx/ /bi55/ /zj49/ /3gsy/ /24ga/ /bc2c/ /nuka/ /51oh/ /c7t8/ /7l6n/ /9eyr/ /0lg5/ /zvv9/ /srwn/ /tyyk/ /c3r6/ /rm4d/ /k7om/ /o1qe/ /7tic/ /xpst/ /n7h9/ /13uh/ /wsu6/ /8r6i/ /vwl4/ /ybip/ /npyq/ /rxy5/ /36m6/ /2flf/ /ak6l/ /bzyi/ /ebno/ /4h4x/ /99ed/ /yzgv/`

- Hunt in proxy and web logs for a `/<4-char>/` path combined with an `application/x-www-form-urlencoded` POST

## 7. Decoy Domains (57, excluding 7 legitimate sites)

### 7-1. Classification
| Class | Criteria | IOC use |
|---|---|---|
| **Excluded** | Well-known legitimate site with exact spelling (checked that it is not a one-letter look-alike) | Do not use |
| **Look-alike suspected** | Imitates a real organization or brand name | Investigate first |
| **High suspicion** | Random strings/numbers, cheap TLDs (`.lat .xin .bid .vip .cc`, etc.), gambling | Detection/blocking candidate |
| **Likely decoy** | Looks like a real small business or personal site; owner not verified | **Do not block on domain alone**; detect together with path and POST |

### 7-2. Excluded Legitimate Sites (7)
| # | Domain | Reason |
|---|---|---|
| 20 | shabdkosh.com | English-Hindi online dictionary, exact spelling |
| 25 | nojima.co.jp | Nojima, Japanese electronics retail chain, exact spelling |
| 28 | avianca.com | Colombian airline, exact spelling |
| 36 | whatismyipaddress.com | IP lookup service, exact spelling |
| 55 | buenastareas.com | Spanish-language homework/essay site, exact spelling |
| 56 | hola.com | Spanish celebrity magazine ¡HOLA!, exact spelling |
| 60 | tecmint.com | Linux tech blog, exact spelling |

### 7-3. List
| # | Domain | Path | Class | Notes |
|---|---|---|---|---|
| 1 | fabiolinck.online | /3bi3/ | Likely decoy | Personal name + `.online` |
| 2 | powercards.online | /53bx/ | Likely decoy | |
| 3 | getinthemira.com | /11k6/ | Likely decoy | |
| 4 | xn--kraftnt-bxa.se | /2s7s/ | **Look-alike suspected** | Punycode = `kraftnät.se`. Name of Svenska kraftnät, Sweden's state grid operator, whose official domain is `svk.se` |
| 5 | optimistic.media | /t5jq/ | Likely decoy | |
| 6 | healthlingua.com | /jarc/ | Likely decoy | Replaced by the real C2 at runtime |
| 7 | lindsayanddante.info | /h3kv/ | Likely decoy | Personal names |
| 8 | rbavks.cc | /s62i/ | **High suspicion** | Random string + `.cc` |
| 9 | doitmarkets.pro | /56cp/ | Likely decoy | |
| 10 | assochriteac.co.za | /j0ka/ | Likely decoy | |
| 11 | vaultwiseafrica.store | /bfx1/ | Likely decoy | |
| 12 | codexabd.online | /zmb6/ | Likely decoy | |
| 13 | linkobalt.eu | /2oft/ | Likely decoy | |
| 14 | erikovo.ru | /79lv/ | Likely decoy | |
| 15 | roamago.com | /n9q0/ | Likely decoy | |
| 16 | cordevian.world | /d56e/ | Likely decoy | |
| 17 | graduacionmadrid.es | /qudc/ | Likely decoy | |
| 18 | 38624.org | /wo2n/ | **High suspicion** | Numeric domain |
| 19 | chloehartstudio.com | /wiow/ | Likely decoy | |
| 21 | commanda2a.com | /rc57/ | Likely decoy | |
| 22 | airborneflow.com | /3l0u/ | Likely decoy | |
| 23 | techmatecommunity.org | /ta18/ | Likely decoy | |
| 24 | polksheet.com | /vt05/ | Likely decoy | |
| 26 | djspranga.it | /t966/ | Likely decoy | |
| 27 | bankione.online | /cdjq/ | **Look-alike suspected** | Imitates a bank name + `.online` |
| 29 | drsimmunehealth.com | /bi55/ | Likely decoy | |
| 30 | douyinfx.cc | /zj49/ | **Look-alike suspected** | Name of the Chinese video app Douyin (抖音) + `.cc` |
| 31 | bagolone.it | /3gsy/ | Likely decoy | |
| 32 | flowerseekingbee.com | /24ga/ | Likely decoy | |
| 33 | d7rznctb3.lat | /bc2c/ | **High suspicion** | Random string + `.lat` |
| 34 | anonymedates.net | /nuka/ | Likely decoy | |
| 35 | aus28.com | /51oh/ | **High suspicion** | Short letters + digits |
| 37 | thetheatercompany.net | /7l6n/ | Likely decoy | |
| 38 | churchljc.org | /9eyr/ | Likely decoy | |
| 39 | pgttravel.my | /0lg5/ | Likely decoy | |
| 40 | familytrip.best | /zvv9/ | Likely decoy | `.best` |
| 41 | **sednin.top** | /srwn/ | **High suspicion** | Also appears with the same path in the prior-research build → shared across builds |
| 42 | shdv.bid | /tyyk/ | **High suspicion** | Random string + `.bid` |
| 43 | 489309.vip | /c3r6/ | **High suspicion** | Digits + `.vip` |
| 44 | supersloteasy.com | /rm4d/ | **High suspicion** | Gambling |
| 45 | foshanfurniture.asia | /k7om/ | Likely decoy | |
| 46 | rndiegk.xin | /o1qe/ | **High suspicion** | Random string + `.xin` |
| 47 | pmbikes.net | /7tic/ | Likely decoy | |
| 48 | creati.store | /xpst/ | Likely decoy | |
| 49 | kereszturicatering.hu | /n7h9/ | Likely decoy | |
| 50 | infyryx.com | /13uh/ | **High suspicion** | Random coined word |
| 51 | doggroomingcenter.top | /wsu6/ | Likely decoy | `.top` |
| 52 | bigpap.com | /8r6i/ | Likely decoy | |
| 53 | starendeks.com | /vwl4/ | Likely decoy | |
| 54 | yo5eve.asia | /ybip/ | **High suspicion** | Random string |
| 57 | snvipvn.com | /36m6/ | **High suspicion** | Random string |
| 58 | catchthisoffer.com | /2flf/ | Likely decoy | |
| 59 | banoffice.team | /ak6l/ | Likely decoy | |
| 61 | catchpenny.uk | /ebno/ | Likely decoy | |
| 62 | dumanbet1655.com | /4h4x/ | **High suspicion** | Gambling (bet) + digits |
| 63 | hahashoe.com | /99ed/ | Likely decoy | |
| 64 | octowithnine.com | /yzgv/ | Likely decoy | |

### 7-4. Caveats
- Classification is based on **domain names and spelling only**. Ownership was not verified via WHOIS, DNS or reputation lookups. Check the reputation of high-suspicion and look-alike entries before sharing them
- The 7 legitimate sites were confirmed to have exact spelling with no one-letter substitution. "Likely decoy" entries may also be real businesses, so **do not block on domain alone**
- Most reliable detection condition: **domain + the matching `/4-char path/` + POST `application/x-www-form-urlencoded`**

## 8. Excluded Indicators

| Indicator | Reason |
|---|---|
| imphash `f34d5f2d4577ed6d9ceec516c1f5a744` | Generic .NET imphash. Shared by 49,308 AgentTesla samples, 20,723 Formbook samples, etc., so it is not unique to this sample |
| `c.pki.goog`, `watson.events.data.microsoft.com`, etc. | Legitimate Windows traffic (certificate checks, error reporting) |
| The 7 legitimate sites in the decoy list | See §7-2 |
