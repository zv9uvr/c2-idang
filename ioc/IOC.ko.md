# IOC - FormBook/XLoader (C2 IDAng)

[English](IOC.md) | **한국어**

> 기준 샘플: `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` (최초 발견 2026-10-01)
> 출처 표기: **직접** = 직접 분석으로 확인, **샌드박스** = MalwareBazaar/Triage 등 공개 결과, **문자열** = 복호화한 stage 5 문자열 근거(실행으로 확인하지 않음)

## 1. 파일

| 구분 | 값 | 출처 |
|---|---|---|
| 원본 SHA256 | `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` | 직접(해시 검증) |
| 원본 MD5 | `1dffdcc1f6a5cf3e7dfe90493cacf741` | 샌드박스 |
| 원본 SHA1 | `b6c1e9f485ef7a3a2caea2f4f94f7b6db1af6d8a` | 샌드박스 |
| 유포 파일명 | `mv TOI CHALLENGER SHIP INFORMATION.com.exe` (이중 확장자, 실제 화물선 이름을 쓴 해운업계 대상 미끼) | 샌드박스 |
| 파일 형식 | PE32 .NET, 854,016 bytes | 직접 + 샌드박스 |
| 복원 본체(stage 5) SHA256 | `ca7ad313d0f4cff457c9d1ea766b61c765e694028e22085da6a3c79ac3e55862` (0x43000 bytes, 메모리 전용·디스크에 존재하지 않음) | 직접 |
| 진짜 C2 (추정) | `www[.]jts6831897[.]casa` (실행 시 6번 슬롯에 끼워 접속 → `hxxp://www[.]jts6831897[.]casa/jarc/` 추정) - **정적 복호화 기반 고신뢰 추정, 실제 통신은 관측하지 못함.** 공개 인텔 현황: 내가 제보하기 전인 2026-11-27 05:10 KST 확인 기준 ThreatFox·URLhaus·VirusTotal·웹 검색에 기록 없음, 2026-11-27 06:09 KST ThreatFox 제보, ThreatFox 검토 후 2026-11-27 15:52 KST 공개, [IOC 2054533](https://threatfox.abuse.ch/ioc/2054533/)(domain)·[IOC 2054534](https://threatfox.abuse.ch/ioc/2054534/)(URL), 공개 시점 AS134548(DXTL-HK, 홍콩)으로 연결 | 직접 (정적) |
| 미끼 도메인 | **64개 전부 복호화 완료** (공유 키 seed `0x80127ef0`) - 정상 사이트 7개 제외 57개를 7절에 기재 | 직접 |

## 2. 패킹·로더

| 구분 | 내용 | 출처 |
|---|---|---|
| 1겹 | .NET Reactor + SmartAssembly 보호 .NET 로더, 비트맵 픽셀 기반 어셈블리 로드(YARA `HUNT_NET_Loader_ImagePixel_To_AssemblyLoad`) | 샌드박스(UnpacMe, YARA) + 직접(DIE) |
| 2겹 | 네이티브 로더(import 0개, `.text` 1개, 0x400000 매핑), 명령 번호 기반 디스패처 | 직접(IDA) |
| 3겹 | 2중 RC4로 암호화된 본체(0x43000), 블록 0x6B33 × 10 | 직접 |
| 본체 보호 | 문자열 175개 암호화(차분+RC4), 함수 egg 암호화, 마커 영역 10개(베이스 `0xfee8405a`), 영역 안 egg 2중 암호화, junk 미끼 함수 | 직접 |

## 3. 행위

| 구분 | 내용 | 출처 |
|---|---|---|
| 프로세스 할로잉 | 자기 자신을 자식으로 생성 → `VirtualAllocEx` → `WriteProcessMemory` → `SetThreadContext` → `ResumeThread` | 직접(x32dbg) + 샌드박스(Triage) |
| 주입 대상 프로세스 | `SyncHost.exe`, `dialer.exe`, `getmac.exe`, `regini.exe`, `typeperf.exe`, `wusa.exe`, `sdiagnhost.exe`, `extrac32.exe`, `rekeywiz.exe`, `netbtugc.exe`, `systeminfo.exe` | 문자열 |
| 크리덴셜 탈취 | Outlook 프로필(`Office\15.0\Outlook\Profiles\Outlook\`, `Windows Messaging Subsystem\Profiles\Outlook\`), Mozilla(`\logins.json`), Foxmail(`\Foxmail`), 브라우저 DB(`sqlite3.dll`, `winsqlite3.dll`, `nss3.dll`), Windows 자격 증명(`vaultcli.dll`) | 문자열 |
| 레지스트리 | `\SOFTWARE\Microsoft\Windows\CurrentVersion` + `\Run`, `\Policies\Explorer` 경로 문자열 (자동 실행 등록 추정) | 문자열 |
| 안티분석 | Frida 연결 시 즉시 종료, 디버거 미부착 실행에서도 로더 크래시(0xC0000005), 실행 경로·컴퓨터 이름·`USERNAME`·로드된 DLL 해시 검사(감지 시 플래그 `0x2b97a2`), 해시 기반 API 해석 | 직접 |
| 네트워크 | 격리 VM·Triage 모두 C2 통신 미관측(네트워크 전에 크래시). 통신 형식은 5절 | 직접 + 샌드박스 |

## 4. 코드 시그니처 후보 (YARA용)

| 대상 | 패턴 | 출처 |
|---|---|---|
| 2겹 로더 PE 헤더 | MZ 헤더 내부 실행 코드 `E8 00 00 00 00 58 83 E8 09 8B C8 83 C0 3C` (파일 오프셋 0x4) | 직접 |
| 2겹 로더 키 상수 | `0x274FAF88`, `0xC65785CC`, `0x0BFB13D8` (빌드 고유) | 직접 |
| 2겹 로더 구조 | `imul edx, 6B33h`, 본체 길이 `43000h`, 진입 오프셋 `2E120h` | 직접 |
| 2겹 로더 더미 코드 | 0xD5 XOR 72바이트 스텁(`sub_401000`) | 직접 |
| 본체 키 테이블 | 문자열 키 `0xF0201238`(+바이트 `0x4C`), egg 키 베이스 `0x9C39D638` | 직접 |
| 본체 마커 영역 | 마커 베이스 `0xfee8405a` (`add reg, 0FEE8405Ah; xor reg, C`) | 직접 |

## 5. C2 통신 구조

| 구분 | 내용 | 출처 |
|---|---|---|
| 전송 방식 | ① 원시 소켓(`ws2_32.dll`) 위 HTTP, ② WinINet(`HttpOpenRequestA`, `HttpSendRequestA`) | 문자열 |
| 요청 | `POST`/`GET`, 헤더 `Host`, `Connection: close`, `Content-Length`, `Cache-Control`, `Origin: http://`, `Content-Type: application/x-www-form-urlencoded`, `Accept`, `Referer: http://`, `Accept-Encoding`, `User-Agent` | 문자열 |
| URL 형식 | `http://<도메인>/<4글자 경로>/` - 같은 슬롯 번호 n으로 도메인·경로를 연달아 생성(영역 E·H) | 직접 |
| C2 목록 | 64개 슬롯. 도메인 = 슬롯 상수 → (T1220^슬롯바이트) → Base64 → (ctx+0x3F20^n) → Base64 → (공유 키 = 테이블 ^ seed `0x80127ef0`) | 직접 |
| 미끼 | 64개는 XLoader의 **미끼(decoy) 목록** - 정상 사이트가 섞여 있음 | 직접 |
| 진짜 C2 | 문자열 `lWJMOnvRTkf2FZmqLRIm0f038A==`(`0x87e0`) → Base64 디코드 → 영역 A 키(`0x1350` 테이블 ^ `0x95` ^ dword `0xd5489348` ^ `0x21`) → 영역 H 키(`0x12f0` 테이블 ^ `0x86`) = `www[.]jts6831897[.]casa`. 영역 H가 슬롯 번호 == `ctx+0x24f4`(6)일 때 미끼 대신 사용 | 직접 |

## 6. 진짜 C2 인프라 (WHOIS, 2026-11-27 ICANN 조회)

| 항목 | 값 |
|---|---|
| 도메인 | `www[.]jts6831897[.]casa` |
| 등록일 | **2026-07-06 13:19:12 UTC** (샘플 최초 발견 2026-10-01보다 약 3개월 전) |
| 수정일 | 2026-09-04 13:19:16 UTC (캠페인 직전) |
| 만료일 | 2027-07-06 (1년 등록) |
| 등록업체 | DYNADOT LLC (IANA 472), abuse: `abuse@dynadot.com` |
| 등록자 | Dynadot Privacy Service (신원 비공개) |
| 네임서버 | `ns1.dnsip.com`, `ns2.dnsip.com` |
| 상태 | clientTransferProhibited, DNSSEC 미서명 |
| 공개 인텔 현황 | 내가 제보하기 전인 2026-11-27 05:10 KST 확인 기준 ThreatFox·URLhaus·VirusTotal·웹 검색에 기록 없음, 2026-11-27 06:09 KST ThreatFox 제보, ThreatFox 검토 후 2026-11-27 15:52 KST 공개, [IOC 2054533](https://threatfox.abuse.ch/ioc/2054533/)(domain)·[IOC 2054534](https://threatfox.abuse.ch/ioc/2054534/)(URL), 공개 시점 AS134548(DXTL-HK, 홍콩)으로 연결 (domain·url, `botnet_cc` / `win.formbook` / 신뢰도 75) |
| 판단 | **고신뢰 추정, 통신으로 확인하지는 못함** (ThreatFox 신뢰도 75). 근거: ① 영역 H의 6번 슬롯 치환 로직(`0x6d2d`, `0x70f1`) ② 서로 다른 영역의 키 2개로 19바이트 호스트 이름이 깨끗하게 복호화됨 ③ 2026-07-06 등록, 샘플 최초 발견 약 3개월 전 ④ WHOIS 프라이버시 보호, 무작위 같은 이름, 저가 TLD. 확인하지 못한 것: 실제 통신, 서버 동작, 공격 주체 |

## 6-1. C2 URL 경로 64개

`/3bi3/ /53bx/ /11k6/ /2s7s/ /t5jq/ /jarc/ /h3kv/ /s62i/ /56cp/ /j0ka/ /bfx1/ /zmb6/ /2oft/ /79lv/ /n9q0/ /d56e/ /qudc/ /wo2n/ /wiow/ /rftk/ /rc57/ /3l0u/ /ta18/ /vt05/ /hzd5/ /t966/ /cdjq/ /yjzx/ /bi55/ /zj49/ /3gsy/ /24ga/ /bc2c/ /nuka/ /51oh/ /c7t8/ /7l6n/ /9eyr/ /0lg5/ /zvv9/ /srwn/ /tyyk/ /c3r6/ /rm4d/ /k7om/ /o1qe/ /7tic/ /xpst/ /n7h9/ /13uh/ /wsu6/ /8r6i/ /vwl4/ /ybip/ /npyq/ /rxy5/ /36m6/ /2flf/ /ak6l/ /bzyi/ /ebno/ /4h4x/ /99ed/ /yzgv/`

- 프록시·웹 로그에서 `/<4글자>/` 경로 + `application/x-www-form-urlencoded` POST 조합으로 헌팅 가능

## 7. 미끼 도메인 (정상 사이트 7개 제외, 57개)

### 7-1. 분류 기준
| 분류 | 기준 | IOC 사용 |
|---|---|---|
| **제외** | 널리 알려진 정상 사이트이고 철자가 정확히 일치 (한 글자 바꾼 유사 도메인 아님을 확인) | 쓰지 않음 |
| **유사 도메인 의심** | 실제 기관·브랜드 이름을 흉내 냄 | 우선 조사 |
| **의심 높음** | 무작위 문자열·숫자, 저가 TLD(`.lat .xin .bid .vip .cc` 등), 도박 | 탐지·차단 후보 |
| **미끼 가능성** | 실제 소규모 사업체·개인 사이트처럼 보임, 소유자 미확인 | **단독 차단 금지**, 경로·POST와 함께 탐지 |

### 7-2. 제외한 정상 사이트 (7개)
| # | 도메인 | 이유 |
|---|---|---|
| 20 | shabdkosh.com | 영어·힌디 온라인 사전, 철자 일치 |
| 25 | nojima.co.jp | 일본 가전 유통 체인 노지마, 철자 일치 |
| 28 | avianca.com | 콜롬비아 항공사, 철자 일치 |
| 36 | whatismyipaddress.com | IP 조회 서비스, 철자 일치 |
| 55 | buenastareas.com | 스페인어 과제·에세이 사이트, 철자 일치 |
| 56 | hola.com | 스페인 연예 잡지 ¡HOLA!, 철자 일치 |
| 60 | tecmint.com | 리눅스 기술 블로그, 철자 일치 |

### 7-3. 목록
| # | 도메인 | 경로 | 분류 | 메모 |
|---|---|---|---|---|
| 1 | fabiolinck.online | /3bi3/ | 미끼 가능성 | 개인 이름 + `.online` |
| 2 | powercards.online | /53bx/ | 미끼 가능성 | |
| 3 | getinthemira.com | /11k6/ | 미끼 가능성 | |
| 4 | xn--kraftnt-bxa.se | /2s7s/ | **유사 도메인 의심** | 퓨니코드 = `kraftnät.se`. 스웨덴 국영 송전망 운영사 Svenska kraftnät의 이름이지만 공식 도메인은 `svk.se` |
| 5 | optimistic.media | /t5jq/ | 미끼 가능성 | |
| 6 | healthlingua.com | /jarc/ | 미끼 가능성 | 실행 시 이 자리가 진짜 C2로 교체됨 |
| 7 | lindsayanddante.info | /h3kv/ | 미끼 가능성 | 개인 이름 |
| 8 | rbavks.cc | /s62i/ | **의심 높음** | 무작위 문자열 + `.cc` |
| 9 | doitmarkets.pro | /56cp/ | 미끼 가능성 | |
| 10 | assochriteac.co.za | /j0ka/ | 미끼 가능성 | |
| 11 | vaultwiseafrica.store | /bfx1/ | 미끼 가능성 | |
| 12 | codexabd.online | /zmb6/ | 미끼 가능성 | |
| 13 | linkobalt.eu | /2oft/ | 미끼 가능성 | |
| 14 | erikovo.ru | /79lv/ | 미끼 가능성 | |
| 15 | roamago.com | /n9q0/ | 미끼 가능성 | |
| 16 | cordevian.world | /d56e/ | 미끼 가능성 | |
| 17 | graduacionmadrid.es | /qudc/ | 미끼 가능성 | |
| 18 | 38624.org | /wo2n/ | **의심 높음** | 숫자 도메인 |
| 19 | chloehartstudio.com | /wiow/ | 미끼 가능성 | |
| 21 | commanda2a.com | /rc57/ | 미끼 가능성 | |
| 22 | airborneflow.com | /3l0u/ | 미끼 가능성 | |
| 23 | techmatecommunity.org | /ta18/ | 미끼 가능성 | |
| 24 | polksheet.com | /vt05/ | 미끼 가능성 | |
| 26 | djspranga.it | /t966/ | 미끼 가능성 | |
| 27 | bankione.online | /cdjq/ | **유사 도메인 의심** | 은행(bank) 이름 흉내 + `.online` |
| 29 | drsimmunehealth.com | /bi55/ | 미끼 가능성 | |
| 30 | douyinfx.cc | /zj49/ | **유사 도메인 의심** | 중국 동영상 앱 Douyin(抖音) 이름 + `.cc` |
| 31 | bagolone.it | /3gsy/ | 미끼 가능성 | |
| 32 | flowerseekingbee.com | /24ga/ | 미끼 가능성 | |
| 33 | d7rznctb3.lat | /bc2c/ | **의심 높음** | 무작위 문자열 + `.lat` |
| 34 | anonymedates.net | /nuka/ | 미끼 가능성 | |
| 35 | aus28.com | /51oh/ | **의심 높음** | 짧은 영문+숫자 |
| 37 | thetheatercompany.net | /7l6n/ | 미끼 가능성 | |
| 38 | churchljc.org | /9eyr/ | 미끼 가능성 | |
| 39 | pgttravel.my | /0lg5/ | 미끼 가능성 | |
| 40 | familytrip.best | /zvv9/ | 미끼 가능성 | `.best` |
| 41 | **sednin.top** | /srwn/ | **의심 높음** | 선행연구 빌드에도 같은 경로로 등장 → 빌드 간 공유 |
| 42 | shdv.bid | /tyyk/ | **의심 높음** | 무작위 문자열 + `.bid` |
| 43 | 489309.vip | /c3r6/ | **의심 높음** | 숫자 + `.vip` |
| 44 | supersloteasy.com | /rm4d/ | **의심 높음** | 도박 |
| 45 | foshanfurniture.asia | /k7om/ | 미끼 가능성 | |
| 46 | rndiegk.xin | /o1qe/ | **의심 높음** | 무작위 문자열 + `.xin` |
| 47 | pmbikes.net | /7tic/ | 미끼 가능성 | |
| 48 | creati.store | /xpst/ | 미끼 가능성 | |
| 49 | kereszturicatering.hu | /n7h9/ | 미끼 가능성 | |
| 50 | infyryx.com | /13uh/ | **의심 높음** | 무작위 조어 |
| 51 | doggroomingcenter.top | /wsu6/ | 미끼 가능성 | `.top` |
| 52 | bigpap.com | /8r6i/ | 미끼 가능성 | |
| 53 | starendeks.com | /vwl4/ | 미끼 가능성 | |
| 54 | yo5eve.asia | /ybip/ | **의심 높음** | 무작위 문자열 |
| 57 | snvipvn.com | /36m6/ | **의심 높음** | 무작위 문자열 |
| 58 | catchthisoffer.com | /2flf/ | 미끼 가능성 | |
| 59 | banoffice.team | /ak6l/ | 미끼 가능성 | |
| 61 | catchpenny.uk | /ebno/ | 미끼 가능성 | |
| 62 | dumanbet1655.com | /4h4x/ | **의심 높음** | 도박(bet) + 숫자 |
| 63 | hahashoe.com | /99ed/ | 미끼 가능성 | |
| 64 | octowithnine.com | /yzgv/ | 미끼 가능성 | |

### 7-4. 주의
- 분류는 **도메인 이름과 철자 기준**이다. WHOIS·DNS·평판 조회로 소유자를 확인하지는 않았다. 공유(ThreatFox 등) 전에 의심 높음·유사 도메인 의심 항목부터 평판을 조회할 것
- 정상 사이트 7개는 철자가 정확하고 한 글자 바꾼 흔적이 없음을 확인했다. "미끼 가능성" 항목도 실제 정상 사업체일 수 있으므로 **도메인 단독 차단은 하지 말 것**
- 가장 확실한 탐지 조건: **도메인 + 같은 번호의 `/4글자 경로/` + POST `application/x-www-form-urlencoded`**

## 8. 제외한 지표

| 지표 | 제외 이유 |
|---|---|
| imphash `f34d5f2d4577ed6d9ceec516c1f5a744` | .NET 공통 imphash. AgentTesla 49,308개, Formbook 20,723개 등에서 동일하게 나와 이 샘플 고유 지표가 아님 |
| `c.pki.goog`, `watson.events.data.microsoft.com` 등 | Windows 인증서 확인·오류 보고 등 정상 통신 |
| 미끼 목록의 정상 사이트 7개 | 7-2절 |
