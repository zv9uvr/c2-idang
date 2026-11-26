# C2 IDAng - XLoader(FormBook) 8.x 실제 샘플 언패킹 · 보호 구조 해제 · C2 복원

> 기준 샘플 SHA256 `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` (MalwareBazaar, 2026-10-01)
> 작성: 김나연 · [English](README.md) | **한국어**

⚠️ **이 저장소에는 악성코드 원본·메모리 덤프·복원 본체가 없습니다.** 해시만 기재합니다. 스크립트는 분석 재현용이며, 격리된 분석 환경에서만 사용하세요.

---

## 목차
1. [한눈에 보기](#1-한눈에-보기)
2. [샘플 정보](#2-샘플-정보)
3. [분석 환경](#3-분석-환경)
4. [분석 흐름](#4-분석-흐름)
5. [1차 언패킹과 안티분석](#5-1차-언패킹과-안티분석)
6. [2·3겹 정적 복호화](#6-23겹-정적-복호화)
7. [본체 보호 해제: 문자열 · egg · 마커 영역](#7-본체-보호-해제-문자열--egg--마커-영역)
8. [C2 통신 구조](#8-c2-통신-구조)
9. [IOC · YARA · 교차검증](#9-ioc--yara--교차검증)
10. [선행연구와의 비교](#10-선행연구와의-비교)
11. [재현 방법 · 저장소 구조](#11-재현-방법--저장소-구조)
12. [한계](#12-한계)

---

## 1. 한눈에 보기

| 항목 | 결과 |
|---|---|
| 패킹 | 3겹: .NET 로더(비트맵 픽셀 → 어셈블리) → 네이티브 로더(import 0개) → 2중 RC4 본체 `0x43000` B |
| 본체 보호 | 문자열 암호화(175개) · **egg**(함수 본문 암호화) · **마커 영역** 10개 사슬 · 영역 안 egg(2중) · junk 미끼 함수 |
| 안티분석 | Frida 즉시 종료, 비표준 할로잉(자동 attach 실패), 무디버거 실행에서도 크래시, 실행 경로·컴퓨터 이름·사용자 이름·로드된 DLL 검사, 해시 기반 API 해석 |
| C2 | `http://<도메인>/<4글자 경로>/` · 64개 슬롯 · POST `application/x-www-form-urlencoded` · **경로 64개 복원** |
| **진짜 C2** | **`www[.]jts6831897[.]casa`** - 정적 복호화로 복원, 공개 위협 인텔·선행연구 미보고. WHOIS 등록 2026-07-06(캠페인 3개월 전, 신원 비공개) |
| 미끼 도메인 | 5단계 중첩 암호화 전체 복원 · **64개 정적 복호화 완료** (공유 키 seed `0x80127ef0`) |
| 탐지 | YARA 6종 · 양성 3/3(2개는 룰 작성에 미사용) · 정상 파일 **418,202개 오탐 0** |

## 2. 샘플 정보

| 구분 | 값 |
|---|---|
| SHA256 | `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` |
| MD5 / SHA1 | `1dffdcc1f6a5cf3e7dfe90493cacf741` / `b6c1e9f485ef7a3a2caea2f4f94f7b6db1af6d8a` |
| 유포명 | `mv TOI CHALLENGER SHIP INFORMATION.com.exe` - 실제 화물선 이름을 쓴 해운업계 대상 미끼, 이중 확장자 |
| 형식 | PE32 .NET, 854,016 B, .NET Reactor 6.X 보호 |
| 위장 | 터키어 광학 전신 시뮬레이터 앱 `SemaphoreLine` |
| 복원 본체 | `stage5.bin` SHA256 `ca7ad313d0f4cff457c9d1ea766b61c765e694028e22085da6a3c79ac3e55862` (0x43000 B, 메모리 전용) |

## 3. 분석 환경

| VM | 구성 | 용도 |
|---|---|---|
| VM1 | Windows 10 + FLARE-VM (x32dbg, ScyllaHide, pe-sieve, IDA Free, BlobRunner) | 실행·디버깅 |
| VM2 | REMnux (INetSim, Python + capstone, gcc/OpenMP, speakeasy, YARA) | 트래픽·정적 복호화·탐색 |

- VirtualBox 내부망(`intnet1`)으로 인터넷과 분리, 단계마다 스냅샷 후 실험·복원
- IDA Free에서 IDAPython을 쓸 수 없어, 분석 자동화는 전부 capstone 기반 독립 스크립트로 작성

## 4. 분석 흐름

```mermaid
flowchart TD
    S["샘플 (.NET 로더)<br/>비트맵 픽셀 → 어셈블리"] --> L2["2겹: 네이티브 로더<br/>import 0개 · 2중 RC4"]
    L2 --> P["3겹: 본체 stage5<br/>0x43000 B · 메모리 전용"]

    P --> E["egg 함수 해제<br/>2³² 동시 탐색 / 상수로 마스크 도출"]
    P --> R["마커 영역 사슬 해제"]
    P --> C["문자열·C2 복호화"]

    R --> R1["마커 베이스 0xfee8405a 탐색"]
    R1 --> R2["1차 키 ctx+0x374<br/>BlobRunner + x32dbg 동적 추출"]
    R2 --> R3["2차 고정 키 자동 추출<br/>ropen.py"]
    R3 --> R4["영역 ①·②·A~H 해제"]
    R4 --> E2["영역 안 egg 해제 (2중 보호)"]
    E --> E2

    C --> C1["문자열 175개"]
    C --> C2["C2 경로 64개"]
    E2 --> D["도메인 5단계 구조 복원"]
    C2 --> D
    D --> D1["공유 키 seed 0x80127ef0 → 미끼 도메인 64개"]
    R4 --> RC["진짜 C2 문자열 + 테이블 키 2개<br/>(영역 A → 영역 H)"]
    RC --> RC2["www[.]jts6831897[.]casa"]
```

## 5. 1차 언패킹과 안티분석

x32dbg + ScyllaHide로 자기 자신 할로잉(`VirtualAllocEx` → `WriteProcessMemory` → `SetThreadContext` → `ResumeThread`)을 추적하고, pe-sieve로 자식 프로세스 이미지(`400000.exe`)를 덤프했다. 덤프는 import 0개, 문자열 0개, 명령 번호 디스패처 `sub_4010A0`, 맨 앞이 `MZER` + `call $+5; pop eax`인 반사형 로더였다.

| 동적 분석 시도 | 결과 |
|---|---|
| Frida | spawn 직후 자가 종료. 안티디버깅 API를 전수 후킹했지만 일반적인 디버거 탐지는 미사용 → 후킹으로 안 잡히는 탐지 |
| DbgChild | 부모가 자식 스레드를 직접 제어하는 비표준 할로잉 → 자동 attach 실패 |
| 무디버거 실행 + INetSim | 로더가 `0xC0000005`(동적 할당 메모리)로 크래시, C2 통신 없음 |
| Triage 샌드박스 | Config 추출 실패, C2 미관측 |

엔트로피 분석으로 `400000.exe`의 약 96%가 엔트로피 8.00 덩어리임을 확인 → 1차 덤프는 본체가 아니라 **암호화된 본체를 품은 중간 로더** → 정적 복호화로 전환.

## 6. 2·3겹 정적 복호화

선행연구의 구조를 참고하고, 키·상수는 이 빌드에서 직접 복원했다.

| 항목 | 복원 값 | 근거 |
|---|---|---|
| 문자열 키 | 20B 테이블 ^ `0x274FAF88` | `NtAllocateVirtualMemory` 알려진 평문 → `ntdll.dll` 복호화로 검증 |
| key A | 문자열 키 ^ `0xC65785CC` | IDA xref (상수 칸에 정확히 2번 기록) |
| 본체 | 파일 `0x2bb1`, 길이 `0x43000` | RC4 길이 인자 `43000h` |
| 블록 | `0x6B33` × 10 | 자기상관 분석으로 추정 → `imul edx, 6B33h`로 확인 |
| key B | 2번째 20B 테이블 ^ `0x0BFB13D8` | `rep movsd` 복사 경로 추적 |
| 진입점 | 본체 + `0x2E120` | `add edx, 2E120h; call eax` |

복원한 본체 진입점 `55 8B EC 83 EC 64 E8 …`이 선행연구 stage 5 진입점과 명령어 단위로 일치, 함수 프롤로그 734개.

## 7. 본체 보호 해제: 문자열 · egg · 마커 영역

### 7-1. 보호 겹별 해제 방법

| 겹 | 보호 방식 | 해제 방법 | 스크립트 |
|---|---|---|---|
| 문자열 | `0x8750`(호출 175회), 키 = `0x1220` 테이블(dword ^ `0xF0201238`, 바이트 ^ `0x4C`) ^ 호출부 `bl`, 차분 → RC4 → 차분 | 키 테이블·암호 재구현 | `3_domain/dom_dec3.py` |
| egg | 함수 본문 암호화, 6B 시작·끝 표식, 키 = `0x1150` 테이블 ^ 런타임 마스크 | ① 포장 함수 프레임의 6B 창으로 목표 키스트림을 만들어 **모든 egg를 한 번의 2³² 탐색으로 동시에** 시험(OpenMP) ② 호출자 함수의 상수 조합(단일 + 쌍 XOR)으로 마스크를 **정적 도출** | `1_egg/` |
| 마커 영역 | 시작·끝 마커 = 베이스 `0xfee8405a` ^ 상수, 데이터 = 차분 → RC4 → 차분 | 코드 상수 쌍 XOR + 엔트로피 급변으로 **마커 베이스 탐색** → 여는 함수가 `0x12ea0`을 2번 호출: **1차 키 `ctx+0x374` → 2차 고정 키** | `2_region/mk3.py`, `ropen.py` |
| 1차 키 | 실행 중 생성, 쓰는 코드를 정적으로 못 찾음 | **BlobRunner로 본체만 진입점 `0x2c7ff`부터 실행**(1·2겹 안티디버깅 우회) → x32dbg `base+0x13850`에서 `[esi+0x374]` 덤프 → 정적 복호화로 검증 | - |
| 2차 키 | 여는 함수 코드에 박힌 5 dword ^ 상수 | **여는 코드 자동 해석**: `call 0x12ea0`을 바이트 패턴으로 찾고, 맞물리는 시작점부터 재디스어셈블해 키·XOR 상수·마커를 추출 | `2_region/ropen.py` |
| 영역 안 egg | 영역을 푼 뒤에도 함수 본문이 다시 egg | 영역 해제 후 파일 기준으로 egg 탐색 재실행 | `1_egg/` |

### 7-2. egg와 C2 디코더

- egg 복호화 함수 `0x1660`(포장 `0x18e0`/`0x1900`). 포장 함수 구조: egg 열기 → 실제 함수 실행 → `0x26bd0`으로 다시 잠금
- C2 디코더 `0x1b00`의 포장 `0x28050`은 마스크 절반이 실행 중 인자 → C(OpenMP) 2³² 전수 탐색, 약 55분 만에 유일한 해 `0xE0A5F73A`
- 이후 **egg 53개를 한 번에** 시험하는 탐색기와 **상수 조합 도출법**으로 함수 수십 개를 추가로 해제 (Base64 인코더·디코더, C2 통신 처리, 탈취 계정 정리, 안티분석 검사 등)

### 7-3. 마커 영역 사슬

| 영역 | 위치 | 역할 |
|---|---|---|
| ② | `0x1302f` | 사슬 시작, 영역 A·B·C·G를 엶 |
| ① | `0xae6f` | junk 미끼 함수 (무의미 루프·불투명 술어·가짜 포인터) |
| A | `0x479f` | 도메인 키 `ctx+0x3F20` 생성 |
| B | `0xeb4f` | - |
| C | `0x1633f` | 영역 D·E·F·H를 엶 |
| D | `0x452f` | 키 1바이트를 레지스터로 채워 자동 추출 방해 |
| E | `0x5bbf` | 도메인 마지막 단계 처리 |
| F | `0x630f` | - |
| G | `0x23faf` | - |
| H | `0x6caf` | 공유 키 `ctx+0x3F3B` 생성 + 도메인 마지막 단계 |

### 7-4. 본체에서 확인한 행위

| 구분 | 내용 |
|---|---|
| 주입 대상 | `SyncHost.exe`, `dialer.exe`, `getmac.exe`, `regini.exe`, `typeperf.exe`, `wusa.exe`, `sdiagnhost.exe`, `extrac32.exe`, `rekeywiz.exe`, `netbtugc.exe`, `systeminfo.exe` (선행연구 빌드와 목록이 다름 → 빌드 식별 지표) |
| 크리덴셜 탈취 | Outlook 프로필, Mozilla `\logins.json`, `\Foxmail`, 브라우저 DB(`sqlite3.dll`, `nss3.dll`), Windows 자격 증명(`vaultcli.dll`) |
| 안티분석 검사 | 실행 경로·모듈(`0x13e60`), 컴퓨터 이름(`0x14260`), 환경변수 `USERNAME` 해시(`0x14330`), 로드된 DLL 해시(`0x14500`, `0x149b0`) → 감지 시 플래그 `0x2b97a2` |
| 기타 | 모듈 주소를 자기 base와 XOR해 숨김, 해시 기반 API 해석(ntdll 복사본 경로로 추정), 자기 위치를 이미지 맨 앞 서명으로 역탐색 |

## 8. C2 통신 구조

- 전송: 원시 소켓(`ws2_32.dll`) 위 HTTP + WinINet, `POST`/`GET`
- 헤더: `Host`, `Connection: close`, `Content-Type: application/x-www-form-urlencoded`, `Origin: http://`, `Referer: http://` 등 → 탈취 데이터를 폼 POST로 전송
- URL: `http://<도메인>/<4글자 경로>/`, 디코더 `0x1b00(ctx, 출력, n, 모드)` - 모드 `0xde` = 경로, 그 외 = 도메인

**경로 64개 (복원 완료)**
`/3bi3/ /53bx/ /11k6/ /2s7s/ /t5jq/ /jarc/ /h3kv/ /s62i/ /56cp/ /j0ka/ /bfx1/ /zmb6/ /2oft/ /79lv/ /n9q0/ /d56e/ /qudc/ /wo2n/ /wiow/ /rftk/ /rc57/ /3l0u/ /ta18/ /vt05/ /hzd5/ /t966/ /cdjq/ /yjzx/ /bi55/ /zj49/ /3gsy/ /24ga/ /bc2c/ /nuka/ /51oh/ /c7t8/ /7l6n/ /9eyr/ /0lg5/ /zvv9/ /srwn/ /tyyk/ /c3r6/ /rm4d/ /k7om/ /o1qe/ /7tic/ /xpst/ /n7h9/ /13uh/ /wsu6/ /8r6i/ /vwl4/ /ybip/ /npyq/ /rxy5/ /36m6/ /2flf/ /ak6l/ /bzyi/ /ebno/ /4h4x/ /99ed/ /yzgv/`

41번 `/srwn/`은 선행연구 빌드의 미끼 `sednin.top`과 경로·길이(10)가 같다 → 미끼 목록 일부 공유 추정.

**도메인 복호 5단계**

```mermaid
flowchart LR
    A["슬롯 n<br/>상수 24B"] -->|"키: T1220 ^ 0x4c ^ 슬롯바이트"| B["Base64 텍스트"]
    B -->|"Base64 디코드"| C["암호 바이트"]
    C -->|"키: ctx+0x3F20 ^ n<br/>(0x13b0 테이블 ^ 0xfa)"| D["0x1b00 출력<br/>(Base64)"]
    D -->|"Base64 디코드"| E["암호 바이트"]
    E -->|"키: ctx+0x3F3B<br/>(테이블 ^ 런타임 seed)"| F["도메인"]
```

**도메인 64개 (복원 완료)** - 공유 키 seed `0x80127ef0`, 41번 = `sednin.top`으로 검증. 정상 사이트 7개를 뺀 57개와 분류(유사 도메인 의심·의심 높음·미끼 가능성): [`ioc/IOC.ko.md`](ioc/IOC.ko.md) 7절

⚠️ 이 64개는 XLoader의 **미끼(decoy) 목록**이며 `avianca.com`, `hola.com`, `tecmint.com`, `whatismyipaddress.com` 같은 **정상 사이트가 섞여 있다.** 도메인만으로 차단하지 말고 `도메인 + /4글자 경로/ + POST form-urlencoded` 조합으로 탐지할 것.

**진짜 C2**

```mermaid
flowchart LR
    S["0x87e0 문자열<br/>lWJMOnvRTkf2FZmqLRIm0f038A=="] -->|"Base64 디코드 (19B)"| A["암호 바이트"]
    A -->|"영역 A 키<br/>0x1350 테이블 ^ 0x95 ^ 0xd5489348 ^ 0x21"| B["중간값"]
    B -->|"영역 H 키<br/>0x12f0 테이블 ^ 0x86"| C["www[.]jts6831897[.]casa"]
```

- 영역 H가 슬롯 번호 == 6일 때 미끼 도메인 대신 이 값을 사용 → 실제 접속은 `hxxp://www[.]jts6831897[.]casa/jarc/`로 추정
- 공개 위협 인텔(ThreatFox, URLhaus, VirusTotal)과 선행연구 어디에도 없음 (2026-11-27 기준). 선행연구 빌드의 진짜 C2는 `www.minha.cc`
- WHOIS: 2026-07-06 등록(샘플 최초 발견 3개월 전), 2026-09-04 수정, Dynadot 프라이버시 보호, 네임서버 `dnsip.com`
- ⚠️ 정적 복호화 결과이며 실제 통신은 관측하지 못함
- **ThreatFox 제보** (2026-11-27 06:09 KST): domain·url 2건, `botnet_cc` / `win.formbook` / 신뢰도 75 - 운영진 검토 중

## 9. IOC · YARA · 교차검증

- IOC 전체: [`ioc/IOC.ko.md`](ioc/IOC.ko.md) - 해시, 유포명, 위장 앱·GUID, 패킹 구조, 할로잉, 주입 대상, 탈취 경로, C2 구조·경로, 코드 상수 (imphash는 .NET 공통값이라 제외)
- YARA: [`yara/c2idang_formbook.yar`](yara/c2idang_formbook.yar)

| 룰 | 대상 | 근거 | 양성 | 오탐 |
|---|---|---|---|---|
| A1 SemaphoreLine_Loader | 디스크 | 위장 앱 문자열·GUID 등 3개 이상 | 3/3 | 0 |
| A2 DotNet_Bitmap_Pixel_Loader | 디스크 | .NET EXE + 비트맵 픽셀 + 리플렉션 API | 3/3 | 0 (개선 전 MS 프레임워크 DLL 4건 → EXE 조건 추가) |
| B1 Stage4_BuildConstants | 메모리 덤프 | 키 상수·`6B33h`·`43000h`·`+2E120h` | 1/1 | 0 |
| B2 Stage4_Structure | 메모리 덤프 | MZ 헤더 안 실행 코드 + XOR 스텁 | 1/1 | 0 |
| C1 Stage5_BuildKeys | 메모리 | 문자열·egg 키 상수, 암호 파라미터 | 9/9 | 0 |
| C2 Stage5_Egg_Structure | 메모리 | egg NOP 패치, 5-dword 키 테이블 패턴 | 9/9 | 0 |

음성 집합: REMnux 정상 파일 417,188개 + Windows 정상 .NET 1,014개 = **418,202개**. 디스크 양성 3개 중 2개는 룰 작성에 쓰지 않은 같은 캠페인 샘플.

## 10. 선행연구와의 비교

선행연구: Weirdlogic, *xloader-static* - https://github.com/Weirdlogic/xloader-static (2026-10-12 샘플, 같은 제보자·같은 선박 테마)

| 구분 | 선행연구 빌드 | 이 빌드 (직접 복원) |
|---|---|---|
| 2겹 로더 더미 스텁 | 68B, XOR 7 | 72B, XOR `0xD5` |
| 2겹 문자열 키 | - | 테이블 ^ `0x274FAF88` |
| 마커 베이스 | 선행연구 마커 24개 | 하나도 일치 안 함 → **`0xfee8405a` 직접 탐색** |
| 도메인 키 XOR 바이트 | `0xe7` | `0xfa` |
| 공유 키 seed | `0x99db1354` | `0x80127ef0` (2³² 전수 탐색) |
| 진짜 C2 | `www.minha.cc/36vc/` | **`www[.]jts6831897[.]casa`** |
| 주입 대상 목록 | - | 11개, 목록 다름 |

- 참고한 것: 5단계 체인 구조, egg·마커 영역·도메인 키의 **구조**
- 직접 한 것: 모든 키·상수 복원, 마커 베이스 탐색법, egg 동시 탐색·정적 마스크 도출, 여는 코드 자동 해석(`ropen.py`), 1차 키 부분 실행 추출, 경로 64개·도메인 구조 복원, YARA·교차검증

## 11. 재현 방법 · 저장소 구조

```
c2-idang/
├── README.md / README.ko.md                  # 영어 / 한국어
├── docs/domain_recovery_log.md / .ko.md     # 가설 → 결과 → 다음 가설 전체 기록
├── docs/dynamic_key_extraction.md / .ko.md  # BlobRunner + x32dbg로 1차 키 추출한 동적 분석 기록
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
# 1) egg 해제 (본체 덤프는 저장소에 없음)
python3 scripts/1_egg/egg_prep_all.py s7.bin
gcc -O2 -fopenmp -o sweep_all scripts/1_egg/sweep_all.c && ./sweep_all > sweep_all.txt
python3 scripts/1_egg/egg_apply_all.py

# 2) 마커 영역 자동 해제
python3 scripts/2_region/ropen.py s11.bin s12.bin

# 3) 도메인
python3 scripts/3_domain/dom_dec3.py           # 1~3단계
python3 scripts/3_domain/seed_prep.py && gcc -O2 -fopenmp -o seed scripts/3_domain/seed.c && ./seed
python3 scripts/3_domain/dom_final.py <seed>

# 4) 진짜 C2
python3 scripts/4_realc2/realc2.py   # 슬롯 외 문자열 후보 복호화
python3 scripts/4_realc2/rc3.py      # 영역 A 키 → 영역 H 키 2단 복호
```

## 12. 한계

- 1차 영역 키 `ctx+0x374`를 쓰는 코드는 정적으로 찾지 못함 → 동적 추출 후 정적 검증
- 동적 C2 통신은 관측하지 못함 (모든 실행 환경에서 네트워크 전에 크래시)
- 진짜 C2는 정적 복호화 + WHOIS로만 확인, 실제 통신은 관측하지 못함
- B2·C2 구조 룰은 다른 빌드에서 미검증, A2는 다른 계열에서 미검증, 일반 사용자 PC의 서드파티 .NET 앱 오탐률은 미측정
- 영역 D 내부 egg, 마커 `^0x0f0fc41f` 영역, 세 번째 영역(`0x266f0`)은 미해제
