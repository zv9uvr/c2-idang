# 분석 재현 방법

[English](REPRODUCE.md) | **한국어**

⚠️ 인터넷이 끊긴 격리 VM 안에서만 작업하세요. [안전 사용](README.ko.md#15-안전-사용--라이선스) 참고.

## 1. 필요 환경

| 항목 | 사용한 버전 / 메모 |
|---|---|
| OS | 스크립트는 전부 REMnux(Ubuntu 기반), 동적 단계만 Windows 10 + FLARE-VM |
| Python | 3.10 이상 |
| Python 패키지 | [`requirements.txt`](requirements.txt): `capstone`(모든 디스어셈블), `unicorn`(`dom_dec.py`와 그걸 불러 쓰는 스크립트만) |
| C 컴파일러 | OpenMP(`-fopenmp`) 되는 `gcc`, 2³² 탐색 2개에 사용 |
| 동적 단계 | BlobRunner(32비트) + x32dbg. 이미 한 번 해서 결과 키를 `kt.py`, `rtest.py`에 넣어 뒀으므로 건너뛰어도 됨 |
| 시간 | 2³² 전수 탐색 한 번에 2코어 분석 VM 기준 약 50~60분 |

```bash
python3 -m pip install -r requirements.txt
```

## 2. 입력 파일

| 파일 | SHA256 | 구하는 방법 |
|---|---|---|
| 기준 샘플 | `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` | MalwareBazaar(비밀번호 압축). 이 저장소에는 없음 |
| `stage5.bin` (3겹 본체) | `ca7ad313d0f4cff457c9d1ea766b61c765e694028e22085da6a3c79ac3e55862` | README 6장의 키로 샘플의 2겹을 복호화. **이 저장소에는 없고, 2겹 복호화 스크립트도 아직 안 올라가 있음** |
| `s7.bin` | - | `stage5.bin`에서 첫 egg 33개와 C2 디코더를 연 이미지(디코더 마스크 `0xE0A5F73A`, README 7-2). 이 첫 단계 스크립트도 아직 안 올라가 있음 |

`s7.bin`부터는 이 저장소의 스크립트로 전부 재현할 수 있다. 단계마다 다음 이미지(`s8.bin`, `s9.bin` …)가 나오므로, 아래 "기대 결과" 칸과 비교하며 진행하면 된다.

## 3. 작업 폴더

스크립트는 연구용이라 **현재 폴더의 고정된 파일 이름**을 쓰고, 일부는 `exec(open('다른스크립트.py'))`로 서로를 불러 쓴다. 먼저 한 폴더에 모두 복사한다.

```bash
mkdir work && cp scripts/*/* work/ && cp /path/to/s7.bin work/ && cd work
```

## 4. 실행 순서

| # | 목표 | 명령 | 입력 → 출력 | 기대 결과 |
|---|---|---|---|---|
| 1 | 마커 영역 찾기 | `python3 mk3.py` | `s7.bin` → 화면 | 베이스 `0xfee8405a`로 만든 마커 후보, 영역 ①·② 포함 |
| 2 | egg 추가 탐색 (2³² 동시 탐색) | `python3 egg_prep_all.py s7.bin`<br>`gcc -O2 -fopenmp -o sweep_all sweep_all.c`<br>`./sweep_all > sweep_all.txt` | `s7.bin` → `targets_all.h`, `egg_meta.json`, `sweep_all.txt` | `[HIT] mask=... egg@...` 줄 |
| 3 | egg 마스크 정적 도출 | `touch applied.txt hits_extra.txt`<br>`python3 egg_try_all.py >> hits_extra.txt` | 2번째 줄의 이미지 이름을 `s7.bin`으로 고쳐서 실행 | `[HIT]` 줄 추가 |
| 4 | egg 마스크 전부 적용 | `egg_apply_all.py`의 2번째 줄과 마지막 `open(...)`을 `s7.bin` / `s8.bin`으로 고친 뒤 `python3 egg_apply_all.py` | `s7.bin` → `s8.bin` | 열린 함수 개수 |
| 5 | 1차 키로 영역 ② 열기 | `python3 kt.py` | `s8.bin` → `s9.bin` | `K1>K2` 결과가 `55 8b ec 81 ec 9c 0a 00 00`으로 시작 |
| 6 | 영역 ①·A·B·C 열기 | `python3 rtest3.py` → `python3 rapply.py` | `s9.bin` → `s10.bin` | 영역마다 `81 ec`/`83 ec`로 시작하는 낮은 엔트로피 결과 |
| 7 | 그 영역 안의 egg 열기 | 2~4단계를 `s10.bin` → `s11.bin`으로 반복 | `s10.bin` → `s11.bin` | A·B·C·② 내부 egg |
| 8 | 영역 D~H 자동 해제 | `python3 ropen.py s11.bin s12.bin` | `s11.bin` → `s12.bin` | 영역 D·E·F·G·H 열림 (`[+] ... regions -> s12.bin`) |
| 9 | D~H 안의 egg 열기 | 2~4단계를 `s12.bin` → `s13.bin`으로 반복(스크립트 기본 이름), 남은 내부 egg를 한 번 더 → `s14.bin` | `s12.bin` → `s13.bin` → `s14.bin` | E·G·H 내부 egg |
| 10 | 미끼 도메인 1~3단계 | `python3 dom_dec3.py` | `s11.bin` → 화면 | 슬롯마다 Base64 문자열 64개 |
| 11 | seed 목표값 만들기 | `python3 seed_prep.py` | → `seed_ks.h` | 41번 슬롯 = `sednin.top` 기준 10바이트 키스트림 |
| 12 | seed 탐색 (2³²) | `gcc -O2 -fopenmp -o seed seed.c && ./seed` | → 화면 | `[SEED] 0x80127ef0` |
| 13 | 미끼 64개 복호화 | `python3 dom_final.py 0x80127ef0` | → `domains.txt` | 도메인 64개, 41번 = `sednin.top` |
| 14 | 진짜 C2 문자열 찾기 | `python3 realc2.py` | `s14.bin` → 화면 | 후보 `0x87e0` = `lWJMOnvRTkf2FZmqLRIm0f038A==` |
| 15 | 진짜 C2 복호화 | `python3 rc3.py` | → 화면 | `A>H : www.jts6831897.casa` (`H>A` 순서는 바이너리) |

보조 도구(선택): `xref8.py <ctx 오프셋>`은 컨텍스트 필드 사용처 목록(`s14.bin`), `cx.py`·`disf8.py <주소>`는 함수 디스어셈블, `upchain.py`는 호출자 역추적, `show_paths.py`는 C2 경로 64개 출력.

## 5. 동적 단계 (선택)

1차 영역 키를 직접 뽑고 싶으면 [docs/dynamic_key_extraction.ko.md](docs/dynamic_key_extraction.ko.md)를 따라 한다. BlobRunner로 `stage5.bin`을 오프셋 `0x2c7ff`부터 실행 → x32dbg attach → `base+0x13850`에서 정지 → `[esi+0x374]` 덤프. 기대 값: `3da3d151 2367624f 5d66a021 806c7a0e 8c107e79`.

## 6. 아직 부족한 점

- 2겹 복호화(`stage5.bin`)와 첫 egg 해제(`s7.bin`) 스크립트는 아직 없음
- 3·4·7·9단계는 파일 이름을 손으로 조금 고쳐야 함
- 중간 이미지 `s7.bin`~`s14.bin`의 해시는 아직 공개하지 않음
