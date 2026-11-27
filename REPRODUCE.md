# Reproducing the Analysis

**English** | [한국어](REPRODUCE.ko.md)

⚠️ Work only inside an isolated VM with no internet access. See [Safe Use](README.md#15-safe-use--license).

## 1. Requirements

| Item | Version used / note |
|---|---|
| OS | REMnux (Ubuntu-based) for every script; Windows 10 + FLARE-VM only for the dynamic step |
| Python | 3.10 or later |
| Python packages | [`requirements.txt`](requirements.txt): `capstone` (all disassembly), `unicorn` (only `dom_dec.py` and the scripts that load it) |
| C compiler | `gcc` with OpenMP (`-fopenmp`) for the two 2³² searches |
| Dynamic step | BlobRunner (32-bit) + x32dbg. Already done once; the resulting key is embedded in `kt.py` and `rtest.py`, so you can skip it |
| Time | Each full 2³² search took about 50-60 minutes on the 2-core analysis VM |

```bash
python3 -m pip install -r requirements.txt
```

## 2. Inputs

| File | SHA256 | How to obtain |
|---|---|---|
| Reference sample | `786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a` | MalwareBazaar (password-protected archive). Not included here |
| `stage5.bin` (layer-3 payload) | `ca7ad313d0f4cff457c9d1ea766b61c765e694028e22085da6a3c79ac3e55862` | Decrypt layer 2 of the sample with the keys in README §6. **Not included here, and the layer-2 scripts are not yet in this repository** |
| `s7.bin` | - | `stage5.bin` with the first 33 eggs and the C2 decoder opened (decoder mask `0xE0A5F73A`, README §7-2). Scripts for this first round are not yet in this repository |

From `s7.bin` onward, every step below is covered by the scripts in this repository. Each step writes the next image (`s8.bin`, `s9.bin`, ...), so you can check your progress against the expected output column.

## 3. Working directory

The scripts are research-grade. They use **fixed file names** in the current directory, and several of them load each other with `exec(open('other.py'))`. Copy everything into one flat folder first:

```bash
mkdir work && cp scripts/*/* work/ && cp /path/to/s7.bin work/ && cd work
```

## 4. Steps

| # | Goal | Command | Input → output | Expected result |
|---|---|---|---|---|
| 1 | Find marker regions | `python3 mk3.py` | `s7.bin` → screen | Marker candidates built from base `0xfee8405a`, including regions ① and ② |
| 2 | Find more eggs (joint 2³² search) | `python3 egg_prep_all.py s7.bin`<br>`gcc -O2 -fopenmp -o sweep_all sweep_all.c`<br>`./sweep_all > sweep_all.txt` | `s7.bin` → `targets_all.h`, `egg_meta.json`, `sweep_all.txt` | `[HIT] mask=... egg@...` lines |
| 3 | Derive more egg masks statically | `touch applied.txt hits_extra.txt`<br>`python3 egg_try_all.py >> hits_extra.txt` | Reads the image named on line 2 (edit it to `s7.bin`) | More `[HIT]` lines |
| 4 | Apply all egg masks | Edit line 2 and the last `open(...)` of `egg_apply_all.py` to `s7.bin` / `s8.bin`, then `python3 egg_apply_all.py` | `s7.bin` → `s8.bin` | Count of opened functions |
| 5 | Open region ② with the primary key | `python3 kt.py` | `s8.bin` → `s9.bin` | `K1>K2` output starts with `55 8b ec 81 ec 9c 0a 00 00` |
| 6 | Open regions ①, A, B, C | `python3 rtest3.py` then `python3 rapply.py` | `s9.bin` → `s10.bin` | Each region shows a low-entropy result starting with `81 ec`/`83 ec` |
| 7 | Open eggs inside those regions | Repeat steps 2-4 with `s10.bin` → `s11.bin` | `s10.bin` → `s11.bin` | Inner eggs of A, B, C, ② |
| 8 | Open regions D-H automatically | `python3 ropen.py s11.bin s12.bin` | `s11.bin` → `s12.bin` | Regions D, E, F, G, H opened (`[+] ... regions -> s12.bin`) |
| 9 | Open eggs inside D-H | Repeat steps 2-4 with `s12.bin` → `s13.bin` (these are the scripts' default names), then once more for the remaining inner eggs → `s14.bin` | `s12.bin` → `s13.bin` → `s14.bin` | Inner eggs of E, G, H |
| 10 | Decoy domains, stages 1-3 | `python3 dom_dec3.py` | `s11.bin` → screen | 64 Base64 strings, one per slot |
| 11 | Build the seed target | `python3 seed_prep.py` | → `seed_ks.h` | 10-byte keystream for slot 41 = `sednin.top` |
| 12 | Search the seed (2³²) | `gcc -O2 -fopenmp -o seed seed.c && ./seed` | → screen | `[SEED] 0x80127ef0` |
| 13 | Decrypt all 64 decoys | `python3 dom_final.py 0x80127ef0` | → `domains.txt` | 64 domains, slot 41 = `sednin.top` |
| 14 | Find the real C2 string | `python3 realc2.py` | `s14.bin` → screen | Candidate `0x87e0` = `lWJMOnvRTkf2FZmqLRIm0f038A==` |
| 15 | Decrypt the real C2 | `python3 rc3.py` | → screen | `A>H : www.jts6831897.casa` (the `H>A` order gives binary) |

Helpers (optional): `xref8.py <ctx offset>` lists uses of a context field (`s14.bin`), `cx.py`/`disf8.py <addr>` disassemble a function, `upchain.py` walks callers backwards, `show_paths.py` prints the 64 C2 paths.

## 5. Dynamic step (optional)

To extract the primary region key yourself instead of using the embedded value, follow [docs/dynamic_key_extraction.md](docs/dynamic_key_extraction.md): run `stage5.bin` with BlobRunner from offset `0x2c7ff`, attach x32dbg, break at `base+0x13850` and dump `[esi+0x374]`. Expected value: `3da3d151 2367624f 5d66a021 806c7a0e 8c107e79`.

## 6. Known gaps

- Scripts for layer-2 decryption (`stage5.bin`) and the first egg round (`s7.bin`) are not included yet.
- Steps 3, 4, 7 and 9 need small manual edits of file names.
- Hashes of the intermediate images `s7.bin`-`s14.bin` are not published.
