# FX2 (ILME-FX2 1.01) — Uncropped FF 4K 60p/50p, 3.5K OG/HD & 5.8K PAL 50p

**Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Volatile RAM-only port of the Wave 4.1 Extended Format modes to Sony ILME-FX2 firmware `1.01`:

- **Uncropped Full-Frame 4K 60p / 50p** (`0x5002`, plan `0xA6`, `3840x2160`) with SplitEE + DDX
- **3.5K Open Gate 60p / 50p** (`0x5002`, plan `0xA7`, `3456x2304`, LCD 3:2 gate + 31-row ZPD)
- **3.5K High-Definition 60p / 50p** (`0x5002`, plan `0xA8`, `1920x1080` oversampled from `3504x1972`)
- **5.8K PAL 50p** (`0x0882`, plans `0xA9` / `0xAA`, `5760x3240`) with catalog extension, ZafSgcTable, SLVS-EC policy safeguard, 1:1 DDX, SplitEE preview cache key separation, and PDAF crop scaling

Zero flash writes, zero NAND writes, zero `Backup.bin` / NVRAM `BKID 0x00030072` writes, and zero start-up loader modifications. A 10-second battery pull returns the camera to stock.

## 4 Atomic Pinned Steps

Apply order (`fx2_apply.py ff4k60-58k50`):

1. `FC16` (`ff4k60_58k50_fx2_cave_v1`): 49 dead UART shell caves (`14` spans, `19,596 B`), `.bss == 16` at `0x01A2F000`, `.data == 0`
2. `FK16` (`ff4k60_58k50_fx2_commit_v1`): `62` CP ROM hook words + `.rodata` pointers (`0xDF6248`, `0xDF6308`, `0xE9448C`)
3. `FM19` (`og35k_mpr_av_fx2_v1`): `av-cam.bin` + `libmpr.so`
4. `FU37` (`extfmt_fx2_v1`): `appFw.so` Extended Format RAM menu (`FU36` read-only check, `FU38` put back)

Reverse put-back order (`fx2_apply.py putback-ff4k60-58k50`): `FU38 -> FM20 -> FK17 -> FC17`.

## Helper Libraries (`<= 65,520 B`)

| Step | File | Size |
|---|---|---:|
| `FC16` | `libJit_fx2_FC16.so` | 53,824 B |
| `FC17` | `libJit_fx2_FC17.so` | 53,824 B |
| `FK16` | `libJit_fx2_FK16.so` | 13,456 B |
| `FK17` | `libJit_fx2_FK17.so` | 13,440 B |
| `FM19` | `libJit_fx2_FM19.so` | 23,024 B |
| `FM20` | `libJit_fx2_FM20.so` | 23,048 B |
| `FU36` | `libJit_fx2_FU36.so` | 27,048 B |
| `FU37` | `libJit_fx2_FU37.so` | 28,632 B |
| `FU38` | `libJit_fx2_FU38.so` | 28,712 B |

## Rebuilding & Emulating

```bash
python3 build_cp_fx2.py <cpapp-b.bin> <libsencore.so>
python3 emu_cp_fx2.py <cpapp-b.bin>
```

Both builders run AArch64 Unicorn DMA self-checks (`[1/7]..[7/7]`) including guard/conflict refusals (such as `ddxbase_fx2_v1` at `0x950B70`). `emu_cp_fx2.py` runs 10 ARM32/Thumb-2 verification groups against the patched `cpapp-b.bin`.
