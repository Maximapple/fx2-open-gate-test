# FX2 1.01 ARRI LogC4 + AWG4 and RED Log3G10 + RWG (RAM-only USB kit)

**Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Ported from `@zayday2255`'s camera-verified RAM-only steps in `ArcaneLantern/fx2-open-gate-test#34` (completing 10/10 BIONZ XR bodies for ARRI/RED curves):

| Look | Design / Steps | Target in FX2 `1.01` coprocessor RAM |
|---|---|---|
| ARRI LogC4 (gamma) | `logc4_fx2_v1` (`LC16` / `LC17`) | 7 S-Log3 records (`0xeb7a18`, stride `0x244`, ptr array `0x121b438`, 903 words, 36 guards, `-DLINE_BATCH`) |
| ARRI Wide Gamut 4 (gamut) | `awg4_fx2_v1` (`AW16` / `AW17`) | Table A in backup block `0x02a4000d` (`0x163952c + 0x66a0 = 0x163fbcc`, 39 words / 13 WB matrices, 7 guards) |
| RED Log3G10 v3 (gamma) | `log3g10_fx2_v1` (`LG16` / `LG17`) | 7 S-Log3 records (`0xeb7a18`, stride `0x244`, ptr array `0x121b438`, 903 words, 36 guards, `-DLINE_BATCH`) |
| REDWideGamutRGB (gamut) | `rwg_fx2_v1` (`RW16` / `RW17`) | Table A in backup block `0x02a4000d` (`0x163952c + 0x66a0 = 0x163fbcc`, 39 words / 13 WB matrices, 7 guards) |

## Usage

Set Picture Profile **Gamma = S-Log3** and **Color Mode = S-Gamut3.Cine**.

```bash
python fx2_apply.py arri-look
python fx2_apply.py arri-look-putback
python fx2_apply.py red-look
python fx2_apply.py red-look-putback
```

Individual gamma/gamut forms (`logc4`, `logc4-putback`, `awg4`, `awg4-putback`, `log3g10`, `log3g10-putback`, `rwg`, `rwg-putback`) are also available.

### Notes
- **Mutual exclusion:** `logc4_fx2_v1` and `log3g10_fx2_v1` refuse each other's bytes; `awg4_fx2_v1` and `rwg_fx2_v1` refuse each other's bytes. Always run putback before switching looks.
- **Backup block `0x02a4000d`:** Table A lives inside coprocessor backup block `0x02a4000d` (descriptor `0xdf4e10` in FX2 `1.01` `cpapp-b.bin`). Run `AW17` / `RW17` (via `arri-look-putback` / `red-look-putback`) before power-off if the camera flushes backup RAM.
- **FX2 Gamut matrices:** Derived per-WB from FX2 `1.01`'s own stock `0110_backup` `S-Gamut3.Cine` Table A (`[-182, 43, 145, -258, -51, 644, ...]` in Q10 off-diagonal format; identical across all 11 regional backup binaries) via `inv(M_target) @ M_sg3cine`.

## Rebuild / Offline Verification

```bash
python contrib/fx2/arri_red_curves/build_arri_red_curves_fx2.py --fw-root /path/to/fx2_101/firmware.tar_unpacked
python contrib/fx2/arri_red_curves/build_arri_red_curves_fx2.py --verify-only
FX2_FW_DEV=/path/to/fx2_101/0700_part_image/dev pytest -v tests/test_arri_red_curves_fx2.py
```
