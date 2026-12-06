# FX2 1.01 Higher Bitrates (`hbr_fx2_v1` / `og_highbitrate_fx2_v1`, steps `E19` / `E20`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.**

Ported from ZV-E1 `og_highbitrate_zv_v1` (PR #38) and FX3 `og_highbitrate_fx3_v1` (PR #29) to **ILME-FX2 firmware 1.01** (`av-cam.bin`, `libmpr.so`).

## What it changes

All writes are volatile RAM only (`av-cam.bin` at physical `0x401000000`, 160 data sites, 0 code sites, 43 `av-cam.bin` guards + `libmpr.so` ELF header guard):

- **16 high-tier 4K Long-GOP profiles** (`qc` 21, 24, 26 -> stock 97M / 140M / 200M): raised to **300.0 Mbps** (`339.97M` max / `340.0M` stream buffer), Level **6.1** (`0x3d` AVC, `0xb7` HEVC). Byte-identical to `K19` (`ogfile57r300m1_fx2_v4`) on all 60 overlapping sites.
- **24 mid/low-tier 4K Long-GOP profiles** (`qc` 32, 33, 34, 36, 39, 41 -> stock 33M..70M): raised to **200.0 Mbps** (AVC: `200M / 200M max / 200M buf`, Level 6.0 `0x3c`; HEVC: `200M / 204M max / 204M buf`, Level 6.0 `0xb4`).
- **Covers 23.98p, 25p, and 29.97p** across XAVC HS 4K and XAVC S 4K (both stock 3840x2160 and 3840x2560 `og2560` / `L19` / `N19` / `I19`).
- **Safety guards**: guards `width == 3840` on profile key 3 (`0x3c56e4`) so 5.7K/6K/6.5K/6.9K encoder steps (`K19`/`M19`/`V19`/`X19`/`Z19`/`T19`/`D19`/`C19`) are cleanly refused with 0 writes.

## Usage

```bash
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py hbr --selftest
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py og2560 --hbr --dry-run
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py putback-hbr --dry-run
```

A 10-second battery pull returns all camera memory to stock.
