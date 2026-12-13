# Volatile Movie-Only `HsTypeToIndex` & Volatile `og57cp` for ILME-FX2 (Firmware 1.01)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

## Purpose

Stock `og57cp_fx2_v3` (`K16`) writes `0x018f62e8 = 3` (`CamShadow + 0x10`, backed by persistent NVRAM `BKID 0x00030072`) so `HsTypeToIndex` (`0x00509df8..0x00509ecc` in `cpapp-b.bin`) returns high-speed scaler index `4` (4 scaler units) for 5.7K/3:2 movie recording. Because `BKID 0x00030072` lives in NVRAM, a power cycle or forgetting putback leaves it set across boots.

This package eliminates every write to `0x018f62e8` (`BKID 0x00030072`):

- **`VH41` / `VH42` (`libJit_fx2_VH41.so` / `libJit_fx2_VH42.so`):** Standalone 16-byte volatile `.text` patch at `0x00509e52..0x00509e62` inside `HsTypeToIndex`:
  - `cmp r0, #1; bne #0x509e6c` (non-Movie modes leave `r1` untouched -> 100% stock)
  - `subs r2, r6, #2; cmp r2, #1` (`hs_type` in `r6` is `2` or `3`)
  - `it ls; movls r1, #4; b.w #0x509e6c` (`r1 = 4` -> returns index `4`; `hs_type` `0`/`1` stay untouched)
- **`KV43` / `KV44` (`libJit_fx2_KV43.so` / `libJit_fx2_KV44.so`):** Drop-in 100% volatile `og57cp` replacement combining the 16-byte `HsTypeToIndex` `.text` patch with the 4 `og57cp_fx2_v3` RAM table words (`0x024b9c2c`, `0x024b9c28`, `0x018f60fc`, `0x018f60f8`) and a strict `0x018f62e8 == 0x00000000` guard.

## Build & Verify

```sh
sh build.sh out
shasum -a 256 -c SHA256SUMS
FX2_CPAPP_B=/path/to/cpapp-b.bin python3 verify_volatile_hstype_fx2.py --helpers-dir ../../windows/tools/camera_tests/CT6_memory_read_check/helper_fx2
```
