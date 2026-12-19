# lensaf_fx2_v1 — Third-Party E-Mount Lens Filter Bypass (ILME-FX2 1.01)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Optional, strictly RAM-only coprocessor patch (`readcheck.c` LEVEL 16 apply / LEVEL 17 put back) that makes `cp_Mount_IsModelIdFiltered` always return `0` in volatile DMA RAM. Zero flash writes; cleared on battery pull / cold boot.

Reference: `xcsilent/a7iv-video-extensions` commit `ad4f4d63` (`feature=lens-af`).
Background: `Erlla/sony-a7m4-custom-firmware` (`methods/05-third-party-lens-af/`).

## Verified site (`cpapp-b.bin`, load base `0x108000`)

| Field | Value |
|---|---|
| Firmware | `ILME-FX2` `1.01` |
| `cpapp-b.bin` SHA-256 | `eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29` |
| Classifier VA (`UpdateModelIdFilter`) | `0xb37796` (2 callers) |
| Getter VA (`IsModelIdFiltered`) | `0xb377d8` (13 callers) |
| Filter flag VA | `0x19c143a` |
| Config byte VA | `0x131a597` |
| Aligned 4-byte DMA site | `0xb377d8` (file offset `0xa2f7d8`, mode `entry`) |
| Stock / Patched hex | `41f23a40` -> `00207047` |

Note: this newer BIONZ XR firmware has **13** call sites to `cp_Mount_IsModelIdFiltered` (vs 12 on earlier gen-2 bodies). The 13th caller is an E-mount (`mount_type == 4`) capability gate that returns `0` when `IsModelIdFiltered() == 1 && state >= 1 && !(rec[0x51] & 0x80)` and `1` otherwise; returning `0` matches first-party Sony lens behavior at all 13 call sites.

## Built helpers

| Level | File | Size | SHA-256 |
|---|---|---:|---|
| 16 (apply) | `windows/tools/camera_tests/CT6_memory_read_check/helper_fx2/libJit_fx2_level16_lensaf_fx2_v1.so` | 16304 | `4f663fb663b81f87a803c9dfd598d4c5a6d6314862e897fd1d11005578708b12` |
| 17 (put back) | `windows/tools/camera_tests/CT6_memory_read_check/helper_fx2/libJit_fx2_level17_lensaf_fx2_v1.so` | 16320 | `e4a3959e1f27b7fb21cbaa9734ea1678c17c78a1884bab852ffeaa4d2d459220` |

## Scope and safety

- Single atomic 4-byte aligned DMA write, strictly within one 64-byte cache line.
- Non-overlapping bracketing guards verify exact firmware bytes before any write.
- Classifier (`UpdateModelIdFilter`) is untouched and continues recording the raw `model_id >= 0xC000 && (model_id & 0xFFF) != 0xFFF` classification in RAM.
- This bypasses Mechanism 1 (the numeric lens-ID compatibility filter) only. It does not remove separate category/capability/profile-based AF range gates.
- No physical AF speed, tracking, or burst claims are made until tested on real hardware.
