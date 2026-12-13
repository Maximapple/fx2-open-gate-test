# suppress_popups (FX2 1.01 — Erlla Method 13)

**Status:** OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Two independent 100% volatile RAM-only `appFw.so` step modules (zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes):

1. **`hs10bit_fx2_v1`** (`HS36` check / `HS37` apply / `HS38` putback — 31 sites, 124 bytes):
   Suppresses *"A corresponding environment is required for playback of movies recorded in XAVC HS 4:2:2 10bit."* (`0x44e` → `0x4bb` `CAUTION_ID_NO_CAUTION_DISPLAY`) across Rec Setting (`0x01dd84dc`), File Format `0xe8` (`0x01ddb234`), 12 menu/Fn/S&Q/Timelapse caution getters (`0x01f6f7a8..0x01f6fd4c`), and 17 Recording Setting `.data.rel.ro` (`seg1`) option-row `caution_id` fields (`va 0x05a88438..0x05abe4b0`, `file_off 0x05a78438..0x05aae4b0`).
   - **Behavior:** `hs10bit` takes effect **immediately in RAM**; a cold boot (battery out 10 s) or `HS38` putback restores stock.

2. **`ntscpal_fx2_v1`** (`SP36` check / `SP37` apply / `SP38` putback — 2 sites, 8 bytes):
   Patches both conditional branches (`0x023aa0f8`, `0x023aa650`) in `rep_boot_controller::init` to skip `"Running on NTSC."` (`0x36c`) / `"Running on PAL."` (`0x374`) modal popups.
   - **Behavior:** `ntsc-pal` applies to **warm standby/resume cycles only** (not cold boot, because a cold boot reloads `appFw.so` from flash).

## CLI Usage

```sh
# Check both (read-only, HS36 + SP36)
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py --suppress-popups-check

# Apply individually or together (RAM-only, HS37 / SP37)
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py --suppress-hs10bit-only
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py --suppress-ntsc-pal-only
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py --suppress-popups-only --popup-mode both

# Put back (HS38 / SP38)
python windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py --suppress-popups-putback
```
