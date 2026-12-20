# FX2 (ILME-FX2) 1.01 Start-Up Loader (`fx2boot_v2`)

> **Status: `OFFLINE-EMULATED ONLY`.**
> This build (`fx2boot_v2`) has **not** been run on a real ILME-FX2 camera.
> Before any flash install, `AGENTS.md` §5 requires:
> 1. Full WSL/QEMU emulation (§5.1–§5.5) on the exact SHA-256 files to be installed.
> 2. RAM-only camera test via `SD30` over USB (§5.6).
> 3. Explicit owner approval for this specific install (§5.7).

> **Warning about legacy `upstream/sdboot-loader` (`265573c`):**
> The earlier shell-based FX2 loader (`fx2boot_v1`, `fx2boot.sh`) is **CRITICAL non-compliant** with `AGENTS.md` §§3–5
> (executes `busybox sh`, skips cold boot and checks `off` inside the hook, lacks Rules A/B/C, uses `date +%s`, stores `/plan`
> on flash, and overwrites files under an active `/etc/ld.so.preload`). **Do not install or reinstall `fx2boot_v1`.**

## Overview

`fx2boot_v2` ports the hardened C-helper architecture to **ILME-FX2 1.01** (`45002_02.2025101101`):

- **`fx2boot_hook.so`**: freestanding AArch64 shared object (zero `DT_NEEDED`). Atomically claims `/tmp_wbshd/fx2boot.g<n>` (`O_CREAT | O_EXCL`), double-forks, verifies SHA-256 of every file in `/etc/fx2boot/` against its compiled-in manifest, and execs the static helper. Contains zero Rule A/B/C/SD/`off` logic (Rule E).
- **`fx2boot_helper`**: static freestanding AArch64 binary (no `PT_INTERP`, no `PT_DYNAMIC`, so `/etc/ld.so.preload` is never loaded into it). Runs Rules A, B, C, E before any step.
- **`fx2boot_cp.so`**: soname `libsencore.so`; provides `_Z9dmm_allocjPj`, `_Z8dmm_freej`, and `sen_dma_transfer` matched byte-for-byte against FX2 1.01 `libsencore.so` (`emu/emu_fx2cp_diff.py`).
- **`fx2boot_fs.h`**: read-only FAT16 (2-byte chain) / FAT32 / exFAT (`NoFatChain` flag `0x02`) SD settings reader using `/dev/mmcb1` and `/dev/mmcb` (`O_RDONLY | O_NOFOLLOW`, 512-byte read probe, zero mount syscalls). Never reads `/dev/mmcb-char`.
- **`libJit_fx2_SD61.so`**: read-only check (`fx2read_v5`) adapted to run outside `im.elf` via `/proc/<pid>/maps` and `/proc/<pid>/mem` (`fx2#16`).
- **`libJit_fx2_SD60/62..67.so`**: encoder-side check/apply/put-back steps adapted to run outside `im.elf` (`AVCAM_PHYS=0x401000000UL`).
- **Pinned FX2 1.01 coprocessor steps**: `L13`, `H5`, `P5`, `L5`, `L16`, `S16`, `K5`, `J5`, `K16` (copied byte-for-byte from `helper_fx2/` and verified against `fx2_run.py`).

## SD Card Settings File (Rule 4)

At power-on, the plan name is read **only** from the SD card (data only, max 256 bytes, exact byte-length match rejecting embedded NULs):

1. `FX2BOOT/SETTINGS.TXT`
2. `FX2BOOT.TXT` (root fallback)

Compiled-in plans (`fx2boot_plan.json`):

- `check` — read-only `SD61` outside `im.elf`
- `og2560` — `L13 H5 L16 SD62 S16` (put-back: `SD63`)
- `og2560pal` — `L13 P5 L16 SD62 S16` (put-back: `SD63`)
- `og2560nometa` — `L13 H5 L16 SD66 S16` (put-back: `SD63`)
- `squeeze` — `SD63 L13 L5 S16` (put-back: `SD63`)
- `og57` — `L13 K5 K16 SD64 S16` (put-back: `SD65`)
- `og57pal` — `L13 J5 K16 SD64 S16` (put-back: `SD65`)
- `og57nometa` — `L13 K5 K16 SD67 S16` (put-back: `SD65`)

Unrecognized content, oversized files, or a card without a settings file cause stock operation and **do not** trigger removal.

## Self-Removal (Rules A–C)

To uninstall manually with no computer attached: **battery out, SD card out, power on; twice.**
Removal always unlinks `/etc/ld.so.preload` (and `.new`) + `fsync("/etc")` **first**, then deletes `/etc/fx2boot/*` and `/etc/fx2boot`.

## Kit Steps (`fx2_run.py`)

- `SD1..SD21`: stage payload files to RAM (`/tmp_wbshd/fx2boot`) — RAM only
- `SD50..SD57`: choose plan on RAM disk for `SD30` — RAM only
- `SD30`: run `fx2boot_helper` once from RAM (`now`) — RAM only
- `SD42`: read-only status (includes concise `fx2#16` `!!`/`DIFFERS`/` OTHER`/`NOT READY` diagnostic lines)
- `SD40`: install on flash (requires `--writes-memory --writes-flash`, refuses `suspend_stats == 0`, unlinks `/etc/ld.so.preload` first)
- `SD41`: uninstall from flash (requires `--writes-memory --writes-flash`, unlinks `/etc/ld.so.preload` first)
- `SD58` / `SD59`: set / clear `/etc/fx2boot/off` (requires `--writes-memory --writes-flash`)

## Verification

```sh
FX2_DEV=/path/to/0700_part_image/dev python3 -B build_fx2boot.py
python3 -B update_runner.py
python3 -B pins_for_runner.py --check
FX2_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_fx2cp_diff.py
python3 -B emu/emu_fx2read_out.py
FX2_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_fx2boot.py
FX2_DEV=/path/to/0700_part_image/dev pytest tests/test_sdboot_rules_fx2.py -v
```
