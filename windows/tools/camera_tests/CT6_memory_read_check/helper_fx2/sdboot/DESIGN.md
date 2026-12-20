# DESIGN: `fx2boot_v2` (ILME-FX2 1.01)

> **Status: `OFFLINE-EMULATED ONLY`.** Not run on hardware. Full WSL/QEMU emulation (§5.1–§5.5), RAM-only camera test (§5.6),
> and explicit owner approval (§5.7) are required before any flash install.

## Architecture & Compliance with `AGENTS.md` §§1–5

`fx2boot_v2` replaces the legacy shell-based `fx2boot_v1` (`upstream/sdboot-loader`, `265573c`) with the hardened freestanding
C-helper design shared across the camera family.

| Rule | Implementation |
|---|---|
| §1 Allowed actions | Read anything; write own RAM files under `/tmp_wbshd`; write camera memory only via SHA-256-pinned step libraries; create/delete empty counters (`nosd`, `try1`, `try2`); self-remove (`ld.so.preload` first, then `/etc/fx2boot/*`). |
| §2 Unreachable | Zero `busybox sh`, zero `/plan` on flash, zero mounts, zero format/partition tools, zero raw block writes, zero boot-config writes, zero `date +%s`/clock claims. |
| Rule A | 2 consecutive cold boots (`suspend_stats == 0`) with no readable SD block node (`/dev/mmcb1`, `/dev/mmcb`, 512-byte `pread` probe) remove loader. `/dev/mmcb-char` is never tested. Card present without settings file clears `nosd` and never removes. |
| Rule B | Empty attempt counters (`try1`, `try2`) created before the first step (including read-only `check` and `run_off_putback()`), cleared only after the exact same `im.elf` process (PID + `/proc/<pid>/stat` `starttime` when readable) stays up 60 s (`12 * 5 s`). Two uncleared attempts trigger removal on next start. |
| Rule C | `ctr_check()` validates `lstat` regular file, size 0, `O_RDWR | O_NOFOLLOW`, 0-byte read. `ctr_dir_healthy()` checks `sys_access(FLASH, R_OK | W_OK)` and scans for stray `try*`/`nosd*`/`attempt*`/`coldboot*` files. `MODE_INSTALL` unlinks stale counters. Any doubt triggers self-removal. |
| Rule D | Atomic `O_CREAT | O_EXCL` claim `/tmp_wbshd/fx2boot.g<n>` in hook + atomic `/tmp_wbshd/fx2boot.lock.<n>` in helper. Duplicate helper triggers self-removal when `on_flash`. Zero clock/uptime claim comparisons. `BROKEN_CLAIM` build flag verifies §5.3. |
| Rule E | `fx2boot_hook.c` performs only claim + double-fork + manifest SHA-256 check + exec static `fx2boot_helper`. It never skips cold boots and never checks `off`, counters, or SD card. |
| Reinstall safety | `SD40` (`MODE_INSTALL`) refuses `suspend_stats == 0`, unlinks `/etc/ld.so.preload` and `.new` + `fsync("/etc")` and verifies absence BEFORE copying any file to `/etc/fx2boot`, clears stale counters, SHA-256-verifies every file, `fsync("/etc/fx2boot")`, and writes `/etc/ld.so.preload` last. |
| H-1 | `clean_ram_marks()` is guarded by `if (!g_is_now)` so USB `MODE_RUN` never deletes the live boot's claim or lock files. |
| Rule 4 | SD card settings (`FX2BOOT/SETTINGS.TXT` or `FX2BOOT.TXT`) capped at 256 bytes, parsed read-only from FAT16 (2-byte chain) / FAT32 / exFAT (`NoFatChain` bit `0x02`), matched with exact byte-length check rejecting embedded NULs. Unrecognized input behaves as absent without removal. |
| `fx2#16` | `SD61` reads `im.elf`'s `/proc/<pid>/maps` and `/proc/<pid>/mem`. `SD42` (`MODE_STATUS`) prints concise `!!`/`DIFFERS`/` OTHER`/`NOT READY` lines (capped at 24 + omitted count), and `fx2boot_helper` logs up to 6 diagnostic lines for read-only plans. |

## Hardware Addresses Verified Against FX2 1.01 Firmware

- `/version.txt`: `45002_02.2025101101`
- `AVCAM_PHYS`: `0x401000000UL`
- `libsencore.so` (matched byte-for-byte in `emu/emu_fx2cp_diff.py`):
  - `_Z9dmm_allocjPj`: `0xeda0`
  - `_Z8dmm_freej`: `0xefa4`
  - `_Z20sen_control_cache_cpimj`: `0x13b9c`
  - `sen_dma_transfer`: `0x13d90`
  - `Q_DMM`: `0x0061003c`, `Q_CACHE`: `0x928a0770`, `/dev/pcidma` ioctl: `0x40185001`
- SD block nodes: `/dev/mmcb1`, `/dev/mmcb` (never `/dev/mmcb-char`).
