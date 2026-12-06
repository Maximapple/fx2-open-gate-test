# cardspeed_off_fx2_v1 (`F18` / `F19` / `F20`)

**OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01). Volatile RAM only (cold boot restores stock).**

## What it does

Disables the "card too slow" inhibit bits inside `RateCheck::GetMediaTransferRateInh` (`libmpr.so` + `0x1056c4`) while preserving the `0x400` refusal when a format/rate combination is missing from Sony's tables:

- `0x105804`: `str w0, [x19]` (`600200b9`) -> `nop` (`1f2003d5`) — covers Class 10 (`0x800`) and V30 (`0x1000`).
- `0x1058a4`: `str w0, [x19]` (`600200b9`) -> `nop` (`1f2003d5`) — covers V60 (`0x2000`), V90 (`0x4000`), and CFexpress VPG200/VPG400 (`0x8000`).
- Guard range: `0x1056a4..0x105920` (636 bytes: compare helper `0x1056a4` + full `RateCheck::GetMediaTransferRateInh`), plus the 64-byte ELF header of `libmpr.so`.

## Disjointness from Wave 1 `cardspeed400_fx2_v1` (`c36` / `c37` / `c38`)

- Wave 1 `cardspeed400_fx2_v1` patches `0x105884`, `0x105894`, and `.rodata` bitrate tables.
- Wave 3 `cardspeed_off_fx2_v1` (`F18` / `F19` / `F20`) patches only `0x105804` and `0x1058a4`.
- Both guard the full `0x1056a4..0x105920` window, so if either one is already active in memory, the other refuses cleanly with zero writes.

## Steps & build

- `F18` (`libJit_fx2_F18.so`): read-only check (`cardspeed-check`).
- `F19` (`libJit_fx2_F19.so`): apply (`cardspeed`, preceded by `F18`).
- `F20` (`libJit_fx2_F20.so`): put back in reverse order (`cardspeed-putback`).
- CLI flag: `--cardspeed` appends `F18, F19` (or prepends `F20` on `putback*`) to open-gate plans.

## Offline emulation

- `build_cardspeed_fx2.py`: Unicorn AArch64 threshold scan across all 6 chains + `0x400` path (`ALL PASS`).
- `emu_cs_fx2.py`: Full ELF constructor emulation in Unicorn AArch64 (`29 checks, 0 failed`), including guard/ELF-header byte-by-byte mutation refusal, mutual refusal against altered `0x105884`, write rollback, and post-apply/post-putback semantic verification.
