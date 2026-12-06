# FX2 `cardspeed400_fx2_v1`: Tiered Safe V30 / V60 Card-Speed Cap (`<= 400 Mbps`)

**OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Ports `cardspeed400_s3_v1` to **Sony FX2 (`ILME-FX2`, firmware 1.01)** (`libmpr.so` SHA-256 `c749bfaf0bf66421509870458c26ba89599083bdc08f2d6d36c2e8cb30ef2950`).

## Behavior (verified in Unicorn AArch64 emulation)

- **Allows `<= 400 Mbps` profiles on UHS-I V30 and UHS-II V60 cards** by patching:
  - `0x105884` inside `RateCheck::GetMediaTransferRateInh` (`0x1056c4`, 604 B): `mov w0, #0x190` (`400`) -> `mov w0, #0x78` (`120` Mbps minimum threshold for `rateClass == 3`).
  - `0x105894`: `cset w1, eq` -> `mov w1, #1` (allows UHS-I V30 as well as UHS-II V60 on `rateClass == 3`).
  - `DATA_SITES` (8 bytes in `PT_LOAD[1]`, `DATA_DELTA = 0x10000`): shifts single-slot `<= 300 Mbps` XAVC S-I 4K (`24p 240M`, `25p 250M`, `30p 300M`) and XAVC S-I HD (`24p 89M`, `25p 93M`, `30p 111M`, `50p 185M`, `60p 222M`) from `rateClass 4` to `3`.
- **Keeps unsafe profiles blocked**:
  - Class 10 cards (`80 Mbps`) remain blocked for `rateClass >= 2`.
  - XAVC S-I 4K `50p 500M`, `60p 600M`, `dual=1`, and S&Q 4K 120p (`1000M–1200M`) remain untouched at `rateClass 4`/`5` and stay blocked on V30/V60 (and V90 for `1200M`/`dual=1`).
  - Unknown settings remain blocked (`0x400`).

## Steps (`LEVELS["c"] = 5400`)

- `c36` (`level 5436`, library `libJit_fx2_c36.so`): Read-only guard + site check (`READY` / `APPLIED` / `NOT READY`).
- `c37` (`level 5437`, library `libJit_fx2_c37.so`): Apply via `/proc/self/mem` (code sites first, then data sites) with read-back and full rollback.
- `c38` (`level 5438`, library `libJit_fx2_c38.so`): Put back via `/proc/self/mem` (data sites first, then code sites).

## Verification

- `build_cardspeed400_fx2.py`: Verified 71 end-to-end `RateCheck::GetMediaTransferRateInh` matrix cases in Unicorn (stock vs patched).
- `emu_cs400_fx2.py`: Verified full AArch64 ELF constructors in Unicorn (`c36`, `c37`, `c38`) with strict `UC_PROT_READ` `.rodata` protection, partial-state idempotency, guard-mismatch refusals across the guard bytes, write-failure rollbacks, and end-to-end `RateCheck::GetMediaTransferRateInh` on `c37`-applied / `c38`-restored pages.
