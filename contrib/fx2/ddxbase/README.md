# FX2 `ddxbase_fx2_v1`: Open-Gate Dead/Hot-Pixel `0x8000` BASE Lookup

**OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Ports `ddxbase_zv_v1` to **Sony FX2 (`ILME-FX2`, firmware 1.01)** (`cpapp-b.bin` SHA-256 `eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29`, MMU `XN=0` `.text < 0x00ccd000`, `.rodata >= 0x00ccd000`).

## FX2-Specific Differences vs ZV-E1

1. **Backup slot pointer register**: At `0x00950b44` (`ldr r4, [r7, #0xc]; mov r1, r6; mov r2, r4; bl #0x950df2`), FX2 holds the Backup-slot pointer in **`r4`** (on ZV-E1 it was `sb`). The cave passes `mov r2, r4` to `FN_LOOKUP_DESC = 0x00950df2`.
2. **PAL open-gate drive mode support**: `bic.w r0, r0, #0x2000` masks the bit-13 flag and matches **`0x0880`/`0x2880`** (PAL 25p/50p) in addition to `0x08c0`/`0x28c0` and `0x0820`/`0x2820` whenever `rect_h > 2408`.
3. **MMU `XN=0` cave placement**: `0x00cccf40..0x00cccfb4` (`116` bytes / `29` words), strictly below `0x00ccd000`. All Thumb-2 emulation maps `.rodata >= 0x00ccd000` with `UC_PROT_READ` ONLY.

## Steps (`LEVELS["d"] = 5100`, `LEVELS["e"] = 5200`)

- `d16` (`5116`, `libJit_fx2_ddx16.so`): Write 29 dead-zero cave words `0x00cccf40..0x00cccfb0` (unreachable until `e16`).
- `e16` (`5216`, `libJit_fx2_ddxc16.so`): Atomic 4-byte commit at `0x00950b70` (`2b463ef6` -> `7cf3e6b9`).
- `e17` (`5217`, `libJit_fx2_ddxc17.so`): Put back atomic commit word at `0x00950b70` FIRST.
- `d17` (`5117`, `libJit_fx2_ddx17.so`): Zero the 29 cave words SECOND.
