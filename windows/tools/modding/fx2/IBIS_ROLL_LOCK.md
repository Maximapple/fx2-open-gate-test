# FX2 `ibisroll_fx2_v1`: 4-Axis Anamorphic IBIS Roll Lock

**OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Ports `ibisroll_zv_v1` to **Sony FX2 (`ILME-FX2`, firmware 1.01)** (`cpapp-b.bin` SHA-256 `eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29`).

## FX2 1.01 Finding

Unlike ZV-E1 (`0x00a9cd60`), stock FX2 `cpapp-b.bin` **already stubs Roll-to-XY crosstalk** at `0x00b49d8e` (`movs r2, #0; strh r2, [r0]; strh r2, [r1]; bx lr`), so only **3 aligned 4-byte RAM words** (`i16` apply / `i17` put back) are needed:

1. `0x00b49520`: `06d005b0` -> `00bf05b0` (`beq #0xb49530` -> `nop` in Roll filter `0x00b494cc`, forcing fall-through to Roll reset `0x00b49cd0`).
2. `0x00b49d9c`: `8a100068` -> `8a100020` (`ldr r0, [r0]` -> `movs r0, #0` in `get_roll_out` `0x00b49d96`).
3. `0x00b49da8`: `9610b0f9` -> `96104ff0` (`ldrsh.w r0, [r0]` -> `mov.w r0, #0` in `get_roll_angle` `0x00b49da2`).

Pitch, Yaw, and X/Y stabilization remain untouched.

## Steps (`LEVELS["i"] = 5500`)

- `i16` (`5516`, `libJit_fx2_ibis16.so`): Apply all 3 sites (5 guards, 16-byte spans) via DMA + read-back.
- `i17` (`5517`, `libJit_fx2_ibis17.so`): Put back all 3 sites to stock 5-axis IBIS.
