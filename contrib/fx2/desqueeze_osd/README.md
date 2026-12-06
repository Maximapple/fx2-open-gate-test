# desqueeze_af_fx2_v1 (`DA43` / `DA44` / `DA45`)

**OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01). Volatile RAM only (cold boot restores stock).**

## Why only `desqueeze_af_fx2_v1` is needed on ILME-FX2 (`1.01`)

Unlike FX3 (`7.02`), whose firmware only ships 4 de-squeeze ratios (`1.3x`, `1.5x`, `1.65x`, `2.0x`), FX2 `1.01` `cpapp-b.bin` (`0x1fa0c0`, `0x1fa728`) natively supports codes `1..5` (`1.3x`, `1.5x`, `1.65x`, `1.8x`, `2.0x`), and `origin/main` already provides `U37` (`dsqmenu_fx2_v1`) with `3:2`, `2:1`, `2.25:1`, `2.39:1`, `2.55:1 (1.7x)`, and `1.33V..1.7V`. Therefore, no additional ratio expansion (`anamorphic_17_18x`) is needed on FX2.

What FX2 `1.01` still misses is AF / RemoteSend / Tracking frame gate acceptance (`cpActAfWindow`, `cpActAfWindowRemoteSend`, `cpActTrackingFrame`): stock firmware checks all 4 normalized coordinates `{x_left, y_top, x_w, y_h}` against fixed tables (`0xf796d4`, `0xf7974c`, `0xf797c4`) within ±5 px, causing focus, tracking, and RemoteSend boxes to fail (`return 0`) whenever vertical de-squeeze, 3:2 HDMI pillarboxing (`1620x1080`), or Cinema OSD letterbox is active.

## What `desqueeze_af_fx2_v1` does (117 sites / 10 guards)

- Cave at `0x00ccc700..0x00ccce00` (guarded by `0x00ccc6f0`, strictly `< 0x00ccd000` `.rodata` XN boundary and `< 0x00cccf30` Wave 1 `ddxbase`), zero overlap with `S16` (`lcd32dsq_fx2_v1`), `U37` (`dsqmenu_fx2_v1`), or `HM` (`hdmi32*`).
- Hook 1 (`0x128520` inside `cpActAfWindow`, 4B aligned): preserves `r6` from `0x6a14da` (`0` = LCD, `1` = EVF, `2` = HDMI `8`); checks exact X bounds on LCD/EVF (`r6 != 2`, or stock 2.0x 4:3 centre crop) while permitting centered de-squeezed/letterboxed Y spans (`y >= -5`, `h >= 160`, `y + h <= 485`), and accepts valid 3:2 / de-squeezed rects on HDMI (`r6 == 2`: `x >= -5`, `y >= -5`, `w >= 160`, `h >= 160`, `x + w <= 645`, `y + h <= 485`).
- Hook 2 (`0x128e28` inside `cpActAfWindowRemoteSend`, 4B aligned): forces `r6 = 0` (RemoteSend is non-HDMI) and shares the gate via `d_check_common_mapped`.
- Hook 3 (`0x129934` inside `cpActTrackingFrame`, 4B aligned): queries `0x6a14da(obj)` via `r8 - 0x4d8` to set `r6 = 2` iff HDMI (`8`), then shares the gate via `d_check_common_m1`.
