# FX2 `xml3x2_fx2_v1`: Scoped 3:2 NRT XML Sidecar + Long-GOP AVC Level Polish

**OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Ports `xml3x2_zv_v1` to **Sony FX2 (`ILME-FX2`, firmware 1.01)** (`libmpr.so` SHA-256 `c749bfaf0bf66421509870458c26ba89599083bdc08f2d6d36c2e8cb30ef2950`).

## Patch Layout (`libmpr.so` `PT_LOAD[0]`)

- **`.rela.dyn` cave (`0x69dd8..0x69e2c`, `84 B` within `0x69dd8..0x69e38` 96B window)**:
  Reads `COMB_WH = 0x2cdc5c` (`g_videoParamComb[0] + 4`). Only when stock video dimensions are `3840x2160` (`[x20, #0x5c] == 0xf00`, `[x20, #0x5e] == 0x870`) AND open gate sets `COMB_WH.height > 2160` (`3840x2560`, `4224x2816`, `5760x3840`, `6912x2880`, ...), writes `[x29, #0x70] = og_w`, `[x29, #0x74] = og_h`, and `[x29, #0x78] = 0` (omits bogus `aspectRatio="16:9"`). Stock `1080p`, `720p`, and stock `16:9 4K` execute untouched.
- **Long-GOP AVC level (`SITE_LVL_AVC = 0x21ef9c`)**: `20040054` (`b.eq #0x21f020`) -> `22040054` (`b.hs #0x21f020`) in `CalcCodecLevel` so `h >= 2160` uses L5.1/L5.2/L6.0 while `1080p`/`720p` remain L4.0-L4.2.
- **Hook (`HOOK_NRT = 0x24f7a4`, committed LAST on apply / restored FIRST on put back)**: branches to `0x69dd8` and returns to `HOOK_NRT_RET = 0x24f7bc`.

## Steps (`LEVELS["x"] = 5300`)

- `x19` (`level 5319`, library `libJit_fx2_xml19.so`, compiled `-DLEVEL=37 -DPB_H=...`): Apply cave, AVC level, and hook LAST via `/proc/self/mem`.
- `x20` (`level 5320`, library `libJit_fx2_xml20.so`, compiled `-DLEVEL=38 -DPB_H=...`): Put back hook FIRST, then AVC level and cave.
