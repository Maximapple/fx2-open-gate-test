# FX2 1.01 One-Button Dual Base ISO Toggle (`dualbaseiso_fx2_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware. FX2 `1.01` only.**

Volatile RAM-only patch for Sony ILME-FX2 firmware `1.01` (`appFw.so`, SHA-256 `b111be7d3cc36bd031e8a67e36d2b870d6833c1c8326a5b26b72e1b38619a17f`). No flash, NAND, `Backup.bin`, or bootloader files are modified; a 10-second battery pull (cold boot) or `q38` putback restores stock behavior.

## Behavior

- **Active mode**: Movie mode (`*appfw_system_mode() == 3`) when Cine EI is **not** active (`*log_shooting not in (2, 3)`).
- **Triggers**:
  - Physical **Trash / Delete** button (`0x02030000` ON / `0x02030001` OFF / `0x02030002` REPEAT), or
  - Any Custom Key remapped to **Switch Base ISO** (`EVENT_FUNC_CUSTOM_BASE_ISO_SELECT_ON` `0x021A005B` / `_OFF` `0x021A005C`).
- **Toggle rule**: Reads current Movie/shared ISO property (`get_is_separate_movie_iso() ? *get_movie_iso_prop() : *get_iso_prop()`). If at Low Base ISO (`800`, enum `0x0E`), switches to High Base ISO (`4000`, enum `0x15`); otherwise switches to `800` (`0x0E`). Swallows the trigger event (`KEY_NONE`).
- **Pass-through**: Stills (`mode == 2`), Playback (`mode == 4`), and active Cine EI (`log_shooting in (2, 3)`) pass straight through untouched.
- **Zero-NVRAM guarantee**:
  - Skips `write_backup_shadow` (`0x01F3E0F4` at `0x0297B854` and `0x0297B894`) while inside toggle (`state.in_toggle == 1`).
  - Hooks `Backup_write` thread & wrapper sites (`0x03949A98` / `0x03949AE4`, disjoint from `Backup_write@PLT` at `0x019915C0`) to suppress `BKID_APP_SETTING_ISO_SENSITIVITY` (`0x02CF0331`) and `BKID_APP_SETTING_ISO_SENSITIVITY_MOVIE` (`0x02CF0E16`) once toggled (`state.active == 1`).
- **RX cave / RW state**:
  - RX cave `0x01980000..0x01980800` (85 dead `.rela.dyn` `R_AARCH64_ABS64` 0-addend records).
  - RW state `0x0A049C00..0x0A049C40` (inside `PT_LOAD[1]` zero-BSS page `0x0A049000..0x0A04A130`).
  - Pinned steps `q36` (check), `q37` (apply), `q38` (putback).

## Pinned Helper Libraries

| Step | File | Size | SHA-256 |
|---|---|---:|---|
| `q36` | `libJit_fx2_q36.so` | 17192 B | `b63e520ef945378df3ad49df2878e9f22315922e40c9e81b5ace7eb68cceeb2f` |
| `q37` | `libJit_fx2_q37.so` | 18744 B | `13d83a5cfd1629368de7f089334f2a8f24bc937829f352aa75f0146074449898` |
| `q38` | `libJit_fx2_q38.so` | 18776 B | `c591f2b2c144c39952df8bf02c4d54f1fddd4e41f0e074d69d128f3dcb63d8de` |
