#!/usr/bin/env python3
"""Generate hs10bit_fx2_v1 and ntscpal_fx2_v1 design JSONs, PB_H headers, and libJit_fx2_{HS,SP}{36,37,38}.so for ILME-FX2 1.01.

Implements Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  1. hs10bit_fx2_v1 (HS36/HS37/HS38, 31 sites, 124 bytes: 14 seg0 + 17 data .data.rel.ro): suppresses XAVC HS 4:2:2 10bit
     playback environment caution 0x44e -> 0x4bb (CAUTION_ID_NO_CAUTION_DISPLAY). Takes effect immediately in RAM.
  2. ntscpal_fx2_v1 (SP36/SP37/SP38, 2 sites, 8 bytes): skips "Running on NTSC." (0x36c) / "Running on PAL." (0x374)
     modal checks in rep_boot_controller::init. Applies to warm standby/resume cycles only (not cold boot).

Zero flash, NAND, Backup.bin, or sdboot-loader writes.
OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.

Usage:
  python build_suppress_popups_fx2.py [--appfw PATH] [--compile]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"
PB_C = HERE / "suppress_popups_pb.c"

APPFW_SHA256 = "b111be7d3cc36bd031e8a67e36d2b870d6833c1c8326a5b26b72e1b38619a17f"
SEG1_DELTA = 0x10000
RODATA_START = 0x3A535E0

NTSCPAL_PATCHES = [
    ("NTSCPAL-boot-1", 0x023AA0F8, 0x023AA0F8, "b4050034", "2d000014", "rep_boot_controller::init", "cbz w20, #0x23aa1ac -> b #0x23aa1ac (skip NTSC/PAL modal 1)"),
    ("NTSCPAL-boot-2", 0x023AA650, 0x023AA650, "74040034", "23000014", "rep_boot_controller::init", "cbz w20, #0x23aa6dc -> b #0x23aa6dc (skip NTSC/PAL modal 2)"),
]

NTSCPAL_GUARDS = [
    (0x00000000, 0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x023AA0E8, 0x023AA0E8, 16, "7ea4d797140040b9e00313aae6f13794", "rep_boot_controller::init NTSC/PAL site 1 pre-guard"),
    (0x023AA0FC, 0x023AA0FC, 16, "a0af40b9e00400341f040071e0040054", "rep_boot_controller::init NTSC/PAL site 1 post-guard"),
    (0x023AA640, 0x023AA640, 16, "28a3d797140040b9e00313aa90f03794", "rep_boot_controller::init NTSC/PAL site 2 pre-guard"),
    (0x023AA654, 0x023AA654, 16, "a0af40b9600300341f040071a0030054", "rep_boot_controller::init NTSC/PAL site 2 post-guard"),
]

HS10BIT_OPTION_ROW_FOFFS = (
    0x05A78438, 0x05A785A8, 0x05A78888, 0x05A789F8,
    0x05A851D0, 0x05A85340, 0x05A8F9F8, 0x05A8FB68,
    0x05A8FE48, 0x05A8FFB8, 0x05A99180, 0x05A992F0,
    0x05AA0870, 0x05AA6848, 0x05AA69B8, 0x05AAE340,
    0x05AAE4B0,
)

HS10BIT_PATCHES = [
    ("HS10-rec-branch", 0x01DD84DC, 0x01DD84DC, "e1020037", "17000014", "RecSettingSelect", "tbnz w1, #0, #0x1dd8538 -> b #0x1dd8538 (skip 0x44e push)"),
    ("HS10-fmt-branch", 0x01DDB234, 0x01DDB234, "41040054", "22000014", "FileFormatSelect", "b.ne #0x1ddb2bc -> b #0x1ddb2bc (skip 0x44e push on 0xe8)"),
    ("HS10-get-1",  0x01F6F7A8, 0x01F6F7A8, "c1898052", "61978052", "caution_getter_1",  "mov w1, #0x44e -> mov w1, #0x4bb"),
    ("HS10-get-2",  0x01F6F8E8, 0x01F6F8E8, "d4898052", "74978052", "caution_getter_2",  "mov w20, #0x44e -> mov w20, #0x4bb"),
    ("HS10-get-3",  0x01F6F9E4, 0x01F6F9E4, "d4898052", "74978052", "caution_getter_3",  "mov w20, #0x44e -> mov w20, #0x4bb"),
    ("HS10-get-4",  0x01F6FA20, 0x01F6FA20, "c0898052", "60978052", "caution_getter_4",  "mov w0, #0x44e -> mov w0, #0x4bb"),
    ("HS10-get-5",  0x01F6FA6C, 0x01F6FA6C, "c0898052", "60978052", "caution_getter_5",  "mov w0, #0x44e -> mov w0, #0x4bb"),
    ("HS10-get-6",  0x01F6FACC, 0x01F6FACC, "c0898052", "60978052", "caution_getter_6",  "mov w0, #0x44e -> mov w0, #0x4bb"),
    ("HS10-get-7",  0x01F6FB1C, 0x01F6FB1C, "c0898052", "60978052", "caution_getter_7",  "mov w0, #0x44e -> mov w0, #0x4bb"),
    ("HS10-get-8",  0x01F6FB58, 0x01F6FB58, "c1898052", "61978052", "caution_getter_8",  "mov w1, #0x44e -> mov w1, #0x4bb"),
    ("HS10-get-9",  0x01F6FBE8, 0x01F6FBE8, "d3898052", "73978052", "caution_getter_9",  "mov w19, #0x44e -> mov w19, #0x4bb"),
    ("HS10-get-10", 0x01F6FCC0, 0x01F6FCC0, "c0898052", "60978052", "caution_getter_10", "mov w0, #0x44e -> mov w0, #0x4bb"),
    ("HS10-get-11", 0x01F6FD10, 0x01F6FD10, "c0898052", "60978052", "caution_getter_11", "mov w0, #0x44e -> mov w0, #0x4bb"),
    ("HS10-get-12", 0x01F6FD4C, 0x01F6FD4C, "c1898052", "61978052", "caution_getter_12", "mov w1, #0x44e -> mov w1, #0x4bb"),
    *[
        (f"HS10-opt-{idx}", foff + SEG1_DELTA, foff, "4e040000", "bb040000", "option_row_table", "option-row caution_id 0x44e -> 0x4bb")
        for idx, foff in enumerate(HS10BIT_OPTION_ROW_FOFFS, 1)
    ],
]

HS10BIT_GUARDS = [
    (0x00000000, 0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x01DD84CC, 0x01DD84CC, 16, "a11480d20108a0f22124d79ae10321aa", "Rec Setting hs10bit pre-guard"),
    (0x01DD84E0, 0x01DD84E0, 16, "c0898052e30314aaa2130191a1030191", "Rec Setting hs10bit post-guard"),
    (0x01DDB224, 0x01DDB224, 16, "57f92d94e00314aa4bc62a94dfa20371", "File Format 0xe8 pre-guard"),
    (0x01DDB238, 0x01DDB238, 16, "c089805275e20591b7030191a04300b9", "File Format 0xe8 post-guard"),
    (0x01F6F798, 0x01F6F798, 16, "e00313aa947e00513bdc48949f060071", "caution getter 1 pre-guard"),
    (0x01F6F8D8, 0x01F6F8D8, 16, "e00313aaecdb48949f12007140598052", "caution getter 2 pre-guard"),
    (0x01F6F9D4, 0x01F6F9D4, 16, "bf1a007160000054bf32007181f8ff54", "caution getter 3 pre-guard"),
    (0x01F6FA10, 0x01F6FA10, 16, "737e00519edb48947f06007141598052", "caution getter 4 pre-guard"),
    (0x01F6FA5C, 0x01F6FA5C, 16, "737e00518bdb48947f06007141598052", "caution getter 5 pre-guard"),
    (0x01F6FABC, 0x01F6FABC, 16, "800000547f4200716097805241000054", "caution getter 6 pre-guard"),
    (0x01F6FB0C, 0x01F6FB0C, 16, "800000547f5e00716097805241000054", "caution getter 7 pre-guard"),
    (0x01F6FB48, 0x01F6FB48, 16, "140040b9e00313aa4fdb48949f120071", "caution getter 8 pre-guard"),
    (0x01F6FBD8, 0x01F6FBD8, 16, "f174ed971f080071b396805241000054", "caution getter 9 pre-guard"),
    (0x01F6FCB0, 0x01F6FCB0, 16, "800000547f4200716097805241000054", "caution getter 10 pre-guard"),
    (0x01F6FD00, 0x01F6FD00, 16, "800000547f5e00716097805241000054", "caution getter 11 pre-guard"),
    (0x01F6FD3C, 0x01F6FD3C, 16, "140040b9e00313aad2da48949f120071", "caution getter 12 pre-guard"),
    (0x05A78428 + SEG1_DELTA, 0x05A78428, 16, "bfa40002ffffffffad850002ffffffff", "option-row 1 pre-guard"),
    (0x05AAE4A0 + SEG1_DELTA, 0x05AAE4A0, 16, "bfa40002ffffffffad850002ffffffff", "option-row 17 pre-guard"),
]

SPECS = {
    "hs10bit_fx2_v1": {
        "prefix": "HS",
        "title": "Suppress XAVC HS 4:2:2 10bit caution popup (0x44e -> 0x4bb, volatile RAM)",
        "timing_note": "Takes effect immediately in RAM; cold boot restores stock.",
        "caution_ids": {"hs10bit": "0x44e", "no_caution": "0x4bb"},
        "patches": HS10BIT_PATCHES,
        "guards": HS10BIT_GUARDS,
    },
    "ntscpal_fx2_v1": {
        "prefix": "SP",
        "title": "Suppress NTSC/PAL boot modal popups (0x36c/0x374, volatile RAM, warm resume only)",
        "timing_note": "Applies to warm standby/resume cycles only (not cold boot).",
        "caution_ids": {"ntsc": "0x36c", "pal": "0x374"},
        "patches": NTSCPAL_PATCHES,
        "guards": NTSCPAL_GUARDS,
    },
}


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def verify_layout_and_binary(design_name: str, appfw_path: Path | None) -> None:
    spec = SPECS[design_name]
    covered: set[int] = set()
    for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"]:
        assert len(old_hex) == 8 and len(new_hex) == 8 and old_hex != new_hex, pid
        for b in range(foff, foff + 4):
            assert b not in covered, f"{design_name}: overlapping patch byte at 0x{b:x}"
            covered.add(b)
    for va, foff, ln, exp_hex, note in spec["guards"]:
        assert 1 <= ln <= 16 and len(bytes.fromhex(exp_hex)) == ln, note
        for b in range(foff, foff + ln):
            assert b not in covered, f"{design_name}: guard {note} overlaps patch at 0x{b:x}"

    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    for va, foff, ln, exp_hex, note in spec["guards"]:
        if raw[foff:foff + ln] != bytes.fromhex(exp_hex):
            raise SystemExit(f"{design_name} guard mismatch at 0x{foff:x} ({note})")
    for pid, va, foff, old_hex, _, _, _ in spec["patches"]:
        if raw[foff:foff + 4] != bytes.fromhex(old_hex):
            raise SystemExit(f"{design_name} site mismatch at 0x{foff:x} ({pid})")


def write_design(design_name: str) -> str:
    spec = SPECS[design_name]
    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "fx2_101",
        "camera": "ILME-FX2 (FX2), firmware 1.01",
        "title": spec["title"],
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "timing_note": spec["timing_note"],
        "target_library": "appFw.so",
        "persistent_writes": False,
        "caution_ids": spec["caution_ids"],
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if va < RODATA_START else ("data_rel_ro" if va != foff else "rodata"),
                "function": fn,
                "file_off": f"0x{foff:x}",
                "va": f"0x{va:x}",
                "old": old_hex,
                "new": new_hex,
                "code": va < RODATA_START,
                "note": note,
            }
            for pid, va, foff, old_hex, new_hex, fn, note in spec["patches"]
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{foff:x}",
                "va": f"0x{va:x}",
                "len": ln,
                "expected": exp_hex,
                "note": note,
            }
            for va, foff, ln, exp_hex, note in spec["guards"]
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    (DESIGNS_DIR / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* guard: {note} */"
        for va, foff, ln, exp_hex, note in spec["guards"] if va == foff
    ] + [
        f"    {{ 0x{va:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */"
        for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"] if va == foff
    ]

    ds_entries = [
        (foff, f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* data guard: {note} */")
        for va, foff, ln, exp_hex, note in spec["guards"] if va != foff
    ] + [
        (foff, f"    {{ 0x{va:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */")
        for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"] if va != foff
    ]

    pb_max = max(64, len(s0_entries) + 8, len(ds_entries) + 8)
    ds_block = (
        [
            f"#define PB_N_DS {len(ds_entries)}",
            "static const struct pb_site pb_ds[PB_N_DS] = {",
            *[line for _, line in ds_entries],
            "};",
            "static const u32 pb_ds_foff[PB_N_DS] = { " + ", ".join(f"0x{foff:x}" for foff, _ in ds_entries) + " };",
        ]
        if ds_entries
        else [
            "#define PB_N_DS 0",
            "static const struct pb_site pb_ds[1] = { { 0 } };",
            "static const u32 pb_ds_foff[1] = { 0 };",
        ]
    )

    hdr = "\n".join([
        f"/* Generated by contrib/fx2/suppress_popups/build_suppress_popups_fx2.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILME-FX2 / FX2, firmware 1.01). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        ds_block[0],
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        *ds_block[1:],
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    (HERE / f"expected_pb_{design_name}.h").write_text(hdr, encoding="utf8")
    return build_id


def compile_libs(design_name: str, build_id: str) -> None:
    prefix = SPECS[design_name]["prefix"]
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = CT6 / "helper_fx2" / f"libJit_fx2_{prefix}{lvl}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DPB_H="expected_pb_{design_name}.h"',
                f'-DPB_BUILD_ID="{build_id}"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(out_so),
            ],
            check=True,
        )
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{design_name} {prefix}{lvl} size={out_so.stat().st_size} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build hs10bit_fx2_v1 and ntscpal_fx2_v1 designs and .so helpers.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional FX2 1.01 appFw.so path for verification")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_fx2_{HS,SP}{36,37,38}.so via ziglang")
    args = ap.parse_args()

    appfw_path = args.appfw or (Path(os.environ["FX2_APPFW"]) if os.environ.get("FX2_APPFW") else None)
    for design_name in SPECS:
        verify_layout_and_binary(design_name, appfw_path)
        build_id = write_design(design_name)
        print(f"wrote {design_name} build_id={build_id}")
        if args.compile:
            compile_libs(design_name, build_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
