#!/usr/bin/env python3
"""Build nrmenu_fx2_v1 design JSON and expected_pb_nrmenu_fx2_v1.h for FX2 1.01.

RAM-only native menu item ('Video NR' on leaf 438 @ 0x5991f00 / mid 427 @ 0x5a9a758,
rows 1729..1733 @ 0x5953160, Custom Key Tab0 grp[3] @ 0x404e0ac gid=0x03 slot 5, col_idx=0)
+ appFw.so 2560p playback classifier bypass (0x27de3c8..0x27de3d4, 0x30e2964, 0x30e296c).
Uses the async/cache-safe v2 nr_menu block with [leaf + 0x70] wired to nr_cond (returns 1).
OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[4]
SRC = ROOT / "windows/tools/modding/fx2/nr_menu.c"
DESIGN_OUT = ROOT / "windows/tools/modding/designs/nrmenu_fx2_v1.json"
HEADER_OUT = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper_pp/expected_pb_nrmenu_fx2_v1.h"

APPFW_SHA256 = "b111be7d3cc36bd031e8a67e36d2b870d6833c1c8326a5b26b72e1b38619a17f"
RW_DELTA = 0x10000

# Forbidden addresses/strings that must never appear inside PB_BLOCK:
FORBIDDEN_U32 = (0x01EBA1DC, 0x01F3E344, 0x01F655CC)  # stock leaf 438 get/set/commit
FORBIDDEN_STRINGS = (b"/dev/pcidma", b"/setting/mode", b"ld.so.preload")

# seg0 (PT_LOAD[0], file_off == VA) guards:
S0_GUARDS = [
    (0x0000000, 16, bytes.fromhex("7f454c46020101030000000000000000"), "ELF64 header magic"),
    (0x4048730, 16, bytes.fromhex("00000000000000000600000002000000"), "custom-key table header and tab count (6)"),
    (0x404E0A0, 16, bytes.fromhex("00000000000000000000000003000000"), "custom-key Tab0 group 0x03 pre-guard"),
    (0x27DE3B0, 16, bytes.fromhex("e0c79f1ac0035fd600e001511fdc1f71"), "playback 4K height classifier pre-guard"),
    (0x27DE3E0, 16, bytes.fromhex("e0879f1ac0035fd6011883521f00016b"), "playback 4K height classifier post-guard"),
    (0x30E2950, 16, bytes.fromhex("5fbc2171e3df81522080437a20008052"), "playback resolution classify pre-guard"),
    (0x30E2970, 16, bytes.fromhex("e0079f1a00080011c0035fd660008052"), "playback resolution classify post-guard"),
]

# seg0 patches: Custom Key Tab0 group 0x03 (Shooting) free slot 5 (data index 0x1b6 -> 438 Video NR) + 2560p playback classifier
S0_PATCHES = [
    (0x404E608, "00000000", "b6010000", "custom-key Tab0 group 0x03 slot 5: data index 0x1b6 (438, Video NR)"),
    (0x404E60C, "0000000000000000000000000000", "0101000000010101000000010000", "custom-key Tab0 group 0x03 slot 5 col-0 key types"),
    (0x404E0B4, "05000000", "06000000", "custom-key Tab0 group 0x03 item count 5 -> 6"),
    (0x27DE3C8, "1fc02171", "00c02151", "playback height 2160..2560 check: sub w0, w0, #0x870"),
    (0x27DE3CC, "e0179f1a", "1f400671", "playback height 2160..2560 check: cmp w0, #0x190"),
    (0x27DE3D0, "c0035fd6", "fcffff17", "playback height 2160..2560 check: b 0x27de3c0"),
    (0x27DE3D4, "00c42151", "00042851", "playback height >2560 bucket: sub w0, w0, #0xa01"),
    (0x30E2964, "5fc02171", "5f002871", "classify resolution 2160..2560 cmp w2, #0xa00"),
    (0x30E296C, "2000407a", "2090407a", "classify resolution 2160..2560 ccmp ls"),
]

# seg1 (PT_LOAD[1], file_off = VA - 0x10000): leaf 438 @ 0x5991f00, mid427_node @ 0x5a9a758, rows 1729..1733 @ 0x5953160
DS_GUARDS = [
    (0x5991F20, 8, bytes.fromhex("d4000000d4000000"), "leaf 438 key selector screen 0xd4 guard"),
    (0x5991F50, 8, bytes.fromhex("0000000005000000"), "leaf 438 row count 5 guard"),
    (0x5A9A758, 16, bytes.fromhex("ab010000ab010000d0a40002ffffffff"), "mid427_node header guard"),
    (0x5953160, 8, bytes.fromhex("c1060000c1060000"), "row 1729 option id guard"),
    (0x59531C0, 8, bytes.fromhex("0000000046060000"), "row 1729 value 0 & setting 0x646 guard"),
    (0x5953218, 8, bytes.fromhex("c2060000c2060000"), "row 1730 option id guard"),
    (0x5953278, 8, bytes.fromhex("0100000046060000"), "row 1730 value 1 & setting 0x646 guard"),
    (0x59532D0, 8, bytes.fromhex("c3060000c3060000"), "row 1731 option id guard"),
    (0x5953388, 8, bytes.fromhex("c4060000c4060000"), "row 1732 option id guard"),
    (0x5953440, 8, bytes.fromhex("c5060000c5060000"), "row 1733 option id guard"),
]

DS_PATCHES = [
    # rows 1729..1733 STILL (+0x1c) 0->1 and FX2 visibility halfword (+0x20, uxth; cmp #1) -> 0x0001
    (0x595317C, "000100000100", "010100000100", "row 1729 +0x1c STILL 0->1 (+0x20=1)"),
    (0x5953234, "000100000000", "010100000100", "row 1730 +0x1c STILL 0->1, +0x20 0->1"),
    (0x59532EC, "000100000100", "010100000100", "row 1731 +0x1c STILL 0->1 (+0x20=1)"),
    (0x5953330, "01000000", "02000000", "row 1731 +0x60 value 1 -> 2"),
    (0x59533A4, "000100000000", "010100000100", "row 1732 +0x1c STILL 0->1, +0x20 0->1"),
    (0x59533E8, "01000000", "03000000", "row 1732 +0x60 value 1 -> 3"),
    (0x595345C, "000100000000", "010100000100", "row 1733 +0x1c STILL 0->1, +0x20 0->1"),
    (0x59534A0, "02000000", "04000000", "row 1733 +0x60 value 2 -> 4"),
    # mid427_node +0x1c STILL flag 0->1 alongside MOVIE +0x1d=1
    (0x5A9A774, "00", "01", "mid427_node +0x1c STILL flag 0 -> 1"),
    # leaf 438 events (+0x18/+0x1c from unused donor mid 121: 0x21600d5/0x21600d6) and +0x28 STILL flag 0->1
    (0x5991F18, "0100002001000020", "d5001602d6001602", "leaf 438 press/release events 0x21600d5/0x21600d6"),
    (0x5991F28, "00", "01", "leaf 438 +0x28 STILL flag 0 -> 1"),
]

# M-label text slots in seg1 (kind = 2; row-only text IDs)
DS_LABELS = [
    (0x5953168, "60a00002", "row 1729 +0x8 (text) -> Stock NR"),
    (0x5953220, "a5a00002", "row 1730 +0x8 (text) -> NR Off"),
    (0x59532D8, "a6a00002", "row 1731 +0x8 (text) -> NR+LIM Off"),
    (0x5953390, "64a00002", "row 1732 +0x8 (text) -> 3DNR Off"),
    (0x5953448, "d7a00002", "row 1733 +0x8 (text) -> Spatial Off"),
]

# Callback pointers in seg1: (va, old_target_in_appfw, sym_name, note)
PTR_SPECS = [
    (0x5991F70, 0x01F31ABC, "nr_cond", "leaf 438 +0x70 cond (Custom Key vt(351) non-zero visible)"),
    (0x5991F78, 0x01EBA1DC, "nr_get", "leaf 438 +0x78 getter"),
    (0x5991F80, 0x01F3E344, "nr_set", "leaf 438 +0x80 setter"),
    (0x5991F88, 0x01F655CC, "nr_commit", "leaf 438 +0x88 commit"),
    (0x5991FA8, 0x01F0097C, "nr_avail", "leaf 438 +0xa8 availability"),
    (0x5A9A7F0, 0x01F1BECC, "nr_avail", "mid427_node +0x98 availability"),
    (0x59531B8, 0x01F31ABC, "nr_cond", "row 1729 +0x58 condition"),
    (0x5953270, 0x01F31ABC, "nr_cond", "row 1730 +0x58 condition"),
    (0x5953328, 0x01F31ABC, "nr_cond", "row 1731 +0x58 condition"),
    (0x59533E0, 0x01F31ABC, "nr_cond", "row 1732 +0x58 condition"),
    (0x5953498, 0x01EBA19C, "nr_cond", "row 1733 +0x58 condition"),
    (0x59531F8, 0x01F00A24, "nr_avail", "row 1729 +0x98 inhibit"),
    (0x59532B0, 0x01F009EC, "nr_avail", "row 1730 +0x98 inhibit"),
    (0x5953368, 0x01F009EC, "nr_avail", "row 1731 +0x98 inhibit"),
    (0x5953420, 0x01F009EC, "nr_avail", "row 1732 +0x98 inhibit"),
    (0x59534D8, 0x01F009B4, "nr_avail", "row 1733 +0x98 inhibit"),
]

# event_container (0x7cb7870): remap unused donor mid 121 (col0 w2c=0, w3a=0) events 0x21600d5 / 0x21600d6 -> 427 (Video NR)
TREES = [
    (0x7CB7870, 0x021600D5, 121, 427, "event->mid: press 0x21600d5 -> Video NR mid 427"),
    (0x7CB7870, 0x021600D6, 121, 427, "event->mid: release 0x21600d6 -> Video NR mid 427"),
]


def compile_block() -> tuple[bytes, dict[str, int]]:
    zig = [sys.executable, "-m", "ziglang"]
    lds = (
        "ENTRY(nr_get)\nSECTIONS {\n  . = 0;\n  .text : { *(.text.0hdr) *(.text*) *(.rodata*) }\n"
        "  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.data*) *(.bss*) *(.got*) }\n}\n"
    )
    cflags = [
        "-target", "aarch64-linux-gnu", "-Oz", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fPIE", "-fno-plt", "-ffixed-x18", "-mgeneral-regs-only", "-fno-asynchronous-unwind-tables",
        "-ffunction-sections", "-Wall", "-Wextra", "-Werror",
    ]

    def build_once(offs: dict[str, int]) -> tuple[bytes, dict[str, int]]:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            src = tdp / "nr_menu.c"
            src.write_bytes(SRC.read_bytes())
            (tdp / "link.ld").write_text(lds, encoding="ascii")
            obj, elf = tdp / "m.o", tdp / "m.elf"
            defs = [
                f"-DNR_E_AVAIL={offs['nr_avail']}u",
                f"-DNR_E_GET={offs['nr_get']}u",
                f"-DNR_E_SET={offs['nr_set']}u",
                f"-DNR_E_COMMIT={offs['nr_commit']}u",
                f"-DNR_E_COND={offs['nr_cond']}u",
            ]
            subprocess.run(zig + ["cc"] + cflags + defs + ["-c", str(src), "-o", str(obj)], check=True)
            subprocess.run(zig + ["cc", "-target", "aarch64-linux-gnu", "-nostdlib", "-static", "-Wl,-T," + str(tdp / "link.ld"), str(obj), "-o", str(elf)], check=True)
            ef = ELFFile(io.BytesIO(elf.read_bytes()))
            text = ef.get_section_by_name(".text")
            assert text["sh_addr"] == 0
            bad = [s.name for s in ef.iter_sections() if s.name.startswith(".rela") or s.name in (".got", ".data", ".bss", ".dynamic")]
            assert not bad, f"Unexpected sections in block: {bad}"
            sym = {s.name: s["st_value"] for s in ef.get_section_by_name(".symtab").iter_symbols() if s.name}
            return text.data(), sym

    _, s1 = build_once({k: 0 for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond")})
    blob, sym = build_once(s1)
    assert all(sym[k] == s1[k] for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond"))
    for fu in FORBIDDEN_U32:
        if struct.pack("<I", fu) in blob:
            raise SystemExit(f"Forbidden Sony callback 0x{fu:x} found inside compiled block")
    for fs in FORBIDDEN_STRINGS:
        if fs in blob:
            raise SystemExit(f"Forbidden string {fs!r} found inside compiled block")
    return blob, sym


def verify_disjoint_from_other_appfw_designs() -> None:
    ours = (
        [(va, va + len(bytes.fromhex(o)), hex(va)) for va, o, _, _ in S0_PATCHES]
        + [(va - RW_DELTA, va - RW_DELTA + len(bytes.fromhex(o)), hex(va)) for va, o, _, _ in DS_PATCHES]
        + [(va - RW_DELTA, va - RW_DELTA + 4, hex(va)) for va, _, _ in DS_LABELS]
        + [(va - RW_DELTA, va - RW_DELTA + 8, hex(va)) for va, *_ in PTR_SPECS]
    )
    for jf in sorted((ROOT / "windows/tools/modding/designs").glob("*.json")):
        if jf == DESIGN_OUT:
            continue
        other = json.loads(jf.read_text(encoding="utf8"))
        if other.get("target_library") != "appFw.so":
            continue
        other_spans = []
        for key in ("patches", "s0_patches", "ds_patches", "label_slots", "pointers"):
            for it in other.get(key, []):
                off = int(it["file_off"], 16)
                ln = len(bytes.fromhex(it["old"])) if isinstance(it.get("old"), str) else (8 if key == "pointers" else int(it.get("length", 4)))
                other_spans.append((off, off + ln, jf.name))
        for os_, oe, ova in ours:
            for ds, de, name in other_spans:
                if os_ < de and ds < oe:
                    raise SystemExit(f"Range overlap between nrmenu {ova} and {name}")


def verify_against_appfw(appfw_path: Path | None) -> None:
    s0_patch_ranges = [(va, va + len(bytes.fromhex(o)), n) for va, o, _, n in S0_PATCHES]
    for go, gl, _, gn in S0_GUARDS:
        for po, pe, pn in s0_patch_ranges:
            if go < pe and po < go + gl:
                raise SystemExit(f"seg0 guard {go:#x} ({gn}) overlaps {pn}")
    ds_patch_ranges = (
        [(va, va + len(bytes.fromhex(o)), n) for va, o, _, n in DS_PATCHES]
        + [(va, va + 4, n) for va, _, n in DS_LABELS]
        + [(va, va + 8, n) for va, *_, n in PTR_SPECS]
    )
    for go, gl, _, gn in DS_GUARDS:
        for po, pe, pn in ds_patch_ranges:
            if go < pe and po < go + gl:
                raise SystemExit(f"seg1 guard {go:#x} ({gn}) overlaps {pn}")
    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    ef = ELFFile(io.BytesIO(raw))
    rela = ef.get_section_by_name(".rela.dyn")
    want_ptrs = {va for va, *_ in PTR_SPECS}
    rels = {}
    for off, info, add in struct.iter_unpack("<QQq", raw[rela["sh_offset"]:rela["sh_offset"] + rela["sh_size"]]):
        if (info & 0xFFFFFFFF) == 1027 and off in want_ptrs:
            rels[off] = add
    for off, length, expected, note in S0_GUARDS:
        if raw[off:off + length] != expected:
            raise SystemExit(f"seg0 guard mismatch at {off:#x} ({note})")
    for va, old_h, _, note in S0_PATCHES:
        ob = bytes.fromhex(old_h)
        if raw[va:va + len(ob)] != ob:
            raise SystemExit(f"seg0 site mismatch at {va:#x} ({note})")
    for va, length, expected, note in DS_GUARDS:
        fo = va - RW_DELTA
        if raw[fo:fo + length] != expected:
            raise SystemExit(f"seg1 guard mismatch at {va:#x} ({note})")
    for va, old_h, _, note in DS_PATCHES:
        fo, ob = va - RW_DELTA, bytes.fromhex(old_h)
        if raw[fo:fo + len(ob)] != ob:
            raise SystemExit(f"seg1 site mismatch at {va:#x} ({note})")
    for va, old_h, note in DS_LABELS:
        fo, ob = va - RW_DELTA, bytes.fromhex(old_h)
        if raw[fo:fo + len(ob)] != ob:
            raise SystemExit(f"label mismatch at {va:#x} ({note})")
    for va, old_t, _, note in PTR_SPECS:
        got = rels.get(va)
        if got != old_t:
            raise SystemExit(f"ptr reloc mismatch at {va:#x} ({note}): got {got}, expected {old_t:#x}")


def fmt16(b: bytes) -> str:
    arr = list(b) + [0] * (16 - len(b))
    return "{ " + ", ".join(f"0x{x:02x}" for x in arr) + " }"


def write_outputs(blob: bytes, sym: dict[str, int]) -> None:
    design = {
        "schema_version": 1,
        "design": "nrmenu_fx2_v1",
        "build": "fx2_101",
        "camera": "ILME-FX2 (FX2), firmware 1.01",
        "title": "RAM-only Video NR native menu + Custom Key + 2560p playback classifier (volatile RAM)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "target_library": "appFw.so",
        "persistent_writes": False,
        "rw_delta": f"0x{RW_DELTA:x}",
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "block": {
            "bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "entries": {k: f"0x{sym[k]:x}" for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond")},
            "image": blob.hex(),
        },
        "s0_guards": [{"va": f"0x{o:x}", "file_off": f"0x{o:x}", "len": l, "bytes": b.hex(), "note": n} for o, l, b, n in S0_GUARDS],
        "s0_patches": [{"va": f"0x{va:x}", "file_off": f"0x{va:x}", "old": o, "new": nw, "note": nt} for va, o, nw, nt in S0_PATCHES],
        "ds_guards": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "len": l, "bytes": b.hex(), "note": n} for va, l, b, n in DS_GUARDS],
        "ds_patches": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old": o, "new": nw, "note": nt} for va, o, nw, nt in DS_PATCHES],
        "label_slots": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old": o, "note": nt} for va, o, nt in DS_LABELS],
        "pointers": [
            {"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old_target": f"0x{ot:x}", "sym": sn, "new_off": f"0x{sym[sn]:x}", "note": nt}
            for va, ot, sn, nt in PTR_SPECS
        ],
        "trees": [{"container": f"0x{cva:x}", "key": key, "old": ov, "new": nv, "note": nt} for cva, key, ov, nv, nt in TREES],
    }
    DESIGN_OUT.parent.mkdir(parents=True, exist_ok=True)
    DESIGN_OUT.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")

    s0_rows = [
        f"    {{ 0x{o:x}, {l}, 0, {fmt16(b)}, {fmt16(b'')} }}, /* {n} */"
        for o, l, b, n in S0_GUARDS
    ] + [
        f"    {{ 0x{va:x}, {len(bytes.fromhex(o))}, 1, {fmt16(bytes.fromhex(o))}, {fmt16(bytes.fromhex(nw))} }}, /* {nt} */"
        for va, o, nw, nt in S0_PATCHES
    ]

    ds_rows, ds_foff = [], []
    for va, l, b, n in DS_GUARDS:
        ds_rows.append(f"    {{ 0x{va:x}, {l}, 0, {fmt16(b)}, {fmt16(b'')} }}, /* {n} */")
        ds_foff.append(f"0x{va - RW_DELTA:x}")
    for va, o, nw, nt in DS_PATCHES:
        ob, nb = bytes.fromhex(o), bytes.fromhex(nw)
        ds_rows.append(f"    {{ 0x{va:x}, {len(ob)}, 1, {fmt16(ob)}, {fmt16(nb)} }}, /* {nt} */")
        ds_foff.append(f"0x{va - RW_DELTA:x}")
    for va, o, nt in DS_LABELS:
        ob = bytes.fromhex(o)
        ds_rows.append(f"    {{ 0x{va:x}, {len(ob)}, 2, {fmt16(ob)}, {fmt16(ob)} }}, /* {nt} */")
        ds_foff.append(f"0x{va - RW_DELTA:x}")

    ptr_rows = [
        f"    {{ 0x{va:x}, 0x{va - RW_DELTA:x}, 0x{ot:x}, 0x{sym[sn]:x} }}, /* {nt} */"
        for va, ot, sn, nt in PTR_SPECS
    ]
    tree_rows = [
        f"    {{ 0x{cva:x}, {key}, {ov}, {nv} }}, /* {nt} */"
        for cva, key, ov, nv, nt in TREES
    ]
    blk_lines = [
        "    " + ", ".join(f"0x{x:02x}" for x in blob[i:i + 16]) + ","
        for i in range(0, len(blob), 16)
    ]

    header = "\n".join([
        "/* Generated by windows/tools/modding/fx2/build_nrmenu_fx2.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILME-FX2 1.01). OFFLINE-EMULATED ONLY — not yet tested on physical hardware. */",
        '#define PB_DESIGN "nrmenu_fx2_v1"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(s0_rows)}",
        f"#define PB_N_DS {len(ds_rows)}",
        f"#define PB_N_PTR {len(ptr_rows)}",
        f"#define PB_N_TREE {len(tree_rows)}",
        f"#define PB_BLOCK_BYTES {len(blob)}",
        "#define PB_MAX 64",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_rows,
        "};",
        "static const struct pb_site pb_ds[PB_N_DS] = {",
        *ds_rows,
        "};",
        f"static const volatile u32 pb_ds_foff[PB_N_DS] = {{ {', '.join(ds_foff)} }};",
        "static const struct pb_ptr pb_ptr[PB_N_PTR] = {",
        *ptr_rows,
        "};",
        "static const struct pb_treev pb_trees[PB_N_TREE] = {",
        *tree_rows,
        "};",
        "static const u8 pb_block[PB_BLOCK_BYTES] = {",
        *blk_lines,
        "};",
        "",
    ])
    HEADER_OUT.write_text(header, encoding="utf8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build nrmenu_fx2_v1 design JSON and PB_H header.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional unpacked FX2 1.01 appFw.so path for byte verification")
    args = ap.parse_args()
    fw = Path(os.environ["FX2_FW"]) if os.environ.get("FX2_FW") else None
    appfw_path = args.appfw or (Path(os.environ["FX2_APPFW"]) if os.environ.get("FX2_APPFW") else None)
    if appfw_path is None and fw is not None:
        for rel in ("nflasha15_unpacked/lib/appFw.so", "nflasha15/lib/appFw.so", "usr/lib/appFw.so", "lib/appFw.so", "appFw.so"):
            if (fw / rel).is_file():
                appfw_path = fw / rel
                break
    blob, sym = compile_block()
    verify_disjoint_from_other_appfw_designs()
    verify_against_appfw(appfw_path)
    write_outputs(blob, sym)
    print(f"wrote {DESIGN_OUT} and {HEADER_OUT} ({len(blob)} B block)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
