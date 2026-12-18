#!/usr/bin/env python3
"""
Build and AArch64-Unicorn-emulate ILME-FX2 1.01 volatile RAM-only Extended Format menu:
  extfmt_fx2_v1 (FU36 check / FU37 apply / FU38 put back; LEVELS base FU: 4800)

Zero collision with wave41_fx2 branches or fx2_caves_audit.json. Uses post-dlopen
.rela.dyn cave (0x01980000..0x01983000) + lazy 4 KB mmap via 8 B slot 0x0A04A800.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
SRC_C = HERE / "ap_ext_menu_ram.c"
PB_C = HERE / "ff4k60_58k50_pb.c"
HDR_OUT = HERE / "expected_pb_extfmt_fx2_v1.h"
DESIGN_OUT = HERE / "extfmt_fx2_v1.json"
SUMMARY_OUT = HERE / "summary.json"
BUILT_DIR = HERE / "built"

APPFW_SHA256 = "b111be7d3cc36bd031e8a67e36d2b870d6833c1c8326a5b26b72e1b38619a17f"
MAX_SO_BYTES = 65520
EXT_STATE_SLOT = 0x0A04A800  # 8 B in mapped PT_LOAD[1] slack (0x0A04A130..0x0A04B000)

FU_BASE = 4800
LEVELS = {
    36: ("libJit_fx2_FU36.so", FU_BASE + 36),
    37: ("libJit_fx2_FU37.so", FU_BASE + 37),
    38: ("libJit_fx2_FU38.so", FU_BASE + 38),
}

# Post-dlopen .rela.dyn slack (R_AARCH64_RELATIVE ends 0x194dc30, .rela.plt starts 0x198f990)
SLOTS = [
    ("c_rela", 0x01980000, 0x3000),  # 12 KB
]

APPFW_SYMS = dict(
    ext_state_slot=EXT_STATE_SLOT, ext_image_base=0,
    ext_page_template=0x5A57BA0, ext_row_template=0x59A7910,
    ext_pages=0x7CB77E0, ext_items=0x7CB76F0, ext_parents=0x7CB77B0,
    ext_raw_ui=0x7CB7900, ext_ui_raw=0x7CB7930, ext_indices=0x7CB78A0,
    ext_inverse=0x7CB78D0,
    ext_layout0=0x84AD1B0, ext_layout1=0x84B5138, ext_layout2=0x84BCF80,
    ext_layout3=0x84C4F08, ext_layout4=0x84CCD50, ext_layout5=0x84D4CD8,
    ext_factory_display=0x1EA9DC8,
    ext_insert_page=0x1F62384, ext_insert_item=0x1F625D8,
    ext_insert_parent=0x1F62F28, ext_insert_raw_ui=0x1F63B30,
    ext_insert_ui_raw=0x1F63D24, ext_insert_index=0x1F63FEC,
    ext_insert_inverse=0x1F641E0,
    ext_native_format=0x1EC98A8, ext_native_hs4k_rate=0x1EC9B24,
    ext_stage_hs_rate=0x1F5F3E0, ext_stage_hd_rate=0x1F5F2D8,
    ext_hs_rate_value=0x8662F90, ext_hd_rate_value=0x8662FE0,
    ext_native_shd_rate=0x1EC9F4C,
    ext_native_sihd_rate=0x1ECA49C, ext_stage_sihd_rate=0x1F5F1D0,
    ext_sihd_rate_value=0x8663030,
    ext_request=0x29E3B60, ext_request_rate=0x2A302C0, ext_service=0x8642288,
    ext_enqueue_movie_format=0x27FA4BC, ext_enqueue_apsc=0x27FBB14,
    ext_current_menu_id_ptr=0x2BEB630,
    ext_native_restriction_continue=0x1EA27F4,
    ext_native_page_restr=0x1F2068C, ext_native_item_restr=0x1F20814,
    ext_native_shd_item_restr=0x1F207A4, ext_native_sihd_item_restr=0x1F20734,
    ext_native_list_items=0x24D96EC, ext_native_set_cursor=0x1DC1014,
    ext_native_main_val_continue=0x1E983F4,
    ext_native_set_text=0x198FA00, ext_native_set_id=0x1991A40,
    ext_native_set_movie_rec_param=0x1993070,
    ext_native_mp_send=0x1ACA6D0,
    ext_native_format_wrapper_continue=0x38DC88C,
    ext_native_format_wire_continue=0x38DCDE4,
    ext_native_apsc_wire_continue=0x38B91A4,
    ext_native_frame_size_wire_continue=0x38D47C4,
    ext_native_vdt_proxy_store_h=0x3883EBC,
    ext_native_vdt_proxy_continue=0x3883FA0,
    ext_native_s35_value_continue=0x1F226B8,
    ext_native_s35_restr_continue=0x1F22610,
    ext_native_s35_set_continue=0x1F3327C,
    ext_native_s35_action_continue=0x1F64310,
    ext_format_value=0x8661D98, ext_exposure_mode=0x86762A8,
    ext_direct_rec=0x86455B0, ext_still_movie_switch=0x86CD230,
    ext_video_standard=0x86771F8, ext_lang_value=0x864A4C8,
    ext_mpr_got_slot=0x5B91B50, ext_dlsym=0x1991230,
    ext_list_type_token=0x7C56498,
)

ROOTS = [
    "ext_init", "ext_display", "ext_restriction", "ext_set_string",
    "ext_main_val_text", "ext_file_format_confirm", "ext_format_interlock",
    "ext_hud_text", "ext_list_populate", "ext_ctrl_select",
    "ext_format_input", "ext_format_wire", "ext_apsc_wire",
    "ext_frame_size_wire", "ext_s35_value", "ext_s35_restr",
    "ext_s35_set", "ext_s35_action", "ext_set_movie_rec_param",
    "ext_vdt_proxy_pin_fmt", "ext_af_window_send", "ext_dlg_menu_id_ptr",
]


def enc_b(src: int, dst: int, link: bool) -> bytes:
    off = (dst - src) >> 2
    assert -(1 << 25) <= off < (1 << 25), f"B/BL out of range: {src:#x} -> {dst:#x}"
    op = 0x94000000 if link else 0x14000000
    return struct.pack("<I", op | (off & 0x03FFFFFF))


def compile_payload(raw_ap: bytes, td: Path) -> tuple[dict, list, list, dict]:
    obj = td / "ap_ext.o"
    subprocess.run([
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-Oz", "-fomit-frame-pointer", "-fPIE", "-ffreestanding",
        "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables", "-fno-jump-tables",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror", "-c", str(SRC_C), "-o", str(obj),
    ], check=True)

    probe_ld = td / "probe.ld"
    probe_ld.write_text(
        "".join(f"{k} = {v:#x};\n" for k, v in APPFW_SYMS.items()) +
        "SECTIONS { . = 0x01980000; .text : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) } }",
        encoding="ascii",
    )
    probe_elf = td / "probe.elf"
    probe_map = td / "probe.map"
    uflags = sum([["-u", s] for s in ROOTS], [])
    subprocess.run([
        sys.executable, "-m", "ziglang", "ld.lld", "-T", str(probe_ld), "--gc-sections",
        "-e", "0x01980000", f"-Map={probe_map}",
    ] + uflags + [str(obj), "-o", str(probe_elf)], check=True, capture_output=True)

    kept = []
    for line in probe_map.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 5 and "ap_ext.o:(" in parts[4]:
            sz = int(parts[2], 16)
            al = max(4, int(parts[3]))
            snm = parts[4].split(":(", 1)[1].rstrip(")")
            if sz > 0 and snm.startswith((".text", ".rodata")):
                kept.append((sz, al, snm))

    kept.sort(key=lambda x: (-x[0], x[2]))
    bins = [{"name": n, "lo": va, "hi": va + sz, "cur": va, "items": []} for n, va, sz in SLOTS]
    rodata_bins = [b for b in bins if b["name"] == "c_rela"]
    for sz, al, snm in kept:
        if snm.startswith(".rodata"):
            continue
        placed = False
        for b in bins:
            start = (b["cur"] + al - 1) & ~(al - 1)
            limit = b["hi"] - (128 if b is rodata_bins[0] else 0)
            if start + sz <= limit:
                b["items"].append((snm, start, sz))
                b["cur"] = start + sz
                placed = True
                break
        if not placed:
            raise RuntimeError(f"Overflow packing {snm} ({sz} B)")

    used_bins = sorted([b for b in bins if b["items"] or b is rodata_bins[0]], key=lambda b: b["lo"])
    ld_lines = ["".join(f"{k} = {v:#x};\n" for k, v in APPFW_SYMS.items()),
                "SECTIONS {", "  /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) }"]
    for b in used_bins:
        ld_lines.append(f"  .slot_{b['name']} {b['lo']:#x} : {{")
        for snm, _, _ in b["items"]:
            ld_lines.append(f"    KEEP(*ap_ext.o({snm}))")
        if b is rodata_bins[0]:
            ld_lines.append("    . = ALIGN(16); *(.rodata*)")
        ld_lines.append("  }")
    ld_lines.append("}")
    final_ld = td / "final.ld"
    final_ld.write_text("\n".join(ld_lines) + "\n", encoding="ascii")

    final_elf = td / "ext.elf"
    subprocess.run([
        sys.executable, "-m", "ziglang", "ld.lld", "-T", str(final_ld), "--gc-sections",
        "-e", f"{used_bins[0]['lo']:#x}",
    ] + uflags + [str(obj), "-o", str(final_elf)], check=True)

    with final_elf.open("rb") as f:
        ef = ELFFile(f)
        syms_list = list(ef.get_section_by_name(".symtab").iter_symbols())
        undef = [s.name for s in syms_list if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef, f"Undefined symbols: {undef}"
        assert not any(s.num_relocations() for s in ef.iter_sections() if s["sh_type"] in ("SHT_REL", "SHT_RELA"))
        bad_secs = [(s.name, hex(s["sh_addr"])) for s in ef.iter_sections()
                    if (s["sh_flags"] & 2) and s["sh_size"] > 0 and s["sh_addr"] == 0]
        assert not bad_secs, f"Orphan alloc sections at VA 0: {bad_secs}"
        syms = {s.name: s["st_value"] for s in syms_list if s.name.startswith("ext_")}
        cave_blobs = []
        cave_info = {}
        for b in used_bins:
            sec = ef.get_section_by_name(f".slot_{b['name']}")
            assert sec["sh_addr"] == b["lo"] and len(sec.data()) <= b["hi"] - b["lo"]
            cave_blobs.append((b["name"], b["lo"], sec.data()))
            cave_info[b["name"]] = {
                "va_start": hex(b["lo"]),
                "va_end_used": hex(b["lo"] + len(sec.data())),
                "va_end_reserved": hex(b["hi"]),
                "bytes_used": len(sec.data()),
                "bytes_capacity": b["hi"] - b["lo"],
            }

    s0_sites: list[tuple[int, bytes, bytes, str]] = []
    guards: list[tuple[int, bytes, str]] = [
        (0x0000000, raw_ap[0:16], "appFw.so ELF64 header"),
        (0x197FFF0, raw_ap[0x197FFF0:0x1980000], "pre-c_rela 16B guard"),
        (0x1983000, raw_ap[0x1983000:0x1983010], "post-c_rela 16B guard"),
    ]

    for name, va, data in cave_blobs:
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16]
            s_va = va + off
            s0_sites.append((s_va, raw_ap[s_va:s_va + len(chunk)], chunk, f"{name}+{off:#x}"))

    hooks = (
        (0x1AC44A8, struct.pack("<I", 0xD65F03C0),        "ext_init", False),
        (0x1EAAB20, enc_b(0x1EAAB20, 0x1EA9DC8, True),    "ext_display", True),
        (0x1EA27F0, struct.pack("<I", 0xA9BE7BFD),        "ext_restriction", False),
        (0x1B5CC14, enc_b(0x1B5CC14, 0x1991A40, True),    "ext_set_string", True),
        (0x1E983F0, struct.pack("<I", 0xA9BC7BFD),        "ext_main_val_text", False),
        (0x1F64534, enc_b(0x1F64534, 0x29E3B60, True),    "ext_file_format_confirm", True),
        (0x2954CB0, struct.pack("<I", 0xB9000014),        "ext_format_interlock", True),
        (0x1B4BD48, struct.pack("<I", 0xAA1503E3),        "ext_hud_text", True),
        (0x24D9C44, enc_b(0x24D9C44, 0x24D96EC, True),    "ext_list_populate", True),
        (0x24D9064, enc_b(0x24D9064, 0x1DC1060, True),    "ext_ctrl_select", True),
        (0x38DC888, struct.pack("<I", 0xA9B97BFD),        "ext_format_input", False),
        (0x38DCDE0, struct.pack("<I", 0x7940B7A0),        "ext_format_wire", False),
        (0x38B91A0, struct.pack("<I", 0x7100043F),        "ext_apsc_wire", False),
        (0x38D47C0, struct.pack("<I", 0xB9400800),        "ext_frame_size_wire", False),
        (0x1F226B4, struct.pack("<I", 0xA9BD7BFD),        "ext_s35_value", False),
        (0x1F2260C, struct.pack("<I", 0xA9BD7BFD),        "ext_s35_restr", False),
        (0x1F33278, struct.pack("<I", 0xA9B97BFD),        "ext_s35_set", False),
        (0x1F6430C, struct.pack("<I", 0xA9BD7BFD),        "ext_s35_action", False),
        (0x3910344, enc_b(0x3910344, 0x1993070, True),    "ext_set_movie_rec_param", True),
        (0x39105C4, enc_b(0x39105C4, 0x1993070, True),    "ext_set_movie_rec_param", True),
        (0x3883F9C, struct.pack("<I", 0xB9401260),        "ext_vdt_proxy_pin_fmt", False),
        (0x1B4F380, enc_b(0x1B4F380, 0x1ACA6D0, True),    "ext_af_window_send", True),
        (0x1DC5E80, enc_b(0x1DC5E80, 0x2BEB630, True),    "ext_dlg_menu_id_ptr", True),
        (0x1DE02B8, enc_b(0x1DE02B8, 0x2BEB630, True),    "ext_dlg_menu_id_ptr", True),
    )
    for va, exp_old, name, link in hooks:
        assert raw_ap[va:va + 4] == exp_old, f"hook mismatch {name} at {va:#x}: got {raw_ap[va:va+4].hex()}"
        s0_sites.append((va, exp_old, enc_b(va, syms[name], link), f"hook {name}"))
        guards.append((va - 16, raw_ap[va - 16:va], f"16B guard before {name}"))

    assert len(s0_sites) + len(guards) < 768, f"too many pb_s0 entries: {len(s0_sites) + len(guards)}"
    return syms, s0_sites, guards, cave_info


def write_pb_header(s0_sites: list, guards: list, hdr_path: Path) -> str:
    s0_lines = []
    for va, old, new, note in s0_sites:
        o_hex = ", ".join(f"0x{b:02x}" for b in old.ljust(16, b"\x00"))
        n_hex = ", ".join(f"0x{b:02x}" for b in new.ljust(16, b"\x00"))
        s0_lines.append(f"    {{ {va:#010x}u, {len(old)}u, 1u, {{ {o_hex} }}, {{ {n_hex} }} }}, /* {note} */")
    g_lines = []
    for va, gb, note in guards:
        g_hex = ", ".join(f"0x{b:02x}" for b in gb)
        g_lines.append(f"    {{ {va:#010x}u, {len(gb)}u, 0u, {{ {g_hex} }}, {{ 0 }} }}, /* {note} */")

    rows = s0_lines + g_lines
    body = "\n".join([
        "static const u8 pb_block[1] = { 0 };",
        "static const struct pb_site pb_s0[] = {",
        *rows,
        "};",
        "static const struct pb_site pb_ds[1] = { { 0 } };",
        "static const u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "",
    ])
    build_id = hashlib.sha256(body.encode("ascii")).hexdigest()[:32]
    hdr_path.write_text("\n".join([
        '#define PB_DESIGN   "extfmt_fx2_v1"',
        '#define PB_LIB      "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0     {len(rows)}ULL",
        "#define PB_N_DS     0ULL",
        "#define PB_N_PTR    0ULL",
        "#define PB_N_TREE   0ULL",
        "#define PB_BLOCK_BYTES 0ULL",
        body,
    ]), encoding="ascii")
    return build_id


def compile_libs(hdr_dir: Path, out_dir: Path) -> dict[int, Path]:
    flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Wno-unused-const-variable",
        "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables", "-DPB_MAX=768",
        "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s",
        "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lvl, (fname, _) in LEVELS.items():
        so = out_dir / fname
        subprocess.run(
            flags + [f"-DLEVEL={lvl}", f'-DPB_H="{HDR_OUT.name}"',
                     "-I", str(hdr_dir), str(PB_C), "-o", str(so)],
            check=True, capture_output=True, text=True,
        )
        assert so.stat().st_size <= MAX_SO_BYTES, f"{so.name} ({so.stat().st_size}) > {MAX_SO_BYTES}"
        built[lvl] = so
    return built


def _load_elf(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, AP_VA, STACK, STOP = 0x10000000, 0x7F00000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    # FX2 PT_LOAD[1] extends to 0x0A04A130 (page 0x0A04B000); map 0x0A100000 bytes for appFw.so
    for base, size in ((SOB, 0x100000), (AP_VA, 0x0A100000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    assert not needed
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert (info & 0xFFFFFFFF) == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, AP_VA, STACK, STOP, init


def run_pb_elf(so_path: Path, seg0_ram: bytearray, seg0_end: int, fail_write_after: int | None = None):
    mu, SOB, AP_VA, STACK, STOP, init = _load_elf(so_path)
    mu.mem_write(AP_VA, bytes(seg0_ram))
    maps_bytes = (
        f"{AP_VA:x}-{AP_VA + seg0_end:x} r-xp 00000000 00:01 12 /usr/local/lib/appFw.so\n"
    ).encode()
    st = {"out": bytearray(), "fds": {}, "writes": 0}
    X = lambda n: getattr(A, "UC_ARM64_REG_X%d" % n)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3))
        if nr == 56:
            p = uc.mem_read(a1, 128).split(b"\x00", 1)[0].decode()
            if p.endswith("readcheck_result.txt"):
                r = 3
            elif p == "/proc/self/maps":
                st["fds"][4] = [maps_bytes, 0]
                r = 4
            elif p == "/proc/self/mem":
                r = 5
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                b, pos = st["fds"][a0]
                chunk = b[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:  # pread64
            assert a0 == 5 and AP_VA <= a3 and a3 + a2 <= AP_VA + len(seg0_ram)
            uc.mem_write(a1, bytes(uc.mem_read(a3, a2)))
            r = a2
        elif nr == 68:  # pwrite64
            assert a0 == 5 and AP_VA <= a3 and a3 + a2 <= AP_VA + len(seg0_ram)
            st["writes"] += 1
            if fail_write_after is not None and st["writes"] == fail_write_after:
                r = a2
            else:
                uc.mem_write(a3, bytes(uc.mem_read(a1, a2)))
                r = a2
        elif nr in (57, 175, 215):
            r = 0
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)

    seg0_ram[:] = bytes(mu.mem_read(AP_VA, len(seg0_ram)))
    return st["out"].decode(), st


def emulate_all(raw_ap: bytes, built: dict[int, Path], syms: dict, s0_sites: list) -> tuple[list[str], dict]:
    ef = ELFFile(BytesIO := __import__("io").BytesIO) if False else ELFFile(__import__("io").BytesIO(raw_ap))
    loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
    seg0_len = loads[0]["p_filesz"]
    seg0_end = (seg0_len + 0xFFF) & ~0xFFF
    stock_seg0 = raw_ap[:seg0_len]
    ram0 = bytearray(stock_seg0)
    lines = []
    results = {}

    # 1. FU36 (level 36) READY on stock
    o36, st36 = run_pb_elf(built[36], ram0, seg0_end)
    assert "== level 36 verdict: READY:" in o36 and bytes(ram0) == stock_seg0 and st36["writes"] == 0
    lines.append(f"[1/6] FU36 check: verdict READY across {len(s0_sites)} seg0 sites, 0 writes")
    results["check_fu36_stock"] = {"passed": True, "sites": len(s0_sites), "writes": st36["writes"]}

    # 2. FU37 (level 37) apply + idempotence + FU36 sees APPLIED
    o37, st37 = run_pb_elf(built[37], ram0, seg0_end)
    assert "DONE: every site holds the target bytes (apply)" in o37
    for va, _, new, _ in s0_sites:
        assert bytes(ram0[va:va + len(new)]) == new
    o37_id, st_id = run_pb_elf(built[37], ram0, seg0_end)
    assert "NOTHING TO DO" in o37_id and st_id["writes"] == 0
    o36_app, _ = run_pb_elf(built[36], ram0, seg0_end)
    assert "== level 36 verdict: APPLIED:" in o36_app
    patched_seg0 = bytes(ram0)
    lines.append(f"[2/6] FU37 apply + idempotence: {len(s0_sites)} seg0 sites applied, FU36 sees APPLIED")
    results["apply_fu37"] = {"passed": True, "sites": len(s0_sites), "writes": st37["writes"]}
    results["idempotent_fu37"] = {"passed": True, "writes": st_id["writes"]}

    # 3. Functional AArch64 runtime proof of patched FX2 appFw.so hooks!
    mu, _, AP_VA, STACK, STOP, _ = _load_elf(built[37])
    MPR_VA = 0x8000000000
    MPR_OLD_VA = 0x8080000000
    ANON_VA = [0x8100000000]
    mu.mem_map(MPR_VA, 0x500000)
    mu.mem_map(MPR_OLD_VA, 0x500000)
    mu.mem_map(ANON_VA[0], 0x10000)
    mu.mem_write(AP_VA, patched_seg0)
    mu.mem_write(AP_VA + loads[1]["p_vaddr"], raw_ap[loads[1]["p_offset"]:loads[1]["p_offset"] + loads[1]["p_filesz"]])

    # Fake FX2 1.01 libmpr.so: 0xF2B18, 0xD2CBC -> bl 0x9CA28 (0x97FF275B),
    # PH0 p_filesz=0x2E465C, PH1 p_vaddr=0x2F53A8, p_memsz=0x163E68
    mu.mem_write(MPR_VA + 0x60, struct.pack("<Q", 0x2E465C))
    mu.mem_write(MPR_VA + 0x78, struct.pack("<II", 1, 6))
    mu.mem_write(MPR_VA + 0x88, struct.pack("<Q", 0x2F53A8))
    mu.mem_write(MPR_VA + 0xA0, struct.pack("<Q", 0x163E68))
    mu.mem_write(MPR_VA + 0xD2CBC, struct.pack("<I", 0x97FF275B))
    mu.mem_write(AP_VA + 0x5B91B50, struct.pack("<Q", MPR_VA + 0xF2B18))

    # Fake earlier/mismatched libmpr.so (0x60 != 0x2E465C, no hook) to verify fail-closed guard
    mu.mem_write(MPR_OLD_VA + 0x60, struct.pack("<Q", 0x2E4000))
    mu.mem_write(MPR_OLD_VA + 0x78, struct.pack("<II", 1, 6))
    mu.mem_write(MPR_OLD_VA + 0x88, struct.pack("<Q", 0x2F53A8))
    mu.mem_write(MPR_OLD_VA + 0xA0, struct.pack("<Q", 0x163E68))

    X = lambda n: getattr(A, "UC_ARM64_REG_X%d" % n)
    inserts = []
    stub_state = {
        "fmt": 6, "hs_rate": 0, "hd_rate": 0, "sihd_rate": 0,
        "resync": [], "cur_menu": 1567, "dlg_seen": None, "mp_sends": 0,
    }
    native_stubs = (
        0x1EA9DC8,  # ext_factory_display
        0x1F62384, 0x1F625D8, 0x1F62F28, 0x1F63B30, 0x1F63D24, 0x1F63FEC, 0x1F641E0,  # 7 inserts
        0x1EC98A8, 0x1EC9B24, 0x1EC9F4C, 0x1ECA49C,  # native format & rates
        0x1F20814, 0x1F207A4, 0x1F20734,             # item restrictions
        0x29E3B60, 0x2A302C0,                        # ext_request, ext_request_rate
        0x1F5F3E0, 0x1F5F2D8, 0x1F5F1D0,             # rate stagers
        0x27FA4BC, 0x27FBB14,                        # enqueues
        0x1ACA6D0,                                   # ext_native_mp_send
        0x2BEB630,                                   # ext_current_menu_id_ptr
        0x24D96EC,                                   # ext_native_list_items
        0x1DC1014,                                   # ext_native_set_cursor
        0x1993070,                                   # ext_native_set_movie_rec_param
    )
    for addr in native_stubs:
        mu.mem_write(AP_VA + addr, struct.pack("<I", 0xD65F03C0))

    list_buf_va = 0x8200000000
    cur_menu_va = STACK + 0x8000
    mu.mem_write(cur_menu_va, struct.pack("<I", 1567))

    def on_ap_code(uc, addr, _sz, _):
        off = addr - AP_VA
        if off in (0x1F62384, 0x1F625D8, 0x1F62F28, 0x1F63B30, 0x1F63D24, 0x1F63FEC, 0x1F641E0):
            inserts.append(off)
        elif off == 0x1EC98A8:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["fmt"])
        elif off == 0x1EC9B24:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["hs_rate"])
        elif off == 0x1EC9F4C:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["hd_rate"])
        elif off == 0x1ECA49C:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["sihd_rate"])
        elif off in (0x1F20814, 0x1F207A4, 0x1F20734):
            uc.reg_write(A.UC_ARM64_REG_W0, 0)
        elif off == 0x29E3B60:
            stub_state["fmt"] = uc.reg_read(A.UC_ARM64_REG_W1)
            mu.mem_write(AP_VA + 0x8661D98, struct.pack("<I", stub_state["fmt"]))
        elif off == 0x2A302C0:
            r = uc.reg_read(A.UC_ARM64_REG_W1)
            stub_state["hs_rate"] = stub_state["hd_rate"] = stub_state["sihd_rate"] = r
            mu.mem_write(AP_VA + 0x8662F90, struct.pack("<I", r))
            mu.mem_write(AP_VA + 0x8662FE0, struct.pack("<I", r))
            mu.mem_write(AP_VA + 0x8663030, struct.pack("<I", r))
        elif off == 0x27FA4BC:
            stub_state["resync"].append(struct.unpack("<I", uc.mem_read(uc.reg_read(X(0)), 4))[0])
        elif off == 0x1ACA6D0:
            stub_state["mp_sends"] += 1
        elif off == 0x2BEB630:
            mu.mem_write(cur_menu_va, struct.pack("<I", stub_state["cur_menu"]))
            uc.reg_write(X(0), cur_menu_va)

    def on_ap_svc(uc, _i, _):
        nr = uc.reg_read(X(8))
        if nr == 222:
            p = ANON_VA[0]
            ANON_VA[0] += 0x1000
            uc.reg_write(X(0), p)
        elif nr == 215:
            uc.reg_write(X(0), 0)
        else:
            raise AssertionError(f"unexpected svc {nr}")

    mu.hook_add(UC_HOOK_CODE, on_ap_code, begin=AP_VA, end=AP_VA + 0x4000000)
    mu.hook_add(UC_HOOK_INTR, on_ap_svc)

    # Set Movie dial (still_movie_switch=1) + Direct Rec=1 + M mode (exp=5) + NTSC (std=0)
    mu.mem_write(AP_VA + 0x86CD230, struct.pack("<I", 1))
    mu.mem_write(AP_VA + 0x86762A8, struct.pack("<I", 5))
    mu.mem_write(AP_VA + 0x86455B0, struct.pack("<I", 1))
    mu.mem_write(AP_VA + 0x86771F8, struct.pack("<I", 0))
    mu.mem_write(AP_VA + 0x8661D98, struct.pack("<I", 6))

    # Build minimal FX2 layout0 buffer: d[1]=1 tab, tab[0]=1 group, group[3]=0, group[5]=1, group[6]=34, group[7]=1, d[8074]=2
    l0 = AP_VA + 0x84AD1B0
    mu.mem_write(l0 + 4, struct.pack("<I", 1))                # 1 tab
    mu.mem_write(l0 + 8, struct.pack("<I", 1))                # 1 group
    mu.mem_write(l0 + 12 + 12, struct.pack("<III", 0, 0, 1))  # group[3]=0, group[4]=0, group[5]=1
    mu.mem_write(l0 + 12 + 24, struct.pack("<II", 34, 1))     # group[6]=34, group[7]=1
    mu.mem_write(l0 + 8074 * 4, struct.pack("<I", 2))         # movie tab (1009-stride)

    def call_ap(off_or_va, args=(), end=None):
        for idx, val in enumerate(args):
            uc_r = getattr(A, f"UC_ARM64_REG_X{idx}")
            mu.reg_write(uc_r, val)
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(AP_VA + off_or_va, STOP if end is None else AP_VA + end)
        return mu.reg_read(X(0))

    # Fail-closed guard against mismatched libmpr.so
    mu.mem_write(AP_VA + 0x5B91B50, struct.pack("<Q", MPR_OLD_VA + 0xF2B18))
    assert call_ap(syms["ext_sync_libmpr_og"], [1]) == 0
    assert struct.unpack("<I", mu.mem_read(MPR_OLD_VA + 0x459220, 4))[0] == 0
    mu.mem_write(AP_VA + EXT_STATE_SLOT, struct.pack("<Q", 0))
    mu.mem_write(AP_VA + 0x5B91B50, struct.pack("<Q", MPR_VA + 0xF2B18))

    # Call hooked ext_display (0x1EAAB20): lazy State at 0x0A04A800, 7 RB inserts, inserts MENU=1567 into FX2 layout0!
    call_ap(0x1EAAB20, [0, 0, l0], end=0x1EAAB24)
    st_ptr = struct.unpack("<Q", mu.mem_read(AP_VA + EXT_STATE_SLOT, 8))[0]
    assert st_ptr != 0 and len(inserts) == 7
    assert struct.unpack("<I", mu.mem_read(l0 + 12 + 20, 4))[0] == 2
    assert struct.unpack("<I", mu.mem_read(l0 + 12 + 32, 4))[0] == 1567

    # Select 3.5K OG (ITEM_OG=5595) -> selected=2, libmpr+0x459220=1, wire=0xA7
    call_ap(syms["ext_confirm"], [5595])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 2
    assert struct.unpack("<I", mu.mem_read(MPR_VA + 0x459220, 4))[0] == 1
    req_buf = STACK + 0x2000
    mu.mem_write(req_buf, bytes(64))
    call_ap(syms["ext_prepare_format_input"], [req_buf])
    assert struct.unpack("<I", mu.mem_read(req_buf + 24, 4))[0] == 0x4C4C4655
    fp_buf = STACK + 0x3000
    mu.mem_write(fp_buf, bytes(128))
    mu.mem_write(req_buf + 4, struct.pack("<I", 4))
    mu.reg_write(X(19), req_buf)
    mu.reg_write(A.UC_ARM64_REG_X29, fp_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.emu_start(AP_VA + 0x38DCDE0, AP_VA + 0x38DCDE4)
    assert mu.mem_read(fp_buf + 0x6B, 1) == b"\xa7"

    # ext_apsc_wire -> w1=2; ext_vdt_proxy_pin_fmt -> 1728x1152; ext_af_window_send -> [x2, 0x270]=1
    mu.reg_write(A.UC_ARM64_REG_W1, 0)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.emu_start(AP_VA + 0x38B91A0, AP_VA + 0x38B91A4)
    assert mu.reg_read(A.UC_ARM64_REG_W1) == 2

    mu.mem_write(req_buf + 0x10, struct.pack("<I", 0))
    mu.reg_write(X(19), req_buf)
    mu.reg_write(A.UC_ARM64_REG_X29, fp_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.emu_start(AP_VA + 0x3883F9C, AP_VA + 0x3883EC0)
    assert struct.unpack("<HH", mu.mem_read(fp_buf + 0x70, 4)) == (1728, 1152)

    af_buf = STACK + 0x4000
    mu.mem_write(af_buf, bytes(0x280))
    mu.reg_write(X(2), af_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.emu_start(AP_VA + 0x1B4F380, AP_VA + 0x1B4F384)
    assert struct.unpack("<I", mu.mem_read(af_buf + 0x270, 4))[0] == 1 and stub_state["mp_sends"] == 1

    # ext_main_val_text (w1=34 -> 0x0200871F), ext_hud_text ("3.5K OG"), ext_restriction (459 -> 1)
    assert call_ap(0x1E983F0, [0, 34, 0]) == 0x0200871F
    mu.reg_write(X(21), STACK + 0x5000)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.emu_start(AP_VA + 0x1B4BD48, AP_VA + 0x1B4BD4C)
    assert mu.mem_read(mu.reg_read(X(3)), 8).split(b"\x00", 1)[0] == b"3.5K OG"
    assert call_ap(0x1EA27F0, [0, 459]) == 1

    # ext_dlg_menu_id_ptr: MENU=1567 maps to 34; other menus pass through
    p_dlg = call_ap(0x1DC5E80, [], end=0x1DC5E84)
    assert struct.unpack("<I", mu.mem_read(p_dlg, 4))[0] == 34
    stub_state["cur_menu"] = 99
    p_dlg2 = call_ap(0x1DC5E80, [], end=0x1DC5E84)
    assert struct.unpack("<I", mu.mem_read(p_dlg2, 4))[0] == 99

    # ext_list_populate: verify FX2 [x19, 0x20] -> token [x1, 0x60] == *(0x7C56498) sets [buf+0xd900]=9
    mu.mem_map(list_buf_va, 0x10000)
    fake_tok = 0x123456789ABCDEF0
    mu.mem_write(AP_VA + 0x7C56498, struct.pack("<Q", fake_tok))
    obj_x19 = STACK + 0x6000
    sub_x1 = STACK + 0x6200
    mu.mem_write(obj_x19 + 0x20, struct.pack("<Q", sub_x1))
    mu.mem_write(sub_x1 + 0x60, struct.pack("<Q", fake_tok))
    mu.mem_write(sub_x1 + 0x70, struct.pack("<Q", list_buf_va))
    mu.mem_write(list_buf_va + 0xD900, struct.pack("<I", 6))
    mu.reg_write(X(19), obj_x19)
    call_ap(0x24D9C44, [obj_x19], end=0x24D9C48)
    assert struct.unpack("<I", mu.mem_read(list_buf_va + 0xD900, 4))[0] == 9
    # Non-matching token leaves count untouched
    mu.mem_write(sub_x1 + 0x60, struct.pack("<Q", fake_tok ^ 1))
    mu.mem_write(list_buf_va + 0xD900, struct.pack("<I", 5))
    mu.reg_write(X(19), obj_x19)
    call_ap(0x24D9C44, [obj_x19], end=0x24D9C48)
    assert struct.unpack("<I", mu.mem_read(list_buf_va + 0xD900, 4))[0] == 5

    # ext_format_interlock: prop 0x517 mismatch clears selected
    ilk_obj = STACK + 0x7000
    ilk_dst = AP_VA + 0x8661D98
    mu.mem_write(ilk_obj + 16, struct.pack("<I", 0x517))
    mu.reg_write(X(19), ilk_obj)
    mu.reg_write(A.UC_ARM64_REG_W20, 8)
    call_ap(0x2954CB0, [ilk_dst], end=0x2954CB4)
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 0

    # Switch to PAL (std=1) and select 5.8Kto4K (5597) & 5.8KtoHD (5598) -> libmpr_flag==0!
    mu.mem_write(AP_VA + 0x86771F8, struct.pack("<I", 1))
    call_ap(syms["ext_confirm"], [5597])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 4
    assert struct.unpack("<I", mu.mem_read(MPR_VA + 0x459220, 4))[0] == 0
    call_ap(syms["ext_confirm"], [5598])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 5
    assert stub_state["fmt"] == 10

    # Stock File Format exit restores selected=0
    call_ap(0x1F64534, [AP_VA + 0x8642288, 6], end=0x1F64538)
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 0
    lines.append("[3/6] functional FX2 appFw.so runtime proof: lazy UI registration, 0xA6..0xAA confirms, wire 0xA7, libmpr+0x459220 sync, 0x517 interlock, list_populate, fail-closed, stock exit")
    results["functional_proof"] = {"passed": True}

    # 4. FU38 (level 38) putback -> bit-exact restoration + stock idempotence
    o38, st38 = run_pb_elf(built[38], ram0, seg0_end)
    assert "DONE: every site holds the target bytes (put back)" in o38
    assert bytes(ram0) == stock_seg0
    o38_id, st38_id = run_pb_elf(built[38], ram0, seg0_end)
    assert "NOTHING TO DO" in o38_id and st38_id["writes"] == 0
    lines.append("[4/6] FU38 putback + stock idempotence: restored bit-exact FX2 appFw.so")
    results["putback_fu38"] = {"passed": True, "writes": st38["writes"], "idempotent_writes": st38_id["writes"]}

    # 5. Guard refusals (both READY and APPLIED)
    refusals = 0
    for lvl, base_img, corrupt_va in ((37, stock_seg0, 0x197FFF0), (37, stock_seg0, 0x38DCDE0), (38, patched_seg0, 0x1983000)):
        bad = bytearray(base_img)
        bad[corrupt_va] ^= 0xFF
        before = bytes(bad)
        o, st = run_pb_elf(built[lvl], bad, seg0_end)
        assert st["writes"] == 0 and bytes(bad) == before and "refused:" in o
        refusals += 1
    lines.append(f"[5/6] guard refusals: {refusals}/{refusals} refused with 0 writes")
    results["wrong_guard_refusals"] = {"passed": True, "count": refusals}

    # 6. Write/readback failure rollbacks
    rollbacks = 0
    for lvl, base_img, fail_pt in ((37, stock_seg0, 10), (37, stock_seg0, 200), (38, patched_seg0, 10)):
        bad = bytearray(base_img)
        o, _ = run_pb_elf(built[lvl], bad, seg0_end, fail_write_after=fail_pt)
        assert bytes(bad) == base_img
        assert "NOT DONE: a step failed; every site this run touched was put back" in o
        rollbacks += 1
    lines.append(f"[6/6] readback-failure rollbacks: {rollbacks}/{rollbacks} restored bit-exact")
    results["rollbacks"] = {"passed": True, "count": rollbacks}
    return lines, results


def write_design_json(s0_sites: list, guards: list, build_id: str, dest: Path) -> None:
    doc = {
        "design": "extfmt_fx2_v1",
        "build": "fx2_101",
        "build_id": build_id,
        "title": "Extended Format menu (1567 / page 1589, items 5593..5598) in appFw.so RAM (0xA6/A7/A8/A9/AA)",
        "kind": "pb_block",
        "levels_base": FU_BASE,
        "levels": {
            "check": f"FU36 ({LEVELS[36][1]})",
            "apply": f"FU37 ({LEVELS[37][1]})",
            "putback": f"FU38 ({LEVELS[38][1]})",
        },
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "artifact": "appFw.so, RAM only",
        "appfw_sha256": APPFW_SHA256,
        "patches": [
            {"binary": "appFw.so", "kind": "cave" if "c_" in note else "hook",
             "va": hex(va), "old": old.hex(), "new": new.hex(), "note": note}
            for va, old, new, note in s0_sites
        ],
        "guards": [
            {"binary": "appFw.so", "va": hex(va), "expected": gb.hex(), "note": note}
            for va, gb, note in guards
        ],
        "pointers": [],
        "trees": [],
        "summary": {
            "sites": len(s0_sites),
            "guards": len(guards),
            "state_slot_va": hex(EXT_STATE_SLOT),
            "nvram_writes": 0,
            "goes_with": ["og35k_mpr_av_fx2_v1"],
        },
    }
    dest.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def resolve_appfw(fw_dev: str | None, appfw_arg: str | None) -> Path:
    if appfw_arg:
        return Path(appfw_arg)
    root_str = fw_dev or os.environ.get("FX2_FW_DEV")
    if not root_str:
        raise SystemExit("Pass --fw-dev <dir>, --appfw <appFw.so>, or set FX2_FW_DEV")
    root = Path(root_str)
    cand = root / "nflasha15_unpacked/lib/appFw.so"
    if cand.is_file():
        return cand
    for p in root.rglob("appFw.so"):
        if p.is_file():
            return p
    raise SystemExit(f"appFw.so not found under {root}")


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description="Build & Unicorn-test FX2 1.01 extfmt_fx2_v1")
    ap.add_argument("--fw-dev", help="Path to FX2 firmware dev directory (or set FX2_FW_DEV)")
    ap.add_argument("--appfw", help="Direct path to FX2 appFw.so")
    ap.add_argument("--out-dir", default=str(BUILT_DIR), help="Output directory for built .so files")
    args = ap.parse_args()

    ap_path = resolve_appfw(args.fw_dev, args.appfw)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    raw_ap = ap_path.read_bytes()
    got_sha = hashlib.sha256(raw_ap).hexdigest()
    assert got_sha == APPFW_SHA256, f"appFw.so sha256 mismatch: {got_sha}"

    td = HERE / "_build_tmp"
    td.mkdir(exist_ok=True)
    try:
        syms, s0_sites, guards, cave_info = compile_payload(raw_ap, td)
        build_id = write_pb_header(s0_sites, guards, HDR_OUT)
        built = compile_libs(HERE, out_dir)
    finally:
        for p in td.iterdir():
            p.unlink()
        td.rmdir()

    write_design_json(s0_sites, guards, build_id, DESIGN_OUT)
    lines, test_res = emulate_all(raw_ap, built, syms, s0_sites)
    for l in lines:
        print(l)

    elfs_meta = {}
    for lvl, p in built.items():
        tag = f"FU{lvl}"
        sz = p.stat().st_size
        sh = sha256_file(p)
        print(f"BUILT {tag} {p.name}: {sz} B sha256={sh}")
        elfs_meta[tag] = {
            "path": f"built/{p.name}",
            "size_bytes": sz,
            "sha256": sh,
        }
    print(f"BUILD_ID={build_id}")

    tracked_files = [
        "build_extfmt_fx2.py",
        "ap_ext_menu_ram.c",
        "ff4k60_58k50_pb.c",
        HDR_OUT.name,
        DESIGN_OUT.name,
        *(f"built/{p.name}" for p in built.values()),
    ]
    files_meta = {
        rel: {
            "size_bytes": (HERE / rel).stat().st_size,
            "sha256": sha256_file(HERE / rel),
        }
        for rel in tracked_files
    }
    summary = {
        "design": "extfmt_fx2_v1",
        "camera": "ILME-FX2",
        "firmware": "1.01",
        "build_id": build_id,
        "levels": {
            "check": "FU36",
            "apply": "FU37",
            "putback": "FU38",
            "base": FU_BASE,
            "check_id": LEVELS[36][1],
            "apply_id": LEVELS[37][1],
            "putback_id": LEVELS[38][1],
        },
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "artifact_sha256": {
            "appFw.so": APPFW_SHA256,
        },
        "caves": cave_info,
        "state_slot": {
            "va": hex(EXT_STATE_SLOT),
            "bytes": 8,
            "region": "PT_LOAD[1] mapped slack (0x0a04a130..0x0a04b000)",
        },
        "guards": {
            "total": len(guards),
        },
        "sites": {
            "total": len(s0_sites),
            "hooks": sum(1 for _, _, _, n in s0_sites if n.startswith("hook ")),
            "cave_chunks": sum(1 for _, _, _, n in s0_sites if not n.startswith("hook ")),
        },
        "elfs": elfs_meta,
        "unicorn_tests": test_res,
        "files": files_meta,
    }
    SUMMARY_OUT.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
