"""Generate, verify, and build xml3x2_fx2_v1 (ILME-FX2 firmware 1.01) directly against libmpr.so.

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Fixes NRT XML (VideoLayout AspectRatio / ImageSize) and Long-GOP XAVC S AVC level (>= 2160p -> L5.1/L5.2)
for open-gate modes (> 2160 rows in g_videoParamComb[0]) while leaving stock 1080p/720p/16:9 untouched.

Usage:
  python -B build_xml3x2_fx2.py LIBMPR_SO OUT_JSON OUT_H
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
    UC_ARM64_REG_X26,
    UC_ARM64_REG_X29,
)

sys.dont_write_bytecode = True

DATA_DELTA = 0x10000
CAVE_VA = 0x69DD8
CAVE_MAX = 0x69E38   # 4 * 24 = 96 B inside .rela.dyn (all R_AARCH64_ABS64)
HOOK_NRT = 0x24F7A4
HOOK_NRT_RET = 0x24F7BC
COMB_WH = 0x2CDC5C   # _ZN3mpr16g_videoParamCombE[0] + 4: (u16 w, u16 h)
SITE_LVL_AVC = 0x21EF9C
LVL_FUNC = 0x21EF8C
PAGE = 0x1000


def enc_adrp(pc, target_page, rd):
    assert (target_page & 0xFFF) == 0
    delta = (target_page >> 12) - (pc >> 12)
    immlo = delta & 0x3
    immhi = (delta >> 2) & 0x7FFFF
    return struct.pack("<I", 0x90000000 | (immlo << 29) | (immhi << 5) | rd)


def enc_b(pc, target):
    diff = target - pc
    assert diff % 4 == 0
    imm26 = (diff >> 2) & 0x3FFFFFF
    return struct.pack("<I", 0x14000000 | imm26)


def enc_b_cond(pc, target, cond):
    diff = target - pc
    assert diff % 4 == 0
    imm19 = (diff >> 2) & 0x7FFFF
    return struct.pack("<I", 0x54000000 | (imm19 << 5) | cond)


def build_cave():
    # Conditional NRT XML override (stock 1080p/720p/16:9 untouched):
    #   ldrh w0, [x20, #0x5e]; mov w9, #1; cmp w0, #0x870; b.ne done
    #   ldrh w8, [x20, #0x5c]; cmp w8, #0xf00; b.ne done
    #   adrp x10, COMB_WH&~fff; ldr w8, [x10, #COMB_WH&fff]; lsr w10, w8, #16
    #   cmp w10, #0x870; b.ls done
    #   uxth w8, w8; str w8, [x29, #0x70]; mov w0, w10; mov w9, #0
    # done:
    #   strb wzr, [x29, #0x80]; str w0, [x29, #0x74]; strb wzr, [x29, #0xa8]; strb w9, [x29, #0x78]; b HOOK_NRT_RET
    done_va = CAVE_VA + 16 * 4
    insns = [
        bytes.fromhex("80be4079"),                           # 0x00: ldrh w0, [x20, #0x5e]
        bytes.fromhex("29008052"),                           # 0x04: mov w9, #1
        bytes.fromhex("1fc02171"),                           # 0x08: cmp w0, #0x870
        enc_b_cond(CAVE_VA + 0x0C, done_va, 1),              # 0x0c: b.ne done
        bytes.fromhex("88ba4079"),                           # 0x10: ldrh w8, [x20, #0x5c]
        bytes.fromhex("1f013c71"),                           # 0x14: cmp w8, #0xf00
        enc_b_cond(CAVE_VA + 0x18, done_va, 1),              # 0x18: b.ne done
        enc_adrp(CAVE_VA + 0x1C, COMB_WH & ~0xFFF, 10),      # 0x1c: adrp x10, #0x2cd000
        struct.pack("<I", 0xB9400148 | (((COMB_WH & 0xFFF) >> 2) << 10)),  # 0x20: ldr w8, [x10, #0xc5c]
        bytes.fromhex("0a7d1053"),                           # 0x24: lsr w10, w8, #16
        bytes.fromhex("5fc12171"),                           # 0x28: cmp w10, #0x870
        enc_b_cond(CAVE_VA + 0x2C, done_va, 9),              # 0x2c: b.ls done
        bytes.fromhex("083d0053"),                           # 0x30: uxth w8, w8
        bytes.fromhex("a87300b9"),                           # 0x34: str w8, [x29, #0x70]
        bytes.fromhex("e0030a2a"),                           # 0x38: mov w0, w10
        bytes.fromhex("09008052"),                           # 0x3c: mov w9, #0
        bytes.fromhex("bf030239"),                           # 0x40: strb wzr, [x29, #0x80]
        bytes.fromhex("a07700b9"),                           # 0x44: str w0, [x29, #0x74]
        bytes.fromhex("bfa30239"),                           # 0x48: strb wzr, [x29, #0xa8]
        bytes.fromhex("a9e30139"),                           # 0x4c: strb w9, [x29, #0x78]
        enc_b(CAVE_VA + 0x50, HOOK_NRT_RET),                 # 0x50: b HOOK_NRT_RET
    ]
    cave = b"".join(insns)
    assert CAVE_VA + len(cave) <= CAVE_MAX
    return cave


def load_libmpr_into_unicorn(libmpr_bytes, elf, cave_bytes, patched=False):
    raw = bytearray(libmpr_bytes)
    if patched:
        raw[CAVE_VA:CAVE_VA + len(cave_bytes)] = cave_bytes
        raw[SITE_LVL_AVC:SITE_LVL_AVC + 4] = bytes.fromhex("22040054")
        raw[HOOK_NRT:HOOK_NRT + 4] = enc_b(HOOK_NRT, CAVE_VA)

    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    IMG = 0x10000000
    IMG_SPAN = 0x500000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(IMG, IMG_SPAN, UC_PROT_READ | UC_PROT_WRITE)

    for seg in loads:
        mu.mem_write(IMG + seg["p_vaddr"], bytes(raw[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]]))

    rela = elf.get_section_by_name(".rela.dyn")
    for r in rela.iter_relocations():
        if r["r_info_type"] == 1027:
            mu.mem_write(IMG + r["r_offset"], struct.pack("<Q", IMG + r["r_addend"]))

    rodata = elf.get_section_by_name(".rodata")
    ro_lo = (rodata["sh_addr"] + PAGE - 1) & ~(PAGE - 1)
    ro_hi = (rodata["sh_addr"] + rodata["sh_size"] + PAGE - 1) & ~(PAGE - 1)
    mu.mem_protect(IMG, ro_lo, UC_PROT_READ | UC_PROT_EXEC)
    mu.mem_protect(IMG + ro_lo, ro_hi - ro_lo, UC_PROT_READ)
    rw_lo = loads[1]["p_vaddr"] & ~(PAGE - 1)
    mu.mem_protect(IMG + rw_lo, IMG_SPAN - rw_lo, UC_PROT_READ | UC_PROT_WRITE)

    mu.mem_map(0x20000000, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_map(0x30000000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    mu.mem_write(0x30000000, bytes.fromhex("c0035fd6"))
    return mu, IMG


def eval_nrt_hook(mu, IMG, param_w, param_h, comb_w, comb_h):
    mu.mem_write(IMG + COMB_WH, struct.pack("<HH", comb_w, comb_h))
    x29 = 0x20040000
    x20 = 0x20020000
    x22 = 0x20021000
    x24 = 0x20022000
    x26 = 0x20023000
    mu.mem_write(x29, b"\xaa" * 0x100)
    mu.mem_write(x20, b"\x00" * 0x100)
    mu.mem_write(x20 + 0x5C, struct.pack("<HH", param_w, param_h))
    mu.mem_write(x20 + 0x48, struct.pack("<I", 0x0018061F))  # frame_rate marker
    mu.mem_write(x22 + 8, struct.pack("<Q", 0x20024000))

    mu.reg_write(UC_ARM64_REG_SP, 0x20080000)
    mu.reg_write(UC_ARM64_REG_LR, 0x30000000)
    mu.reg_write(UC_ARM64_REG_X29, x29)
    mu.reg_write(UC_ARM64_REG_X20, x20)
    mu.reg_write(UC_ARM64_REG_X22, x22)
    mu.reg_write(UC_ARM64_REG_X23, 0)
    mu.reg_write(UC_ARM64_REG_X24, x24)
    mu.reg_write(UC_ARM64_REG_X26, x26)
    # Run from 0x24f794 (ldrh w0, [x20, #0x5c] -> str w0, [x29, #0x70]) through hook up to 0x24f7c8 (before external call)
    mu.emu_start(IMG + 0x24F794, IMG + 0x24F7C8, count=200)
    out_w = struct.unpack("<I", bytes(mu.mem_read(x29 + 0x70, 4)))[0]
    out_h = struct.unpack("<I", bytes(mu.mem_read(x29 + 0x74, 4)))[0]
    out_asp = mu.mem_read(x29 + 0x78, 1)[0]
    out_80 = mu.mem_read(x29 + 0x80, 1)[0]
    out_a8 = mu.mem_read(x29 + 0xA8, 1)[0]
    assert out_80 == 0 and out_a8 == 0
    return out_w, out_h, out_asp


def eval_calc_level(mu, IMG, h, fps_unit):
    x1 = 0x20030000
    mu.mem_write(x1, b"\x00" * 0x40)
    mu.mem_write(x1 + 0x28, struct.pack("<H", h))
    mu.mem_write(x1 + 0x20, struct.pack("<I", fps_unit))
    mu.reg_write(UC_ARM64_REG_SP, 0x20080000)
    mu.reg_write(UC_ARM64_REG_LR, 0x30000000)
    mu.reg_write(UC_ARM64_REG_X1, x1)
    mu.emu_start(IMG + LVL_FUNC, 0x30000000, count=200)
    return mu.reg_read(UC_ARM64_REG_W0)


def write_pb_header(b, cave_bytes, sha_mpr, out_h):
    def c_bytes(buf):
        return ", ".join("0x%02x" % x for x in buf)

    hook_target = enc_b(HOOK_NRT, CAVE_VA)
    entries = []
    # ELF header guard (0..64, 4 x 16B)
    for o in range(0, 64, 16):
        entries.append((o, 16, 0, b[o:o + 16], b[o:o + 16], "ELF header guard"))
    # Cave prefix guard (0x69dc0..0x69dd8)
    for o, ln in ((0x69DC0, 16), (0x69DD0, 8)):
        entries.append((o, ln, 0, b[o:o + ln], b[o:o + ln], "cave prefix guard"))
    # Cave chunks (0x69dd8..0x69e2c, written BEFORE hook)
    for o in range(0, len(cave_bytes), 16):
        ch = cave_bytes[o:o + 16]
        va = CAVE_VA + o
        entries.append((va, len(ch), 1, b[va:va + len(ch)], ch, "scoped NRT XML cave chunk (.rela.dyn)"))
    # Cave suffix guard (0x69e2c..0x69e38, 12B)
    entries.append((0x69E2C, 12, 0, b[0x69E2C:0x69E38], b[0x69E2C:0x69E38], "cave suffix guard"))
    # CalcCodecLevel guards + site
    entries.append((0x21EF8C, 16, 0, b[0x21EF8C:0x21EF9C], b[0x21EF8C:0x21EF9C], "CalcCodecLevel prefix guard"))
    entries.append((SITE_LVL_AVC, 4, 1, bytes.fromhex("20040054"), bytes.fromhex("22040054"), "Long-GOP AVC level b.eq -> b.hs (h >= 2160)"))
    entries.append((0x21EFA0, 16, 0, b[0x21EFA0:0x21EFB0], b[0x21EFA0:0x21EFB0], "CalcCodecLevel suffix guard"))
    # HOOK_NRT prefix & suffix guards + hook LAST (written LAST on apply, restored FIRST on put back)
    entries.append((0x24F794, 16, 0, b[0x24F794:0x24F7A4], b[0x24F794:0x24F7A4], "NrtMetaWrapper::Init prefix guard"))
    entries.append((0x24F7A8, 16, 0, b[0x24F7A8:0x24F7B8], b[0x24F7A8:0x24F7B8], "NrtMetaWrapper::Init body guard 1"))
    entries.append((0x24F7B8, 4, 0, b[0x24F7B8:0x24F7BC], b[0x24F7B8:0x24F7BC], "NrtMetaWrapper::Init body guard 2"))
    entries.append((0x24F7BC, 16, 0, b[0x24F7BC:0x24F7CC], b[0x24F7BC:0x24F7CC], "NrtMetaWrapper::Init post-hook guard"))
    entries.append((HOOK_NRT, 4, 1, b[HOOK_NRT:HOOK_NRT + 4], hook_target, "NrtMetaWrapper::Init hook -> cave 0x69dd8 (COMMIT LAST)"))

    assert len(entries) <= 32
    rows = []
    for va, ln, kind, stk, chg, note in entries:
        stk_pad = stk + b"\x00" * (16 - ln)
        chg_pad = chg + b"\x00" * (16 - ln)
        rows.append(
            f"    {{ 0x{va:x}U, {ln}U, {kind}U, {{ {c_bytes(stk_pad)} }}, {{ {c_bytes(chg_pad)} }} }}, /* {note} */"
        )

    hdr = "\n".join([
        "/* Generated by build_xml3x2_fx2.py from xml3x2_fx2_v1.json (FX2 1.01). Do not edit. */",
        f"/* libmpr.so {sha_mpr[:16]}...; seg0 cave+sites={len(entries)} entries ({sum(1 for e in entries if e[2])} write sites). */",
        '#define PB_DESIGN "xml3x2_fx2_v1"',
        '#define PB_LIB "libmpr.so"',
        "#define PB_MAX 32",
        f"#define PB_N_S0 {len(entries)}U",
        "#define PB_N_DS 0U",
        "#define PB_N_PTR 0U",
        "#define PB_N_TREE 0U",
        "#define PB_BLOCK_BYTES 0U",
        "static const struct pb_site pb_s0[] = {",
        *rows,
        "};",
        "static const struct pb_site pb_ds[1] = {{ 0 }};",
        "static const u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = {{ 0 }};",
        "static const struct pb_treev pb_trees[1] = {{ 0 }};",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    out_h.parent.mkdir(parents=True, exist_ok=True)
    out_h.write_text(hdr, encoding="utf8")
    return entries


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: build_xml3x2_fx2.py LIBMPR_SO OUT_JSON OUT_H")
    libmpr_path, out_json, out_h = (Path(a) for a in sys.argv[1:4])
    b = libmpr_path.read_bytes()
    sha_mpr = hashlib.sha256(b).hexdigest()
    elf = ELFFile(libmpr_path.open("rb"))

    rela = elf.get_section_by_name(".rela.dyn")
    cave_bytes = build_cave()
    for off in range(CAVE_VA, CAVE_MAX, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", b, off)
        assert (r_info & 0xFFFFFFFF) == 257 and r_add == 0, f"unexpected reloc at {off:#x}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    expected_hook_mn = [
        ("ldrh", "w0, [x20, #0x5e]"),
        ("strb", "wzr, [x29, #0x80]"),
        ("str", "w0, [x29, #0x74]"),
        ("mov", "w0, #1"),
        ("strb", "wzr, [x29, #0xa8]"),
        ("strb", "w0, [x29, #0x78]"),
    ]
    hook_ins = list(md.disasm(b[HOOK_NRT:HOOK_NRT_RET], HOOK_NRT))
    assert [(i.mnemonic, i.op_str) for i in hook_ins] == expected_hook_mn
    assert b[SITE_LVL_AVC:SITE_LVL_AVC + 4] == bytes.fromhex("20040054")
    assert struct.unpack_from("<HH", b, COMB_WH) == (3840, 2160)

    mu_s, img_s = load_libmpr_into_unicorn(b, elf, cave_bytes, patched=False)
    mu_p, img_p = load_libmpr_into_unicorn(b, elf, cave_bytes, patched=True)

    # Stock vs patched NRT XML tests
    nrt_cases = [
        # (param_w, param_h, comb_w, comb_h, exp_stock, exp_patched)
        (1920, 1080, 3840, 2560, (1920, 1080, 1), (1920, 1080, 1)),  # 1080p stays untouched!
        (1280, 720, 3840, 2560, (1280, 720, 1), (1280, 720, 1)),     # 720p stays untouched!
        (3840, 2160, 3840, 2160, (3840, 2160, 1), (3840, 2160, 1)),  # Stock 4K 16:9 stays untouched!
        (3840, 2160, 3840, 2560, (3840, 2160, 1), (3840, 2560, 0)),  # 3840x2560 open gate -> 3840x2560, no aspectRatio="16:9"!
        (3840, 2160, 4224, 2816, (3840, 2160, 1), (4224, 2816, 0)),  # 4224x2816
        (3840, 2160, 5760, 3840, (3840, 2160, 1), (5760, 3840, 0)),  # 5.7K
        (3840, 2160, 6912, 2880, (3840, 2160, 1), (6912, 2880, 0)),  # 6.9K 2.4:1
    ]
    for pw, ph, cw, ch, exp_s, exp_p in nrt_cases:
        assert eval_nrt_hook(mu_s, img_s, pw, ph, cw, ch) == exp_s
        assert eval_nrt_hook(mu_p, img_p, pw, ph, cw, ch) == exp_p

    # Stock vs patched CalcCodecLevel tests (fps_unit: 0x180000 = 24p/25p/30p -> L5.1=51; 0x320000/0x3bf0a6 = 50p/60p -> L5.2=52; 0x640000 = 100p/120p -> L6.0=60)
    lvl_cases = [
        (1080, 0x180000, 40, 40),
        (2160, 0x180000, 51, 51),
        (2160, 0x320000, 52, 52),
        (2560, 0x180000, 40, 51),
        (2560, 0x320000, 40, 52),
        (2560, 0x640000, 40, 60),
        (2816, 0x180000, 40, 51),
        (2880, 0x180000, 40, 51),
        (3840, 0x180000, 40, 51),
    ]
    for h, fps_u, exp_s, exp_p in lvl_cases:
        assert eval_calc_level(mu_s, img_s, h, fps_u) == exp_s
        assert eval_calc_level(mu_p, img_p, h, fps_u) == exp_p

    print(f"Verified {len(nrt_cases)} NrtMetaWrapper::Init + {len(lvl_cases)} CalcCodecLevel cases in Unicorn: ALL PASS")

    patches = []
    for o in range(0, len(cave_bytes), 16):
        ch = cave_bytes[o:o + 16]
        va = CAVE_VA + o
        patches.append({"binary": "libmpr.so", "kind": "X-cave", "file_off": hex(va), "va": hex(va),
                        "old": b[va:va + len(ch)].hex(), "new": ch.hex(), "code": True,
                        "note": "scoped NRT XML cave chunk (.rela.dyn)"})
    patches.append({"binary": "libmpr.so", "kind": "L2-lvl-avc", "file_off": hex(SITE_LVL_AVC), "va": hex(SITE_LVL_AVC),
                    "old": "20040054", "new": "22040054", "code": True, "note": "Long-GOP AVC level b.eq -> b.hs (h >= 2160)"})
    patches.append({"binary": "libmpr.so", "kind": "X-hook", "file_off": hex(HOOK_NRT), "va": hex(HOOK_NRT),
                    "old": b[HOOK_NRT:HOOK_NRT + 4].hex(), "new": enc_b(HOOK_NRT, CAVE_VA).hex(), "code": True,
                    "note": "NrtMetaWrapper::Init hook -> cave 0x69dd8 (COMMIT LAST)"})

    design = {
        "design": "xml3x2_fx2_v1",
        "build": "fx2_101",
        "camera": "ILME-FX2 (FX2), firmware 1.01",
        "title": "Scoped 3:2 XML sidecar + Long-GOP XAVC S AVC level polish for open gate",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "generated_by": "build_xml3x2_fx2.py",
        "artifact_sha256": {"libmpr.so": sha_mpr},
        "window": [hex(CAVE_VA), hex(CAVE_MAX)],
        "cave_used": [hex(CAVE_VA), hex(CAVE_VA + len(cave_bytes))],
        "comb_wh_va": hex(COMB_WH),
        "hooks": [hex(HOOK_NRT)],
        "patches": patches,
        "verify": {"ok": True, "nrt_cases": len(nrt_cases), "lvl_cases": len(lvl_cases)},
        "not_checked": ["on a camera"],
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
    entries = write_pb_header(b, cave_bytes, sha_mpr, out_h)
    print(f"Wrote {out_json} and {out_h} ({len(entries)} pb_s0 entries, cave {len(cave_bytes)}B at {CAVE_VA:#x}..{CAVE_VA+len(cave_bytes):#x})")


if __name__ == "__main__":
    main()
