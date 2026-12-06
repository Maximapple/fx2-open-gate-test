"""Generate verified 4-byte-aligned FX2 1.01 De-Squeeze AF / Remote / Tracking Box Fix (offline-emulated only).

Outputs:
  - windows/tools/modding/designs/desqueeze_af_fx2_v1.json (DA43 check, DA44 apply, DA45 putback)
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_desqueeze_af_fx2_v1.h

Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
Note: FX2 1.01 cpapp-b.bin natively supports de-squeeze codes 1..5 (1.3x, 1.5x, 1.65x, 1.8x, 2.0x), and U37 (dsqmenu_fx2_v1)
already provides 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1 (1.7x), and vertical anamorphic ratios, so no extra ratio hook is needed.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

LOAD_BASE = 0x108000
CPAPP_SHA256 = "eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29"

# Verified dead-zero .text tail (< 0x00ccd000 .rodata XN boundary, > hdmi32 cave 0x00ccc680..0x00ccc6e0, < Wave 1 ddxbase 0x00cccf30)
D_PRE_GUARD_VA = 0x00CCC6F0
D_CODE_VA = 0x00CCC700
CAVE_LIMIT = 0x00CCCE00

REPO = Path(__file__).resolve().parents[4]
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
HELPER_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"


def default_cpapp() -> Path:
    for var in ("FX2_CPAPP_B", "FX2_CPAPP"):
        env = os.environ.get(var)
        if env:
            return Path(env)
    raise RuntimeError("Pass --cpapp or set FX2_CPAPP_B to ILME-FX2 1.01 cpapp-b.bin")


def find_zig_cc():
    r = subprocess.run([sys.executable, "-c", "import ziglang"], capture_output=True)
    if r.returncode == 0:
        return [sys.executable, "-m", "ziglang", "cc"]
    pz = Path(sys.executable).resolve().parent / "python-zig"
    if pz.is_file():
        return [str(pz), "cc"]
    for name in ("python-zig", "zig"):
        exe = shutil.which(name)
        if exe:
            return [exe, "cc"]
    raise RuntimeError("No zig / python-zig compiler found")


def read_cp(cp: bytes, va: int, n: int) -> bytes:
    off = va - LOAD_BASE
    assert 0 <= off and off + n <= len(cp)
    return cp[off : off + n]


def encode_thumb2_bl(src: int, dst: int) -> bytes:
    assert src % 2 == 0 and dst % 2 == 0
    off = dst - (src + 4)
    assert -(1 << 24) <= off < (1 << 24)
    imm = off & 0x1FFFFFF
    s = (imm >> 24) & 1
    i1 = (imm >> 23) & 1
    i2 = (imm >> 22) & 1
    j1 = (i1 ^ 1) ^ s
    j2 = (i2 ^ 1) ^ s
    imm10 = (imm >> 12) & 0x3FF
    imm11 = (imm >> 1) & 0x7FF
    return struct.pack("<HH", 0xF000 | (s << 10) | imm10, 0xD000 | (j1 << 13) | (j2 << 11) | imm11)


def assemble_thumb2(zig_cc, asm_src: str, base_addr: int, syms: dict) -> tuple:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        s_path = td_p / "cave.S"
        ld_path = td_p / "cave.ld"
        elf_path = td_p / "cave.elf"
        s_path.write_text(asm_src, encoding="ascii")
        ld_lines = [f"{k} = {v:#x};" for k, v in syms.items()]
        ld_lines.append(f"SECTIONS {{ . = {base_addr:#x}; .text : {{ *(.text*) }} }}")
        ld_path.write_text("\n".join(ld_lines) + "\n", encoding="ascii")
        subprocess.run(
            zig_cc
            + [
                "-target",
                "arm-linux-gnueabihf",
                "-mthumb",
                "-mcpu=cortex_a9",
                "-mfpu=vfpv3-d16",
                "-nostdlib",
                f"-Wl,-T,{ld_path}",
                "-Wl,-e,0",
                str(s_path),
                "-o",
                str(elf_path),
            ],
            check=True,
        )
        elf = elf_path.read_bytes()

    e_shoff = struct.unpack_from("<I", elf, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 46)
    shdrs = [struct.unpack_from("<10I", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]
    get_name = lambda toff, idx: elf[toff + idx : elf.find(b"\x00", toff + idx)].decode("ascii", "ignore")

    text_bytes = symtab = strtab_off = None
    for sh in shdrs:
        name = get_name(shstr_off, sh[0])
        if name == ".text":
            assert sh[3] == base_addr
            text_bytes = elf[sh[4] : sh[4] + sh[5]]
        elif sh[1] == 2:
            symtab = sh
        elif name == ".strtab":
            strtab_off = sh[4]
    assert text_bytes is not None and symtab is not None and strtab_off is not None
    sym_map = {}
    for off in range(0, symtab[5], symtab[9]):
        st_name, st_value = struct.unpack_from("<II", elf, symtab[4] + off)
        if st_name:
            sym_map[get_name(strtab_off, st_name)] = st_value
    return text_bytes, sym_map


def build_desqueeze_af_fx2(cp: bytes, zig_cc) -> tuple:
    assert all(b == 0 for b in read_cp(cp, D_PRE_GUARD_VA, CAVE_LIMIT - D_PRE_GUARD_VA)), "D_CODE_VA cave not zero"
    assert [struct.unpack_from("<I", read_cp(cp, 0xD68940 + 4 * i, 4))[0] for i in range(8)] == [2, 1, 0, 3, 0, 3, 0, 4]
    for a, exp in ((0x128628, 480.0), (0x128630, 640.0), (0x128EF0, 480.0), (0x128EF8, 640.0), (0x129A18, 480.0), (0x129A20, 640.0)):
        assert struct.unpack("<d", read_cp(cp, a, 8))[0] == exp, (hex(a), exp)

    asm = r"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* 0x128520 (cpActAfWindow): r0 = panel_idx, r4 = obj, r6 = dev_idx (0=LCD, 1=EVF, 2=HDMI from 0x6a14da==8),
 * lr=0x128525, exit=0x128617 (lr+0xf2).
 * Inputs: d8=panel_h, d9=y_h, d10=y_top, d11=panel_w, d12=x_w, d13=x_left */
.global d_hook_af
.thumb_func
d_hook_af:
    push {r4, r5, r6, lr}
    add lr, lr, #0xf2
    str lr, [sp, #12]
    movw r1, #0x1e58
    ldr r1, [r4, r1]
    subs r1, r1, #1
    movw r2, #0x96d4
    movt r2, #0x00f7
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d8
    vmul.f64 d3, d7, d9         /* d3 = y_h */
    vmul.f64 d2, d7, d10        /* d2 = y_top */
    movw r3, #640
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d11
    vmul.f64 d1, d7, d12        /* d1 = x_w */
    vmul.f64 d0, d7, d13        /* d0 = x_left */
    bl d_check_common_m1
    pop {r4, r5, r6, pc}

/* 0x128e28 (cpActAfWindowRemoteSend): r0 = mapped_aspect (0..4), r1 = panel_idx, lr=0x128e2d, exit=0x128ee7 (lr+0xba)
 * Inputs: d8=640.0, d9=x_w/panel_w, d10=x_left_640, d11=panel_h, d13=y_h, d14=y_top */
.global d_hook_rs
.thumb_func
d_hook_rs:
    push {r4, r5, r6, lr}
    add lr, lr, #0xba
    str lr, [sp, #12]
    movs r6, #0                 /* RemoteSend never uses HDMI path */
    mov r3, r0
    mov r0, r1
    mov r1, r3
    movw r2, #0x974c
    movt r2, #0x00f7
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d11
    vmul.f64 d3, d7, d13        /* d3 = y_h */
    vmul.f64 d2, d7, d14        /* d2 = y_top */
    vmul.f64 d1, d8, d9         /* d1 = x_w (640.0 * x_w / panel_w) */
    vmov.f64 d0, d10            /* d0 = x_left */
    bl d_check_common_mapped
    pop {r4, r5, r6, pc}

/* 0x129934 (cpActTrackingFrame): r0 = aspect_enum (1-based), r5 = panel_idx, r8 = obj + 0x4d8,
 * lr=0x129939, exit=0x129a0b (lr+0xd2).
 * Inputs: d8=panel_h, d9=y_top, d10=y_h, d11=x_left_640, d13=x_w/panel_w, d14=640.0 */
.global d_hook_trk
.thumb_func
d_hook_trk:
    push {r4, r5, r6, lr}
    add lr, lr, #0xd2
    str lr, [sp, #12]
    mov r4, r0                  /* save aspect_enum */
    sub.w r0, r8, #0x4d8        /* r0 = obj */
    bl fn_get_panel             /* 1=LCD, 2=EVF, 8=HDMI */
    movs r6, #0
    cmp r0, #8
    it eq
    moveq r6, #2                /* HDMI triggers fx2_check_hdmi */
    subs r1, r4, #1
    mov r0, r5                  /* r0 = panel_idx (0, 1, or 2) */
    movw r2, #0x97c4
    movt r2, #0x00f7
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d8
    vmul.f64 d3, d7, d10        /* d3 = y_h */
    vmul.f64 d2, d7, d9         /* d2 = y_top */
    vmul.f64 d1, d14, d13       /* d1 = x_w */
    vmov.f64 d0, d11            /* d0 = x_left */
    bl d_check_common_m1
    pop {r4, r5, r6, pc}

d_check_common_m1:
    push {lr}
    cmp r1, #7
    bhi 1f
    movw r3, #0x8940
    movt r3, #0x00d6
    ldr r1, [r3, r1, lsl #2]
    b 2f
1:
    movs r1, #0
2:
    b d_check_common_body

d_check_common_mapped:
    push {lr}
d_check_common_body:
    add.w r0, r0, r0, lsl #2
    add.w r0, r2, r0, lsl #3
    add.w r0, r0, r1, lsl #3

    vcvtr.s32.f64 s0, d0
    vcvtr.s32.f64 s2, d2
    vcvtr.s32.f64 s4, d1
    vcvtr.s32.f64 s6, d3
    vmov r1, s0                 /* r1 = x_left */
    vmov r2, s2                 /* r2 = y_top */
    vmov r3, s4                 /* r3 = x_w */
    vmov ip, s6                 /* ip = y_h */

    cmp r6, #2
    beq fx2_check_hdmi

    ldrsh r4, [r0, #0]
    subs r4, r1, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi fx2_check_2b

    ldrsh r4, [r0, #4]
    subs r4, r3, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi fx2_check_2b

    cmn r2, #5
    blt fx2_fail
    cmp ip, #160
    blt fx2_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble fx2_ok
    b fx2_fail

fx2_check_hdmi:
    cmn r1, #5
    blt fx2_fail
    cmn r2, #5
    blt fx2_fail
    cmp r3, #160
    blt fx2_fail
    cmp ip, #160
    blt fx2_fail
    add r4, r1, r3
    movw r5, #645
    cmp r4, r5
    bgt fx2_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble fx2_ok
    b fx2_fail

fx2_check_2b:
    subs r4, r1, #60
    cmp r4, #60
    bhi fx2_fail
    movw r5, #430
    subs r4, r3, r5
    cmp r4, #70
    bhi fx2_fail
    add r4, r3, r1, lsl #1
    subw r4, r4, #632
    cmp r4, #16
    bhi fx2_fail
    cmp r2, #100
    blt fx2_fail
    cmp ip, #200
    blt fx2_fail
    add r4, r2, ip
    movw r5, #380
    cmp r4, r5
    bgt fx2_fail

fx2_ok:
    movs r0, #1
    pop {pc}
fx2_fail:
    movs r0, #0
    pop {pc}
.balign 4
"""
    cave_code, syms = assemble_thumb2(zig_cc, asm, D_CODE_VA, {"fn_get_panel": 0x006A14DA | 1})
    assert len(cave_code) % 4 == 0 and D_CODE_VA + len(cave_code) <= CAVE_LIMIT

    hook_specs = [
        ("DA44-af-hook", 0x128520, bytes.fromhex("9fed430b"), "d_hook_af", "cpActAfWindow de-squeeze + HDMI r6==2 rect gate"),
        ("DA44-rs-hook", 0x128E28, bytes.fromhex("49f24c72"), "d_hook_rs", "cpActAfWindowRemoteSend de-squeeze rect gate"),
        ("DA44-trk-hook", 0x129934, bytes.fromhex("01380728"), "d_hook_trk", "cpActTrackingFrame de-squeeze + HDMI rect gate"),
    ]
    guard_specs = [
        (D_PRE_GUARD_VA, 16, "zero padding before DA cave"),
        (D_CODE_VA + len(cave_code), 16, "zero padding after DA cave"),
        (0x128468, 16, "cpActAfWindow r6 output-device dispatch"),
        (0x128510, 16, "cpActAfWindow instructions before 0x128520"),
        (0x128524, 16, "cpActAfWindow instructions after 0x128520"),
        (0x128E18, 16, "cpActAfWindowRemoteSend instructions before 0x128e28"),
        (0x128E2C, 16, "cpActAfWindowRemoteSend instructions after 0x128e28"),
        (0x129924, 16, "cpActTrackingFrame instructions before 0x129934"),
        (0x129938, 16, "cpActTrackingFrame instructions after 0x129934"),
        (0x6A14DC, 16, "get_panel_type pure getter body"),
    ]

    words = [(D_CODE_VA + off, b"\x00" * 4, cave_code[off : off + 4]) for off in range(0, len(cave_code), 4)]
    for pid, va, expected_old, sym, note in hook_specs:
        assert va % 4 == 0
        actual = read_cp(cp, va, 4)
        assert actual == expected_old, f"{pid} @ {va:#x}: {actual.hex()} != {expected_old.hex()}"
        ch = encode_thumb2_bl(va, syms[sym] & ~1)
        words.append((va, actual, ch))

    guards = [(ga, read_cp(cp, ga, glen)) for ga, glen, _ in guard_specs]
    doc = {
        "schema_version": 1,
        "design": "desqueeze_af_fx2_v1",
        "kind": "ram_words",
        "ordered": True,
        "build": "fx2_101",
        "camera": "ILME-FX2 1.01",
        "title": "De-Squeeze AF / RemoteSend / Tracking Box Fix + HDMI 3:2 Overlays (DA43/DA44/DA45)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only",
        "persistent_writes": False,
        "artifact_sha256": CPAPP_SHA256,
        "generated_by": "windows/tools/modding/fx2/gen_fx2_desqueeze_osd.py",
        "step_check": "DA43",
        "step_apply": "DA44",
        "step_putback": "DA45",
        "cave_range": [f"{D_CODE_VA:#x}", f"{D_CODE_VA + len(cave_code):#x}"],
        "sites": [
            {"ram_address": hex(a), "old": o.hex(), "new": n.hex(), "note": (
                "DA44-af-hook" if a == 0x128520 else
                "DA44-rs-hook" if a == 0x128E28 else
                "DA44-trk-hook" if a == 0x129934 else
                f"cave +{a - D_CODE_VA:#x}"
            )}
            for a, o, n in words
        ],
        "guards": [{"ram_address": hex(ga), "bytes": gb.hex(), "note": gnote} for (ga, _, gnote), (_, gb) in zip(guard_specs, guards)],
    }
    return words, guards, doc


def write_words_header(out_path: Path, design_name: str, words: list, guards: list, status: str):
    lines = [
        f"/* Auto-generated by windows/tools/modding/fx2/gen_fx2_desqueeze_osd.py ({design_name}) -- DO NOT EDIT */",
        f"/* Status: {status} */",
        "",
        f'#define WORDS_DESIGN "{design_name}"',
        "#define WORDS_ORDERED 1",
        "",
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "",
        "static const struct ram_word ram_words[] = {",
    ]
    for va, old_b, new_b in words:
        assert va % 4 == 0
        lines.append(
            f"    {{ 0x{va:08x}U, {{ {', '.join(f'0x{x:02x}' for x in old_b)} }}, {{ {', '.join(f'0x{x:02x}' for x in new_b)} }} }},"
        )
    lines += ["};", "", "static const struct ram_guard ram_guards[] = {"]
    for ga, gb in guards:
        pad = gb + b"\x00" * (16 - len(gb))
        lines.append(f"    {{ 0x{ga:08x}U, {len(gb)}U, {{ {', '.join(f'0x{x:02x}' for x in pad)} }} }},")
    lines += ["};", ""]
    out_path.write_text("\n".join(lines), encoding="utf8")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", type=Path, default=default_cpapp())
    a = ap.parse_args()
    cp = a.cpapp.read_bytes()
    assert hashlib.sha256(cp).hexdigest() == CPAPP_SHA256
    zig_cc = find_zig_cc()

    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)
    words, guards, doc = build_desqueeze_af_fx2(cp, zig_cc)
    name = doc["design"]
    out_json = DESIGNS_DIR / f"{name}.json"
    out_h = HELPER_DIR / f"expected_words_{name}.h"
    out_json.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf8")
    write_words_header(out_h, name, words, guards, doc["status"])
    print(f"Wrote {out_json} ({len(words)} sites, {len(guards)} guards) and {out_h}")


if __name__ == "__main__":
    main()
