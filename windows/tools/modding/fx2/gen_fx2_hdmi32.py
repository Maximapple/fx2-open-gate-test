"""Generate verified 4-byte-aligned FX2 1.01 HDMI 3:2 & Cinema OSD designs (offline-emulated only).

Outputs:
  - windows/tools/modding/designs/hdmi32_fx2_v1.json (HM43 check, HM44 apply, HM45 putback)
  - windows/tools/modding/designs/hdmi32_pro_fx2_v1.json (HM46 check, HM47 apply, HM48 putback)
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_hdmi32_fx2_v1.h
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_hdmi32_pro_fx2_v1.h

Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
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

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

CP_BASE = 0x108000
CP_SHA256 = "eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29"
DRV_GLOBAL = 0x01750D9C  # sensor control (0x01750860) + 0x53c: current drive mode ID (0x8c0 NTSC, 0x880 PAL)
H32_PRE_GUARD = 0x00CCC670
H32_CAVE_WINDOW = (0x00CCC680, 0x00CCC6E0)  # tiny 44B cave for pic_ratio_32 + rect_32, strictly disjoint from PRO & DA caves
PRO_PRE_GUARD = 0x00CCC4B0
PRO_CAVE_WINDOW = (0x00CCC4C0, 0x00CCC660)  # strictly inside executable .text dead-zero tail (< 0x00ccd000 XN & < Wave 1 0x00cccf30)

REPO = Path(__file__).resolve().parents[4]
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
HELPER_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"
MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def default_cpapp() -> Path:
    env = os.environ.get("FX2_CPAPP_B") or os.environ.get("FX2_CPAPP")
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


def hx(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


def disasm_list(code: bytes, addr: int):
    return [(i.address, i.bytes, i.mnemonic, i.op_str) for i in MD.disasm(code, addr)]


def assert_disasm_full(code: bytes, addr: int, expected_mnemonics=None):
    insns = disasm_list(code, addr)
    covered = sum(len(b) for _, b, _, _ in insns)
    assert covered == len(code), f"disassembly incomplete at {addr:#x}: {covered}/{len(code)}"
    if expected_mnemonics is not None:
        got = [f"{m} {o}".strip() for _, _, m, o in insns]
        assert got == expected_mnemonics, f"at {addr:#x}: got {got}, expected {expected_mnemonics}"
    return insns


def encode_thumb_b(pc_addr: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -2048 <= diff <= 2046, f"b out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xE000 | ((diff >> 1) & 0x7FF))


def encode_thumb_bcc(pc_addr: int, cond: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -256 <= diff <= 254, f"bcc out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xD000 | (cond << 8) | ((diff >> 1) & 0xFF))


def encode_thumb2_branch(pc_addr: int, target: int, link: bool) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -(1 << 24) <= diff < (1 << 24), f"b/bl out of range: {pc_addr:#x} -> {target:#x}"
    s = (diff >> 24) & 1
    i1 = (diff >> 23) & 1
    i2 = (diff >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (diff >> 12) & 0x3FF
    imm11 = (diff >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_thumb2_b_w(pc_addr: int, target: int) -> bytes:
    return encode_thumb2_branch(pc_addr, target, link=False)


def encode_thumb2_bl(pc_addr: int, target: int) -> bytes:
    return encode_thumb2_branch(pc_addr, target, link=True)


def check_no_straddling_32bit(code: bytes, base_addr: int):
    for addr, b, mnem, op in disasm_list(code, base_addr):
        if len(b) == 4:
            assert addr % 4 == 0, f"32-bit Thumb-2 '{mnem} {op}' at {addr:#x} crosses 4-byte boundary"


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


def build_hdmi32_fx2_v1(img: bytes, zig_cc):
    """Build 4B-aligned sites and 16B guards for hdmi32_fx2_v1 (zero overlap with lcd32dsq_fx2_v1)."""
    rd = lambda a, n: img[a - CP_BASE : a - CP_BASE + n]

    # 1. picture_ratio + 0x1fa328 3:2 HDMI pillarbox (disjoint from S16 which patches 0x1f9eec and guards 0x1f9e98..0x1f9f10, 0x1fa310..0x1fa320)
    cave_addr = H32_CAVE_WINDOW[0]
    asm_h32 = f"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

.global pic_ratio_32
.thumb_func
pic_ratio_32:
    cmp r0, #2
    it eq
    cmpeq r1, #2
    bne 1f
    movs r0, #2
    bx lr
1:
    b.w fn_picture_ratio

.global rect_32
.thumb_func
rect_32:
    ldr.w ip, [r7, #0x10]
    cmp r2, #2
    bne 2f
    cmp r3, #2
    bne 2f
    movs r3, #1
    movs r0, #2
    str r0, [r7, #8]
2:
    bx lr

.global pic_ratio_7217_tramp
.thumb_func
pic_ratio_7217_tramp:
    mov r1, r5
    bl pic_ratio_32
    b.w ret_7217de

.global hd15_aspect2
.thumb_func
hd15_aspect2:
    cmp r0, #2
    beq 3f
    b.w ret_hd15_else
3:
    movs r5, #4
    movs r4, #9
    b.w ret_hd_apply
.balign 4
"""
    cave_h32, syms_h32 = assemble_thumb2(
        zig_cc,
        asm_h32,
        cave_addr,
        {
            "fn_picture_ratio": 0x1F9E98 + 1,
            "ret_7217de": 0x7217DE + 1,
            "ret_hd15_else": 0x1FA7E4 + 1,
            "ret_hd_apply": 0x1FA810 + 1,
        },
    )
    assert len(cave_h32) % 4 == 0
    assert cave_addr + len(cave_h32) <= H32_CAVE_WINDOW[1], f"h32 cave overflow: {len(cave_h32)}"
    assert rd(H32_PRE_GUARD, 16 + len(cave_h32) + 16) == b"\x00" * (16 + len(cave_h32) + 16), "h32 cave not dead zeros"
    assert_disasm_full(cave_h32, cave_addr)

    stock_call_layout = rd(0x1FA6DC, 4)
    assert_disasm_full(stock_call_layout, 0x1FA6DC, ["bl #0x1f9e98"])
    new_call_layout = encode_thumb2_bl(0x1FA6DC, syms_h32["pic_ratio_32"] & ~1)

    stock_call_ch17 = rd(0x71FD9C, 4)
    assert_disasm_full(stock_call_ch17, 0x71FD9C, ["bl #0x1f9e98"])
    new_call_ch17 = encode_thumb2_bl(0x71FD9C, syms_h32["pic_ratio_32"] & ~1)

    # Atomic 4B b.w at 0x7217d8 leaves 0x7217dc (second half of stock bl + ldr r1,[r7,#0x10]) untouched!
    assert_disasm_full(rd(0x7217D8, 8), 0x7217D8, ["mov r1, r5", "bl #0x1f9e98", "ldr r1, [r7, #0x10]"])
    stock_call_7217 = rd(0x7217D8, 4)
    new_call_7217 = encode_thumb2_b_w(0x7217D8, syms_h32["pic_ratio_7217_tramp"] & ~1)
    assert_disasm_full(new_call_7217, 0x7217D8, [f"b.w #{syms_h32['pic_ratio_7217_tramp'] & ~1:#x}"])

    stock_rect32 = rd(0x1FA32C, 4)
    assert_disasm_full(stock_rect32, 0x1FA32C, ["ldr.w ip, [r7, #0x10]"])
    new_rect32 = encode_thumb2_bl(0x1FA32C, syms_h32["rect_32"] & ~1)

    # 2. hdmi_desqueeze_ratio (0x1fa728) — untouched by S16 & U37:
    #    code=4 (1.8x): 0x1fa748..0x1fa750 (5/12 -> 10/27; keep 0x1fa74e tbb halfword dfe8)
    #    Denominator word 0x1fa74c (12 -> 27) MUST precede numerator word 0x1fa748 (5 -> 10).
    stock_hd18 = rd(0x1FA744, 12)
    assert_disasm_full(stock_hd18[:-2], 0x1FA744, ["cmp r0, #4", "bhi.w #0x1fa870", "movs r5, #5", "movs r4, #0xc"])
    assert_disasm_full(rd(0x1FA74E, 4), 0x1FA74E, ["tbb [pc, r0]"])
    new_hd18 = stock_hd18[:6] + bytes.fromhex("0a251b24") + stock_hd18[10:]
    assert_disasm_full(new_hd18[:-2], 0x1FA744, ["cmp r0, #4", "bhi.w #0x1fa870", "movs r5, #0xa", "movs r4, #0x1b"])
    assert new_hd18[:6] == stock_hd18[:6] and new_hd18[-2:] == stock_hd18[-2:]
    check_no_straddling_32bit(new_hd18[6:-2], 0x1FA74A)

    #    code=1 (1.3x, aspect=1): 0x1fa764..0x1fa76c (45/104 -> 20/39; keep 0x1fa76a tbb halfword dfe8)
    stock_hd13_a1 = rd(0x1FA764, 8)
    assert_disasm_full(stock_hd13_a1[:-2], 0x1FA764, ["bhi #0x1fa7b2", "movs r5, #0x2d", "movs r4, #0x68"])
    new_hd13_a1 = stock_hd13_a1[:2] + bytes.fromhex("14252724") + stock_hd13_a1[6:]
    assert_disasm_full(new_hd13_a1[:-2], 0x1FA764, ["bhi #0x1fa7b2", "movs r5, #0x14", "movs r4, #0x27"])

    #    code=2 (1.5x): keep 0x1fa780 (`cmp r0,#7; bhi #0x1fa7d2`) intact so tbb [pc,r0] is ALWAYS guarded!
    #    Atomic 4B 0x1fa784 (`movs r5,#3; movs r4,#8` -> `movs r5,#4; movs r4,#9`) + atomic 4B 0x1fa7e0 (`b.w hd15_aspect2`).
    assert_disasm_full(rd(0x1FA780, 4), 0x1FA780, ["cmp r0, #7", "bhi #0x1fa7d2"])
    stock_hd15 = rd(0x1FA784, 4)
    assert_disasm_full(stock_hd15, 0x1FA784, ["movs r5, #3", "movs r4, #8"])
    new_hd15 = bytes.fromhex("04250924")
    assert_disasm_full(new_hd15, 0x1FA784, ["movs r5, #4", "movs r4, #9"])

    stock_hd15b = rd(0x1FA7E0, 4)
    assert_disasm_full(stock_hd15b, 0x1FA7E0, ["cmp r0, #2", "beq #0x1fa7ee"])
    new_hd15b = encode_thumb2_b_w(0x1FA7E0, syms_h32["hd15_aspect2"] & ~1)
    assert_disasm_full(new_hd15b, 0x1FA7E0, [f"b.w #{syms_h32['hd15_aspect2'] & ~1:#x}"])

    #    code=3 (1.65x, aspect=1): 0x1fa7a0..0x1fa7a8 (15/44 -> 40/99; keep 0x1fa7a6 tbb halfword dfe8)
    #    Denominator word 0x1fa7a4 (44 -> 99) MUST precede numerator word 0x1fa7a0 (15 -> 40).
    stock_hd165_a1 = rd(0x1FA7A0, 8)
    assert_disasm_full(stock_hd165_a1[:-2], 0x1FA7A0, ["bhi #0x1fa7f4", "movs r5, #0xf", "movs r4, #0x2c"])
    new_hd165_a1 = stock_hd165_a1[:2] + bytes.fromhex("28256324") + stock_hd165_a1[6:]
    assert_disasm_full(new_hd165_a1[:-2], 0x1FA7A0, ["bhi #0x1fa7f4", "movs r5, #0x28", "movs r4, #0x63"])

    #    code=5 (2.0x): 0x1fa7ec..0x1fa7f4 (3/8 -> 1/3; keep 0x1fa7ec b #0x1fa810 and 0x1fa7f2 b #0x1fa810)
    stock_hd20 = rd(0x1FA7EC, 8)
    assert_disasm_full(stock_hd20, 0x1FA7EC, ["b #0x1fa810", "movs r5, #3", "movs r4, #8", "b #0x1fa810"])
    new_hd20 = stock_hd20[:2] + bytes.fromhex("01250324") + stock_hd20[6:]
    assert_disasm_full(new_hd20, 0x1FA7EC, ["b #0x1fa810", "movs r5, #1", "movs r4, #3", "b #0x1fa810"])

    #    code=1 (1.3x, aspect>2 & 16:9) & code=3 (1.65x, aspect>2 & 16:9): 0x1fa874..0x1fa880
    stock_hd13_165 = rd(0x1FA874, 12)
    assert_disasm_full(
        stock_hd13_165,
        0x1FA874,
        ["pop {r4, r5, r6, r7, pc}", "movs r5, #0x2d", "movs r4, #0x68", "b #0x1fa810", "movs r5, #0xf", "movs r4, #0x2c"],
    )
    new_hd13_165 = (
        stock_hd13_165[:2]
        + bytes.fromhex("14252724")
        + stock_hd13_165[6:8]
        + bytes.fromhex("28256324")
    )
    assert_disasm_full(
        new_hd13_165,
        0x1FA874,
        ["pop {r4, r5, r6, r7, pc}", "movs r5, #0x14", "movs r4, #0x27", "b #0x1fa810", "movs r5, #0x28", "movs r4, #0x63"],
    )

    # 3. Disable 4:3 centre crop cleanly at unguarded 0x721e54 and 0x721538 (outside all S16 sites/guards)
    stock_crop = rd(0x721E54, 4)
    assert_disasm_full(stock_crop, 0x721E54, ["bne.w #0x721f84"])
    new_crop = encode_thumb2_b_w(0x721E54, 0x721F84)
    assert_disasm_full(new_crop, 0x721E54, ["b.w #0x721f84"])

    stock_rect = rd(0x721538, 4)
    assert_disasm_full(stock_rect, 0x721538, ["bne.w #0x7216b4"])
    new_rect = encode_thumb2_b_w(0x721538, 0x7216B4)
    assert_disasm_full(new_rect, 0x721538, ["b.w #0x7216b4"])

    sites = [
        {
            "ram_address": hex(cave_addr + off),
            "old": "00000000",
            "new": cave_h32[off : off + 4].hex(),
            "note": f"hdmi32_fx2_v1 cave word +{off:#x}",
        }
        for off in range(0, len(cave_h32), 4)
    ]
    for base, stock_b, new_b, label in (
        (0x1FA6DC, stock_call_layout, new_call_layout, "layout: bl picture_ratio -> pic_ratio_32"),
        (0x71FD9C, stock_call_ch17, new_call_ch17, "chunk 0x17 caller: bl picture_ratio -> pic_ratio_32"),
        (0x7217D8, stock_call_7217, new_call_7217, "output framing: b.w pic_ratio_7217_tramp (atomic 4B, 0x7217dc untouched)"),
        (0x1FA32C, stock_rect32, new_rect32, "calc_rect 0x1fa328: hook rect_32 for 3:2 pillarbox on 16:9 HDMI"),
        (0x1FA74C, stock_hd18[8:12], new_hd18[8:12], "hdmi_desqueeze_ratio 1.8x (code 4) den 12 -> 27 (before num->10)"),
        (0x1FA748, stock_hd18[4:8], new_hd18[4:8], "hdmi_desqueeze_ratio 1.8x (code 4) num 5 -> 10"),
        (0x1FA764, stock_hd13_a1, new_hd13_a1, "hdmi_desqueeze_ratio 1.3x (code 1, aspect=1): 45/104 -> 20/39"),
        (0x1FA784, stock_hd15, new_hd15, "hdmi_desqueeze_ratio 1.5x (code 2): set 4/9 (tbb cmp/bhi intact)"),
        (0x1FA7A4, stock_hd165_a1[4:8], new_hd165_a1[4:8], "hdmi_desqueeze_ratio 1.65x (code 3, aspect=1): den 44 -> 99 (before num->40)"),
        (0x1FA7A0, stock_hd165_a1[0:4], new_hd165_a1[0:4], "hdmi_desqueeze_ratio 1.65x (code 3, aspect=1): num 15 -> 40"),
        (0x1FA7E0, stock_hd15b, new_hd15b, "hdmi_desqueeze_ratio 1.5x 16:9 keep 4/9 via hd15_aspect2"),
        (0x1FA7EC, stock_hd20, new_hd20, "hdmi_desqueeze_ratio 2.0x (code 5) 3/8 -> 1/3 (3:1 whole frame)"),
        (0x1FA874, stock_hd13_165, new_hd13_165, "hdmi_desqueeze_ratio 1.3x 20/39 & 1.65x 40/99 (16:9)"),
        (0x721E54, stock_crop, new_crop, "desqueeze 4:3 centre crop disabled (0x721e54, disjoint from S16)"),
        (0x721538, stock_rect, new_rect, "desqueeze output-device rect crop disabled (0x721538, disjoint from S16)"),
    ):
        for off in range(0, len(stock_b), 4):
            a = base + off
            sites.append({
                "ram_address": hex(a),
                "old": stock_b[off : off + 4].hex(),
                "new": new_b[off : off + 4].hex(),
                "note": f"{label} @ {a:#x}",
            })

    guard_specs = [
        (H32_PRE_GUARD, "zero guard immediately before hdmi32 cave"),
        (cave_addr + len(cave_h32), "zero guard immediately after hdmi32 cave"),
        (0x1F9E98, "picture_ratio prologue called by pic_ratio_32"),
        (0x1FA330, "calc_rect 0x1fa328 switch immediately after 0x1fa32c hook"),
        (0x1FA6CC, "layout picture_ratio caller before 0x1fa6dc"),
        (0x71FD8C, "chunk 0x17 picture_ratio caller before 0x71fd9c"),
        (0x7217C8, "output framing before 0x7217d8"),
        (0x1FA728, "hdmi_desqueeze_ratio prologue before 0x1fa748"),
        (0x1FA754, "hdmi_desqueeze_ratio 1.3x entry before 0x1fa764"),
        (0x1FA770, "hdmi_desqueeze_ratio 1.5x entry before 0x1fa780"),
        (0x1FA790, "hdmi_desqueeze_ratio 1.65x entry before 0x1fa7a0"),
        (0x1FA7CE, "hdmi_desqueeze_ratio 1.5x branch before 0x1fa7e0"),
        (0x1FA864, "hdmi_desqueeze_ratio epilogue before 0x1fa874"),
        (0x721E4C, "crop 0x721e3c bl+cmp immediately before 0x721e54 (8B)"),
        (0x72152E, "output_rect 0x7214b6 bl+cmp before 0x721538 (10B)"),
    ]
    guards = []
    for a, note in guard_specs:
        n = 8 if a == 0x721E4C else 10 if a == 0x72152E else 16
        guards.append({"ram_address": hex(a), "bytes": rd(a, n).hex(), "note": note})

    return {
        "schema_version": 1,
        "design": "hdmi32_fx2_v1",
        "build": "fx2_101",
        "kind": "ram_words",
        "camera": "ILME-FX2 1.01",
        "title": "Clean 3:2 pillarboxed HDMI (1620x1080 / 3240x2160) & uncropped 3:2 anamorphic HDMI de-squeeze (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "windows/tools/modding/fx2/gen_fx2_hdmi32.py",
        "persistent_writes": False,
        "ordered": True,
        "compatible_with": [
            "ogsq_fx2_v1",
            "ogh2560_fx2_v1",
            "outsz2560_fx2_v1",
            "og57n_fx2_v1",
            "og57cp_fx2_v3",
            "lcd32dsq_fx2_v1",
            "dsqmenu_fx2_v1",
            "hdmi32_pro_fx2_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "guards": len(guards),
            "cave_range": [hex(cave_addr), hex(cave_addr + len(cave_h32))],
            "cave_bytes": len(cave_h32),
            "all_words_4byte_aligned": True,
            "zero_torn_thumb2_halfwords": True,
        },
        "sites": sites,
        "guards": guards,
    }


def build_hdmi32_pro_fx2_v1(img: bytes, zig_cc):
    rd = lambda a, n: img[a - CP_BASE : a - CP_BASE + n]
    cave_addr = PRO_CAVE_WINDOW[0]
    drv_lo = DRV_GLOBAL & 0xFFFF
    drv_hi = (DRV_GLOBAL >> 16) & 0xFFFF

    syms_in = {
        "fn_is_dsq": 0x73518C + 1,
        "ret_vdf_dsq": 0x1FA5EC + 1,
        "ret_vdf_stock": 0x1FA548 + 1,
        "ret_vdf_end": 0x1FA608 + 1,
    }
    asm = f"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* pillarbox_rect_3x2(u16 *rect = r0): enforce 3:2 aspect inside rect {{x, y, w, h}} without upscaling */
.global pillarbox_rect_3x2
.thumb_func
pillarbox_rect_3x2:
    ldrh r1, [r0, #4]
    ldrh r2, [r0, #6]
    cbz r1, 9f
    cbz r2, 9f
    lsls r3, r1, #1
    add.w ip, r2, r2, lsl #1
    cmp r3, ip
    beq 9f
    bhi 1f
    movw ip, #0xaaab
    movt ip, #0xaaaa
    umull ip, r3, r3, ip
    lsrs r3, r3, #1
    bic r3, r3, #1
    subs.w ip, r2, r3
    ldrh r2, [r0, #2]
    add.w r2, r2, ip, lsr #1
    bic r2, r2, #1
    strh r2, [r0, #2]
    strh r3, [r0, #6]
9:
    bx lr
1:
    lsrs.w r3, ip, #1
    bic r3, r3, #3
    subs.w ip, r1, r3
    ldrh r1, [r0]
    add.w r1, r1, ip, lsr #1
    bic r1, r1, #1
    strh r1, [r0]
    strh r3, [r0, #4]
    bx lr

/* should_apply_3x2() -> r0 in {{0, 1}}: checks *(u16*)0x1fa6dc != 0xf7ff (hdmi32_fx2_v1), else drive mode 0x8c0/0x880 */
.global should_apply_3x2
.thumb_func
should_apply_3x2:
    push {{lr}}
    movw r0, #0xa6dc
    movt r0, #0x001f
    ldrh r0, [r0]
    movw r1, #0xf7ff
    cmp r0, r1
    bne 2f
    bl is_open_gate_drive_mode
    pop {{pc}}
2:
    movs r0, #1
    pop {{pc}}

/* Hook 1 @ 0x1fa540 (ldrh.w r0, [sp, #0x40], reached only when sb == 4 HDMI): preserve 3:2 VDF OSD rect */
.global h1_vdf_osd
.thumb_func
h1_vdf_osd:
    push {{r0, r1, r2, r3, lr}}
    ldrh.w r0, [sp, #0x54]
    cbnz r0, 2f
    bl should_apply_3x2
    cbz r0, 3f
    mov r0, fp
    bl fn_is_dsq
    cmp r0, #1
    beq 1f
    add r0, sp, #0x5c
    bl pillarbox_rect_3x2
2:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_end
1:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_dsq
3:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_stock

/* Hook 2 @ 0x71fef0 (add r1, sp, #0x40; mov r0, r4): chunk 0x17 HDMI OSD rect preservation when panel_aspect ([orig_sp+0x20]) == 2 */
.global h2_chunk17_osd
.thumb_func
h2_chunk17_osd:
    push {{r2, r3, lr}}
    ldr r1, [sp, #0x2c]
    cmp r1, #2
    bne 1f
    bl should_apply_3x2
    cbz r0, 1f
    mov r0, r4
    bl fn_is_dsq
    cmp r0, #1
    beq 1f
    add r0, sp, #0x4c
    bl pillarbox_rect_3x2
1:
    pop {{r2, r3, lr}}
    add r1, sp, #0x40
    mov r0, r4
    bx lr

/* is_open_gate_drive_mode(): *(u16*)DRV_GLOBAL & 0x1fff in {{0x8c0, 0x880}} */
.global is_open_gate_drive_mode
.thumb_func
is_open_gate_drive_mode:
    movw r0, #{drv_lo:#x}
    movt r0, #{drv_hi:#x}
    ldrh r0, [r0]
    ubfx r0, r0, #0, #13
    cmp.w r0, #0x8c0
    it ne
    cmpne.w r0, #0x880
    ite eq
    moveq r0, #1
    movne r0, #0
    bx lr
.balign 4
"""
    cave, syms = assemble_thumb2(zig_cc, asm, cave_addr, syms_in)
    assert len(cave) % 4 == 0
    assert cave_addr + len(cave) <= PRO_CAVE_WINDOW[1], f"cave overflow: {len(cave)}"
    assert rd(PRO_PRE_GUARD, 16 + len(cave) + 16) == b"\x00" * (16 + len(cave) + 16), "cave region not dead zeros"
    assert_disasm_full(cave, cave_addr)

    old_h1 = rd(0x1FA540, 4)
    assert_disasm_full(old_h1, 0x1FA540, ["ldrh.w r0, [sp, #0x40]"])
    new_h1 = encode_thumb2_b_w(0x1FA540, syms["h1_vdf_osd"] & ~1)
    assert_disasm_full(new_h1, 0x1FA540, [f"b.w #{syms['h1_vdf_osd'] & ~1:#x}"])

    old_h2 = rd(0x71FEF0, 4)
    assert_disasm_full(old_h2, 0x71FEF0, ["add r1, sp, #0x40", "mov r0, r4"])
    new_h2 = encode_thumb2_bl(0x71FEF0, syms["h2_chunk17_osd"] & ~1)
    assert_disasm_full(new_h2, 0x71FEF0, [f"bl #{syms['h2_chunk17_osd'] & ~1:#x}"])

    assert_disasm_full(rd(0x73518C, 14), 0x73518C, ["push {r4, r5, r7, lr}", "add r7, sp, #8", "sub sp, #8", "mov r5, r0", "ldr r0, [r5]", "ldr.w r1, [r0, #0x688]"])
    assert_disasm_full(rd(0x1FA548, 8), 0x1FA548, ["add r2, sp, #0x2c", "mov r1, fp", "bl #0x71fff0"])
    assert_disasm_full(rd(0x1FA5EC, 4), 0x1FA5EC, ["bl #0x737ac0"])
    assert_disasm_full(rd(0x1FA608, 6), 0x1FA608, ["ldr.w r0, [fp]", "movs r1, #1"])

    sites = [
        {
            "ram_address": hex(cave_addr + off),
            "old": "00000000",
            "new": cave[off : off + 4].hex(),
            "note": f"hdmi32_pro_fx2_v1 cave word +{off:#x}",
        }
        for off in range(0, len(cave), 4)
    ]
    sites.append({"ram_address": "0x71fef0", "old": old_h2.hex(), "new": new_h2.hex(), "note": "Hook 2 chunk 0x17: preserve 3:2 HDMI OSD rect when panel_aspect==2 & !dsq"})
    sites.append({"ram_address": "0x1fa540", "old": old_h1.hex(), "new": new_h1.hex(), "note": "Hook 1 VDF HDMI OSD: preserve 3:2 rect when !dsq, else allow de-squeeze"})

    guard_specs = [
        (PRO_PRE_GUARD, "zero guard immediately before pro cave"),
        (cave_addr + len(cave), "zero guard immediately after pro cave"),
        (0x1FA530, "VDF HDMI OSD before 0x1fa540 hook (16B)"),
        (0x1FA544, "VDF HDMI OSD Cinema check after 0x1fa540 hook (16B)"),
        (0x71FD82, "chunk 0x17 caller panel_aspect store at [sp,#0x20] (12B)"),
        (0x71FEE0, "chunk 0x17 caller vtable load before 0x71fef0 hook (16B)"),
        (0x71FEF4, "chunk 0x17 caller blx r2 and margin read after 0x71fef0 hook (16B)"),
        (0x73518C, "is_desqueeze_73518c entry called by pro cave (16B)"),
    ]
    guards = []
    for a, note in guard_specs:
        n = 12 if a == 0x71FD82 else 16
        guards.append({"ram_address": hex(a), "bytes": rd(a, n).hex(), "note": note})

    return {
        "schema_version": 1,
        "design": "hdmi32_pro_fx2_v1",
        "build": "fx2_101",
        "kind": "ram_words",
        "camera": "ILME-FX2 1.01",
        "title": "HDMI Cinema OSD / VDF & chunk 0x17 3:2 OSD rect preservation (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "windows/tools/modding/fx2/gen_fx2_hdmi32.py",
        "persistent_writes": False,
        "ordered": True,
        "compatible_with": [
            "ogsq_fx2_v1",
            "ogh2560_fx2_v1",
            "outsz2560_fx2_v1",
            "og57n_fx2_v1",
            "og57cp_fx2_v3",
            "lcd32dsq_fx2_v1",
            "dsqmenu_fx2_v1",
            "hdmi32_fx2_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "guards": len(guards),
            "cave_range": [hex(cave_addr), hex(cave_addr + len(cave))],
            "cave_bytes": len(cave),
            "hook_1_vdf": "0x1fa540",
            "hook_2_chunk17": "0x71fef0",
        },
        "sites": sites,
        "guards": guards,
    }


def write_expected_header(design: dict, out_path: Path):
    name = design["design"]
    sites = design["sites"]
    guards = design["guards"]
    lines = [
        f"/* Auto-generated by {design['generated_by']} for {name}. DO NOT EDIT. */",
        f"/* Status: {design['status']} */",
        "",
        f'#define WORDS_DESIGN "{name}"',
        "#define WORDS_ORDERED 1",
        "",
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "",
        "static const struct ram_word ram_words[] = {",
    ]
    first_val, seen_tail = {}, {}
    for s in sites:
        a = int(s["ram_address"], 16)
        old_b = bytes.fromhex(s["old"])
        new_b = bytes.fromhex(s["new"])
        assert a % 4 == 0 and len(old_b) == 4 and len(new_b) == 4 and old_b != new_b
        if a in seen_tail:
            assert old_b == seen_tail[a], f"broken chain at {a:#x}: expected old={seen_tail[a].hex()}, got {old_b.hex()}"
        else:
            first_val[a] = old_b
        seen_tail[a] = new_b
        lines.append(f"    {{ 0x{a:08x}U, {{ {hx(old_b)} }}, {{ {hx(new_b)} }} }}, /* {s['note']} */")
    assert all(first_val[a] != seen_tail[a] for a in first_val), "chained writes cancel out"
    lines += ["};", "", "static const struct ram_guard ram_guards[] = {"]
    for g in guards:
        a = int(g["ram_address"], 16)
        gb = bytes.fromhex(g["bytes"])
        assert len(gb) <= 16
        pad = gb + b"\x00" * (16 - len(gb))
        lines.append(f"    {{ 0x{a:08x}U, {len(gb)}U, {{ {hx(pad)} }} }}, /* {g['note']} */")
    lines += ["};", ""]
    out_path.write_text("\n".join(lines), encoding="utf8")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", type=Path, default=default_cpapp())
    a = ap.parse_args()

    img = a.cpapp.read_bytes()
    assert hashlib.sha256(img).hexdigest() == CP_SHA256, f"cpapp-b.bin sha256 mismatch: {a.cpapp}"
    zig_cc = find_zig_cc()

    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)
    for design in (build_hdmi32_fx2_v1(img, zig_cc), build_hdmi32_pro_fx2_v1(img, zig_cc)):
        out_json = DESIGNS_DIR / f"{design['design']}.json"
        out_h = HELPER_DIR / f"expected_words_{design['design']}.h"
        out_json.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
        write_expected_header(design, out_h)
        print(f"Wrote {out_json} ({design['summary']['sites']} sites, {design['summary']['guards']} guards) and {out_h}")


if __name__ == "__main__":
    main()
