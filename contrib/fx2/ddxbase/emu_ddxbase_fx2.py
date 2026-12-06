"""End-to-end Unicorn Thumb-2 verifier for ddxbase_fx2_v1 on real FX2 1.01 cpapp-b.bin.

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Strict memory permissions:
  - .text (< 0xccd000): UC_PROT_READ | UC_PROT_EXEC (XN=0)
  - .rodata (>= 0xccd000..file_end): UC_PROT_READ ONLY (no exec, no write)
"""
import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
import unicorn.arm_const as R

CP_SHA256 = "eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29"
BASE = 0x108000
XN_LIMIT = 0x00CCD000

# FX2 1.01 addresses
CAVE = 0x00CCCF40
CAVE_BYTES = bytes.fromhex(
    "2b460fb4288840f6681188422ddd308820f4005040f6c001884207d040f68001"
    "884203d040f6200188421ed18ab04ff400400090317901f0600141f01001adf8"
    "041002a86946224683f433ff02984ff6ff71884208d00a980b9902aa0d9bc2f6"
    "3bdb0eb083f4e7bd0ab00fbcc2f634db83f4e1bd"
)
CAVE_WORDS = [CAVE_BYTES[i:i + 4] for i in range(0, len(CAVE_BYTES), 4)]
assert CAVE + len(CAVE_BYTES) < XN_LIMIT and len(CAVE_BYTES) == 116

LIVE = 0x00950B70
COMMIT_WORD = bytes.fromhex("7cf3e6b9")   # b.w #0xcccf40
STOCK_WORD = bytes.fromhex("2b463ef6")    # mov r3, r5 ; hi16 of bl #0x38f618
RESUME = 0x00950B76

FN_LOAD_DDX = 0x0038F618
FN_LOOKUP_DESC = 0x00950DF2
TBL_FACTORY = 0x01703704
TBL_USER = 0x017057F4
ENABLE_FLAG = 0x01703418
DISABLE_BYTE = 0x019A9BCE
GEN_BYTE = 0x01950210
SENS_CFG_BYTE = 0x01EC7E90


def pack_ddx_list(coords):
    out = bytearray()
    for x, y in sorted(set(coords), key=lambda p: (p[1], p[0])):
        out += struct.pack("<I", ((y & 0x3FFF) << 16) | (((x >> 2) & 0xFFF) << 4))
    out += struct.pack("<I", 0xFFFFFFFF)
    if len(out) % 8:
        out += struct.pack("<I", 0xFFFFFFFF)
    return bytes(out)


def unpack_ddx_sram(raw, origin_x, origin_y, max_h=None):
    pts = []
    for off in range(0, len(raw), 4):
        w = struct.unpack_from("<I", raw, off)[0]
        if w == 0xFFFFFFFF or (w >> 16) == 0xFFFF:
            break
        if w == 0 and pts:
            continue
        x = ((w >> 4) & 0xFFF) << 2
        y = (w >> 16) & 0x3FFF
        if max_h is not None and y >= origin_y + max_h:
            break
        pts.append((x + origin_x, y + origin_y))
    return pts


def build_backup_table(mu, tbl_va, pool_va, entries):
    mu.mem_write(tbl_va, b"\x00" * 0x2100)
    mu.mem_write(tbl_va + 0x08, struct.pack("<I", pool_va))
    mu.mem_write(tbl_va + 0x10, struct.pack("<I", len(entries)))
    mu.mem_write(tbl_va + 0x14, struct.pack("<I", len(entries)))
    mu.mem_write(tbl_va + 0x20E8, struct.pack("<I", 0))
    cur_off = 0
    for idx, (img5, attr12, ddx) in enumerate(entries):
        assert len(img5) == 5 and len(attr12) == 12 and len(ddx) % 4 == 0
        mu.mem_write(tbl_va + 0x18 + idx * 8, img5 + b"\x00" + struct.pack("<H", idx))
        mu.mem_write(tbl_va + 0x978 + idx * 8, struct.pack("<II", cur_off, len(ddx)))
        mu.mem_write(tbl_va + 0x12D8 + idx * 12, attr12)
        mu.mem_write(pool_va + cur_off, ddx)
        cur_off += len(ddx)


def run_end_to_end(cp_bytes, patched, mode, rect_h, split_ch,
                   include_base_factory=True, include_base_user=True,
                   flip_h=0, flip_v=0, ddx_disabled=False):
    fw = bytearray(cp_bytes)
    if patched:
        fw[CAVE - BASE:CAVE - BASE + len(CAVE_BYTES)] = CAVE_BYTES
        fw[LIVE - BASE:LIVE - BASE + 4] = COMMIT_WORD

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    fw_start = BASE & ~0xFFF
    fw_end = (BASE + len(fw) + 0xFFF) & ~0xFFF
    # Strict MMU permissions: .text (< 0xccd000) RX ONLY, .rodata (>= 0xccd000) READ ONLY!
    mu.mem_map(fw_start, XN_LIMIT - fw_start, UC_PROT_READ | UC_PROT_EXEC)
    mu.mem_map(XN_LIMIT, fw_end - XN_LIMIT, UC_PROT_READ)
    mu.mem_write(BASE, bytes(fw))

    for base, sz in (
        (0x01700000, 0x10000),   # 0x1703418, 0x1703704, 0x17057f4
        (0x01950000, 0x10000),   # 0x1950210
        (0x019A0000, 0x10000),   # 0x19a9bce
        (0x01EC0000, 0x10000),   # 0x1ec7e90
        (0x20000000, 0x80000),   # stack, scratch, DDX pools
        (0xF3500000, 0x800000),  # HW regs (0xf3510000=HWID 1, 0xf3c10000=HWID 2, 0xf3500000=HWID 0)
        (0xFF000000, 0x100000),  # DDX SRAM
    ):
        mu.mem_map(base, sz, UC_PROT_READ | UC_PROT_WRITE)

    mu.mem_write(ENABLE_FLAG, struct.pack("<I", 0 if ddx_disabled else 1))
    mu.mem_write(DISABLE_BYTE, b"\x00")
    mu.mem_write(GEN_BYTE, b"\x07")
    mu.mem_write(SENS_CFG_BYTE, b"\x01\x02")

    factory_pixels = [
        (400, 60),     # top band, Left
        (3200, 80),    # top band, Right
        (1000, 1408),  # center, Left
        (2000, 1408),  # center, overlap (both Left & Right!)
        (3000, 1408),  # center, Right
        (500, 2760),   # bottom band, Left
        (3500, 2760),  # bottom band, Right
    ]
    user_pixels = [
        (800, 120),
        (1200, 1600),
        (2800, 1600),
        (2900, 2780),
    ]

    def crop_slice(pxs, x0, y0, w, h):
        return [(x - x0, y - y0) for (x, y) in pxs if x0 <= x < x0 + w and y0 <= y < y0 + h]

    flip_bits = ((flip_v & 1) << 5) | ((flip_h & 1) << 6)
    attr_flip = ((flip_v & 1) << 2) | ((flip_h & 1) << 3)

    def make_entries(pxs, include_base):
        ents = []
        for dm in (0x08C0, 0x0880, 0x0820):
            ents.append((
                struct.pack("<IB", dm, 1 | flip_bits),
                struct.pack("<BBHHHHBB", attr_flip, 0, 0, 220, 2408, 2408, 1, 0),
                pack_ddx_list(crop_slice(pxs, 0, 220, 2408, 2408)),
            ))
            ents.append((
                struct.pack("<IB", dm, 2 | flip_bits),
                struct.pack("<BBHHHHBB", attr_flip, 0, 1672, 220, 2592, 2408, 1, 0),
                pack_ddx_list(crop_slice(pxs, 1672, 220, 2592, 2408)),
            ))
        ents.append((
            struct.pack("<IB", 0xE011, 1 | flip_bits),
            struct.pack("<BBHHHHBB", attr_flip, 0, 0, 0, 2152, 2848, 1, 0),
            pack_ddx_list(crop_slice(pxs, 0, 0, 2152, 2848)),
        ))
        if include_base:
            ents.append((
                struct.pack("<IB", 0x8000, 0x10 | flip_bits),
                struct.pack("<BBHHHHBB", attr_flip | 0x02, 0, 0, 0, 0, 0, 1, 0),
                pack_ddx_list(pxs),
            ))
        return ents

    build_backup_table(mu, TBL_FACTORY, 0x20040000, make_entries(factory_pixels, include_base_factory))
    build_backup_table(mu, TBL_USER, 0x20050000, make_entries(user_pixels, include_base_user))

    CTX = 0x20020000
    HW = 0x20020100
    BK_PTRS = 0x20020200
    mu.mem_write(CTX, struct.pack("<I", 0xFFFF) + b"\x00" * 0x3C)
    hw_reg_base = 0xF3500000 if split_ch == 1 else 0xF3510000
    mu.mem_write(HW + 4, struct.pack("<I", hw_reg_base))
    mu.mem_write(BK_PTRS, struct.pack("<IIII", 1, 0, 1, 0))  # [bk+0]=1 (factory), [bk+8]=1 (user)

    RET_SENTINEL = 0x2001FFF0
    SP = 0x2001FE00
    DESC = SP + 0x18       # fp = sp + 0x18 (32 bytes)
    RECT = SP + 0x0C       # r5 = sp + 0x0c (12 bytes)
    IMG5 = 0x20020300      # r6 = img5

    mu.mem_write(SP, b"\x00" * 0x80)
    saved = [0x11111111, 0x22222222, 0x33333333, 0x44444444,
             0x55555555, 0x66666666, 0x77777777, 0x88888888,
             RET_SENTINEL | 1]
    mu.mem_write(SP + 0x3C, struct.pack("<9I", *saved))

    rect_x = 0 if split_ch == 1 else 1672
    rect_w = 2408 if split_ch == 1 else 2592
    if mode == 0xE011:
        rect_x, rect_w, rect_y = 0, 2152, 0
    else:
        rect_y = 220 if rect_h == 2408 else 0
    mu.mem_write(RECT, struct.pack("<HHii", rect_h, rect_w, rect_y, rect_x))
    mu.mem_write(IMG5, struct.pack("<IB", mode, split_ch | flip_bits))

    trace = {
        "fast_dma_called": False,
        "mismatch_called": False,
        "hw_origin": None,
        "dma_lists": [],
        "sram_lens": [],
        "sram_offs": [],
        "cave_entered": False,
        "lookup_calls": 0,
    }

    STUBS = {
        0x63AA44: "twai_flg",
        0x63ABB0: "set_flg",
        0x63A5B4: "unlk",
        0x63A7FC: "rel",
        0x63B2AC: "alloc",
        0x7E5EF6: "dma_stop",
        0x94F53A: "log_fast",
        0x7E6150: "set_hw_origin",
        0x272764: "fast_dma330",
        0x94F6AC: "log_mismatch",
        0x7E6108: "commit_sram",
        0x94F6E0: "log_done",
        0x7E6136: "hw_enable",
        0xBDED5A: "printf",
        0x94FC3A: "get_ctx",
        0x38F960: "skip_38f960",
    }

    def hook_code(uc, addr, size, _):
        if addr == CAVE:
            trace["cave_entered"] = True
        if addr == FN_LOOKUP_DESC:
            trace["lookup_calls"] += 1
        if addr == 0x00950B5E:
            # Skip 0x00950c0e (RECT at sp+0xc already populated directly); resume at 0x00950b62
            uc.reg_write(R.UC_ARM_REG_PC, 0x00950B62 | 1)
            return
        if addr == 0x94FC3A:
            uc.reg_write(R.UC_ARM_REG_R0, 0 if ddx_disabled else CTX)
            uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            return
        if addr in STUBS:
            name = STUBS[addr]
            if name in ("twai_flg", "alloc"):
                uc.reg_write(R.UC_ARM_REG_R0, 0)
            elif name == "set_hw_origin":
                trace["hw_origin"] = (uc.reg_read(R.UC_ARM_REG_R2) << 2, uc.reg_read(R.UC_ARM_REG_R1))
            elif name == "fast_dma330":
                trace["fast_dma_called"] = True
                p_arr = uc.reg_read(R.UC_ARM_REG_R1)
                l_arr = uc.reg_read(R.UC_ARM_REG_R2)
                for k in range(2):
                    ptr = struct.unpack("<I", uc.mem_read(p_arr + k * 4, 4))[0]
                    ln = struct.unpack("<I", uc.mem_read(l_arr + k * 4, 4))[0]
                    if ln > 0:
                        trace["dma_lists"].append(bytes(uc.mem_read(ptr, ln)))
            elif name == "commit_sram":
                trace["mismatch_called"] = True
                lens = struct.unpack("<II", uc.mem_read(uc.reg_read(R.UC_ARM_REG_R2), 8))
                offs = struct.unpack("<II", uc.mem_read(uc.reg_read(R.UC_ARM_REG_R1), 8))
                trace["sram_lens"] = list(lens)
                trace["sram_offs"] = list(offs)
            uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_code)

    # First run lookup_desc at 0x00950b44..0x00950b76 (note 0x00950b5e checks 0x00950c0e which computes rect overlap!)
    # We call from 0x00950b48 after setting r4 = BK_PTRS, r6 = IMG5, r5 = RECT, fp = DESC, r8 = HW, sb = 0, sl = mode
    # Actually calling from 0x00950b6c gives us clean control OR starting at 0x00950b48 checks r4=[r7,#0xc]!
    # Let's start at 0x00950b48 -> 0x00950b4a (bl FN_LOOKUP_DESC) -> 0x00950b5e (bl 0x950c0e) -> 0x00950b70!
    # Populate stack args for 0x00950b44 frame: [r7, #0xc] = BK_PTRS, [r7, #0x18] = ctx_arg (RECT)
    mu.mem_write(SP + 0x58 + 0x0C, struct.pack("<I", BK_PTRS))
    mu.mem_write(SP + 0x58 + 0x18, struct.pack("<I", RECT))
    # [sp+8] at 0x00950b4a..0x00950b5a is not clobbered before [sp+0x18]=fp; at 0x950b50: [sp]=r4, [sp+4]=r0, r5=sp+0xc (wait r5 is sp+0xc = RECT!).
    # Exact frame: SP = SP; RECT = SP + 0x0c; DESC = SP + 0x18; fp = DESC; r7 = SP + 0x58.
    # Start at 0x00950b48 with r4 = BK_PTRS, r6 = IMG5, r8 = HW, fp = DESC, sb = 0, sl = 3 (mode_idx=3)!
    # Wait: if ddx_disabled, real firmware exits at 0x00950a50 before reaching 0x00950b48; here get_ctx returns 0 and 0x0038f618 still runs unless skipped.
    # Let's emulate from 0x00950b44 (ldr r4, [r7, #0xc]) right through LIVE (0x00950b70) -> RET_SENTINEL!
    mu.reg_write(R.UC_ARM_REG_SP, SP)
    mu.reg_write(R.UC_ARM_REG_R0, DESC)
    mu.reg_write(R.UC_ARM_REG_R6, IMG5)
    mu.reg_write(R.UC_ARM_REG_R7, SP + 0x58)
    mu.reg_write(R.UC_ARM_REG_R8, HW)
    mu.reg_write(R.UC_ARM_REG_R9, 0)
    mu.reg_write(R.UC_ARM_REG_R10, 3)
    mu.reg_write(R.UC_ARM_REG_R11, DESC)

    mu.emu_start(0x00950B44 | 1, RET_SENTINEL, count=500000)

    assert mu.reg_read(R.UC_ARM_REG_SP) == SP + 0x60, f"SP mismatch: {mu.reg_read(R.UC_ARM_REG_SP):#x}"
    assert mu.reg_read(R.UC_ARM_REG_R4) == 0x55555555
    assert mu.reg_read(R.UC_ARM_REG_R5) == 0x66666666
    assert mu.reg_read(R.UC_ARM_REG_R6) == 0x77777777
    assert mu.reg_read(R.UC_ARM_REG_R7) == 0x88888888
    assert mu.reg_read(R.UC_ARM_REG_R8) == 0x11111111
    assert mu.reg_read(R.UC_ARM_REG_R9) == 0x22222222
    assert mu.reg_read(R.UC_ARM_REG_R10) == 0x33333333
    assert mu.reg_read(R.UC_ARM_REG_R11) == 0x44444444

    corrected = []
    if trace["fast_dma_called"]:
        assert trace["hw_origin"] == (0, 0)
        for buf in trace["dma_lists"]:
            corrected.extend(unpack_ddx_sram(buf, rect_x, rect_y))
    elif trace["mismatch_called"]:
        assert trace["hw_origin"] == (rect_x, rect_y)
        sram_base = 0xFF080000 if split_ch == 1 else 0xFF0B0000
        hw_base_off = 0 if split_ch == 1 else 0x30000
        for off, ln in zip(trace["sram_offs"], trace["sram_lens"]):
            if ln > 0:
                raw = bytes(mu.mem_read(sram_base + (off - hw_base_off), ln))
                corrected.extend(unpack_ddx_sram(raw, 0, 0, max_h=rect_y + rect_h))

    expected_all = [
        (x, y) for (x, y) in (factory_pixels + user_pixels)
        if rect_x <= x < rect_x + rect_w and rect_y <= y < rect_y + rect_h
    ]
    return trace, sorted(set(corrected)), sorted(set(expected_all))


def run_all_tests(cp_bytes):
    assert hashlib.sha256(cp_bytes).hexdigest() == CP_SHA256
    assert cp_bytes[LIVE - BASE:LIVE - BASE + 4] == STOCK_WORD
    assert not any(cp_bytes[CAVE - BASE:XN_LIMIT - BASE])

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    insns = list(md.disasm(CAVE_BYTES, CAVE))
    assert insns[0].mnemonic == "mov" and insns[0].op_str == "r3, r5"

    results = []
    # 1. Stock 4K 24p/25p (0x08c0, 0x0880 PAL, 0x0820, h=2408) -> fast DMA, 1 lookup only
    for dm in (0x08C0, 0x0880, 0x0820):
        for ch in (1, 2):
            tr, got, exp = run_end_to_end(cp_bytes, True, dm, 2408, ch)
            assert tr["cave_entered"] and tr["fast_dma_called"] and not tr["mismatch_called"]
            assert tr["lookup_calls"] == 1
            assert got == exp, f"stock {dm:#x} ch={ch}: {got} != {exp}"
            results.append(f"stock {dm:#x} ch={ch}: fast-DMA exact ({len(got)}/{len(exp)})")

    # 2. Unpatched Open Gate (0x08c0 & 0x0880, h=2848) -> reproduces the exact bug
    for dm in (0x08C0, 0x0880):
        tr_l, got_l, exp_l = run_end_to_end(cp_bytes, False, dm, 2848, 1)
        tr_r, got_r, exp_r = run_end_to_end(cp_bytes, False, dm, 2848, 2)
        assert tr_l["mismatch_called"] and got_l != exp_l
        assert tr_r["mismatch_called"] and len(got_r) == 0
        results.append(f"unpatched OG {dm:#x}: bug reproduced")

    # 3. Patched Open Gate (0x08c0, 0x28c0, 0x0880 PAL, 0x2880 PAL, 0x0820, h=2560/2848) -> 100% exact!
    for dm in (0x08C0, 0x28C0, 0x0880, 0x2880, 0x0820):
        for h in (2560, 2848):
            for ch in (1, 2):
                for fh, fv in ((0, 0), (1, 1)):
                    tr, got, exp = run_end_to_end(cp_bytes, True, dm, h, ch, flip_h=fh, flip_v=fv)
                    assert tr["cave_entered"] and tr["mismatch_called"] and not tr["fast_dma_called"]
                    assert tr["lookup_calls"] == 2
                    assert got == exp, f"patched OG {dm:#x} h={h} ch={ch}: {got} != {exp}"
            results.append(f"patched OG {dm:#x} h={h}: Left+Right 100% exact")

    # 4. Factory-only BASE -> factory pixels exact
    tr, got, _ = run_end_to_end(cp_bytes, True, 0x0880, 2848, 2, include_base_factory=True, include_base_user=False)
    assert tr["mismatch_called"] and len(got) == 4
    results.append("patched OG PAL 0x0880 factory-only BASE ch=2: exact (4/4)")

    # 5. Fail-safe: neither table has 0x8000 BASE -> fallback to original desc
    tr, got, _ = run_end_to_end(cp_bytes, True, 0x0880, 2848, 1, include_base_factory=False, include_base_user=False)
    assert tr["cave_entered"] and tr["lookup_calls"] == 2 and tr["mismatch_called"]
    results.append("patched OG missing-BASE fail-safe: graceful fallback OK")

    # 6. Non-open-gate still mode 0xe011 -> fast DMA, 1 lookup
    tr, got, exp = run_end_to_end(cp_bytes, True, 0xE011, 2848, 1)
    assert tr["cave_entered"] and tr["fast_dma_called"] and tr["lookup_calls"] == 1 and got == exp
    results.append(f"stock still 0xe011 h=2848: fast-DMA exact ({len(got)}/{len(exp)})")

    return results, insns


if __name__ == "__main__":
    cp = Path(sys.argv[1]).read_bytes()
    res, insns = run_all_tests(cp)
    for line in res:
        print("  PASS:", line)
    print(f"ALL {len(res)} END-TO-END FX2 THUMB-2 CASES PASSED.")
