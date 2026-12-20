#!/usr/bin/env python3
"""
End-to-end ARM32/Thumb-2 Unicorn emulation for ILME-FX2 1.01 volatile RAM-only
CP designs (`ff4k60_58k50_fx2_cave_v1` + `ff4k60_58k50_fx2_commit_v1`).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2, UC_ARM_REG_CPSR, UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
    UC_ARM_REG_R6, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_SP,
)

HERE = Path(__file__).resolve().parent
BASE = 0x108000
B = 0x15CDFC8
C = 0x15CEFE0
BUNDLE = 0x15E0D90
MODE_PLAN = 0x15CF4A4
DESIRED_STATE = 0x14BF178
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

STATE_BYTES = 47040
DDX58K_OFF = 46840
FAMILY_OFF = 76
SLOT0_READY_OFF = 24324

WIRES = {
    "fhd60":    bytes.fromhex("050000401b000000050000000000000000000100"),
    "ff4k30":   bytes.fromhex("050000401b000000030400000000000000000000"),
    "ff4k60":   bytes.fromhex("050000401b0000000300000000000000000000a6"),
    "ff4k50":   bytes.fromhex("050000401b0000000301000000000000000000a6"),
    "og35k60":  bytes.fromhex("050000401b0000000300000000000000000000a7"),
    "hd35k60":  bytes.fromhex("050000401b0000000300000000000000000000a8"),
    "k58_4k50": bytes.fromhex("050000401b0000000301000000000000000000a9"),
    "k58_hd50": bytes.fromhex("050000401b0000000301000000000000000000aa"),
    "k58_ntsc": bytes.fromhex("050000401b0000000300000000000000000000a9"),
    "bad_tag":  bytes.fromhex("050000401b0000000300000000000000000000a5"),
}


def _find_designs_dir() -> Path:
    for cand in (
        HERE / "built",
        HERE.parents[2] / "windows/tools/modding/designs",
    ):
        if (cand / "ff4k60_58k50_fx2_cave_v1.json").exists():
            return cand
    raise FileNotFoundError("ff4k60_58k50_fx2_{cave,commit}_v1.json not found")


def load_patched_cp_uc(cp_path: Path):
    designs = _find_designs_dir()
    syms_doc = json.loads((HERE / "cp_symbols_fx2.json").read_text("utf-8"))
    cave_doc = json.loads((designs / "ff4k60_58k50_fx2_cave_v1.json").read_text("utf-8"))
    commit_doc = json.loads((designs / "ff4k60_58k50_fx2_commit_v1.json").read_text("utf-8"))

    raw = cp_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == syms_doc["cpapp_sha256"]
    ram = bytearray(raw)
    for site in cave_doc["sites"] + commit_doc["sites"]:
        addr = int(site["ram_address"], 16)
        old = bytes.fromhex(site["old"])
        new = bytes.fromhex(site["new"])
        off = addr - BASE
        assert bytes(ram[off:off + len(old)]) == old, f"mismatch at {addr:#x}"
        ram[off:off + len(new)] = new

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(0x00108000, 0x01250000)  # CP ROM + .data (up to 0x1358000)
    mu.mem_write(BASE, bytes(ram))
    mu.mem_map(0x01358000, 0x00700000)  # CP BSS (includes 0x14bf178..0x1a2f000)
    mu.mem_map(0x02000000, 0x00600000)  # Stack + Heap + Fixture + 0x24dd92c catalog
    mu.reg_write(UC_ARM_REG_CPSR, 0x3F)  # System mode (31) + Thumb (bit 5)
    mu.reg_write(UC_ARM_REG_C1_C0_2, 0xF00000)
    mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
    return mu, syms_doc["symbols"], raw


def run_all_tests(cp_path: Path) -> list[str]:
    mu, syms_hex, _ = load_patched_cp_uc(cp_path)
    syms = {k: int(v, 16) for k, v in syms_hex.items()}
    STOP = 0x020FF000
    SP = 0x020E0000
    HEAP = [0x02010000]
    mu.mem_write(STOP, b"\x00\xbf\x00\xbf")

    def put32(a, v):
        mu.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def get32(a):
        return struct.unpack("<I", mu.mem_read(a, 4))[0]

    def ret(val=None):
        if val is not None:
            mu.reg_write(UC_ARM_REG_R0, val & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    stock_calls, alloc_cpsr_arm, cache_cleans = [], [], []
    widget = 0x02050000

    def on_code(uc, addr, _sz, _):
        if addr == 0x669868:  # k60_native_alloc (ARM32)
            alloc_cpsr_arm.append((uc.reg_read(UC_ARM_REG_CPSR) & 0x20) == 0)
            sz = (uc.reg_read(UC_ARM_REG_R0) + 7) & ~7
            p = HEAP[0]
            HEAP[0] += sz
            ret(p)
        elif addr == 0x669908:  # k60_native_free (ARM32)
            alloc_cpsr_arm.append((uc.reg_read(UC_ARM_REG_CPSR) & 0x20) == 0)
            ret(0)
        elif addr == 0x662DF8:  # L1+L2 D-cache clean (ARM32)
            cache_cleans.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            ret(0)
        elif addr == 0xBC3782:  # cp_BuildModePlan (10 args: r0..r3 + 6 stack args, out@[sp+20])
            mode = uc.reg_read(UC_ARM_REG_R0)
            out_p = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP) + 20, 4))[0]
            put32(out_p, mode)
            ret(0)
        elif addr == 0x5090FC:  # stock mode select
            put32(MODE_PLAN, 0x0B20)
            stock_calls.append(1)
            ret(0x1234)
        elif addr in (0x94B85C, 0xC88420, 0x37B998, 0xBC9556, 0xBCB72C, 0xBCA9BA, 0xBDED5A, 0xBDD77A, 0x94B4A0, 0xBFA000):
            ret(0)
        elif addr == 0x66F388:  # ARM32 memcpy
            dst, src, cnt = (uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2))
            uc.mem_write(dst, bytes(uc.mem_read(src, cnt)))
            ret(dst)
        elif addr == 0x69F12A:  # cp_GetTrackingAspect stock return
            ret(4)
        elif addr == 0x644EC4:  # SLVS-EC ESD backup stall
            ret(0x9999)
        elif addr == 0x38F618:  # native DDX descriptor loader
            ret(1)

    mu.hook_add(UC_HOOK_CODE, on_code)

    def call(va, call_args=(), end=STOP):
        sp = SP
        if len(call_args) > 4:
            sp -= 4 * (len(call_args) - 4)
            sp &= ~7
            mu.mem_write(sp, struct.pack(f"<{len(call_args) - 4}I", *call_args[4:]))
        for r, v in zip(REGS, call_args[:4]):
            mu.reg_write(r, v & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(va | 1, end, timeout=2_000_000)
        return mu.reg_read(UC_ARM_REG_R0)

    def qualify(kind=7):
        put32(BUNDLE, B)
        put32(BUNDLE + 12, C)
        put32(B + 0x19B0, kind << 17)
        put32(B + 0x28, 3)        # FULL_FORMAT_SIZE == 3
        for off in (0xF34, 0x11CC, 0x1214):
            put32(B + off, 0)
        put32(B + 0x11D8, 4)      # >= 4
        put32(B + 0x1204, 2)      # == 2

    # Initialize stock 0x0880/catalog controller at 0x1750af4 so k58_catalog_attach succeeds
    ctrl = 0x1750AF4
    stock_cat = ctrl + 0x6B4
    expected_cat = (
        0x00E9585C, 32, 0x00E944B0, 0, 0x024DD92C, 0x00E94530,
        0x00F98F20, 0x00E954B0, 0x00F998A4, 0x00E947B0, 0x00E94B30,
        0x00E94CB0, 0x00E94FB0, 0x00F98F24, 0x00F993E4, 0x00E952B0,
        0x00E95830, 0x00F99A64,
    )
    put32(ctrl, 0x00E94360)
    put32(ctrl + 0x6AC, stock_cat)
    for idx_c, w_c in enumerate(expected_cat):
        put32(stock_cat + idx_c * 4, w_c)
    put32(ctrl + 0x554 + 0x00, 0x00E9585C)
    put32(ctrl + 0x554 + 0x08, 1)

    msg_buf = 0x02068000

    def handler(wire):
        mu.mem_write(msg_buf, wire)
        call(0x37B728, [msg_buf])

    def do_copy(at=0x94B886):
        call(at, [B, DESIRED_STATE, 0xF60], at + 4)
        put32(B + 0x11CC, get32(DESIRED_STATE + 0x28))

    select_args = [BUNDLE, 11, 22, 0, 0, 0, 0, 0, 0, 0, MODE_PLAN]

    def select():
        return call(0xBC3F1E, select_args, 0xBC3F22)

    lines = []

    # 1. Verify .rodata pointers
    assert get32(0xDF6248) == syms["k60_stream_query"] | 1
    assert get32(0xDF6308) == syms["k60_stream_query"] | 1
    assert get32(0xE9448C) == syms["k58_stage_bytes"] | 1
    lines.append(".rodata pointers (0xDF6248, 0xDF6308, 0xE9448C) point to verified dead-cave Thumb targets")

    # 2. Stock isolation
    qualify()
    for lbl in ("fhd60", "ff4k30", "bad_tag", "k58_ntsc"):
        handler(WIRES[lbl])
        do_copy()
        assert select() == 0x1234, lbl
        assert get32(MODE_PLAN) == 0x0B20, lbl
    assert get32(syms["k60_stream_bound"]) == 0
    lines.append("stock & guard isolation (FHD60, FF4K30, 0xA5, NTSC 0xA9): all fall back cleanly with zero heap alloc")

    # 3. Profile dispatch across all 6 combinations
    expected_profiles = [
        ("ff4k60",   0x5002, 0x08700F00, 0),
        ("ff4k50",   0x5002, 0x08700F00, 0),
        ("og35k60",  0x5002, 0x09000D80, 2),
        ("hd35k60",  0x5002, 0x04380780, 0),
        ("k58_4k50", 0x0882, 0x08700F00, 0),
        ("k58_hd50", 0x0882, 0x04380780, 0),
    ]
    for lbl, exp_mode, exp_wh, exp_asp in expected_profiles:
        qualify()
        handler(WIRES[lbl])
        do_copy(0xBC79DC)
        rc = select()
        assert rc == 0, f"{lbl} select rc={rc:#x}"
        assert get32(MODE_PLAN) == exp_mode, f"{lbl} mode={get32(MODE_PLAN):#x}"
        assert get32(MODE_PLAN + 0x48) == syms["k60_stream_prepare"] | 1
        assert get32(MODE_PLAN + 0x5C) == syms["k60_stream_clear"] | 1
        assert get32(MODE_PLAN + 0x30) == syms["k60_stream_execute"] | 1
        assert call(syms["k60_profile_plan_wh"], [MODE_PLAN]) == exp_wh
        assert call(syms["k60_calcrc_aspect"], [MODE_PLAN]) == (2 if exp_asp == 2 else get32(MODE_PLAN + 41 * 4))
    assert all(alloc_cpsr_arm) and len(alloc_cpsr_arm) >= 1, f"bad ARM interworking: {alloc_cpsr_arm}"
    lines.append(
        f"all 6 profile plans verified (0xA6 NTSC/PAL, 0xA7 3.5K OG, 0xA8 3.5K HD, 0xA9/AA 0x0882 PAL) "
        f"+ {len(alloc_cpsr_arm)} ARM32 trampoline checks passed"
    )

    # 4. Photo isolation & stock fallback
    qualify(1)
    assert select() == 0x1234
    qualify()
    handler(WIRES["fhd60"])
    do_copy()
    assert select() == 0x1234 and get32(MODE_PLAN) == 0x0B20
    lines.append("photo mode isolation & return to stock FHD verified")

    # 5. Tracking LCD aspect gate (0x129930 -> k60_tracking_lcd_aspect)
    accessor = widget + 1240
    view_sp = SP - 0x40
    for lbl, exp_lcd_asp in (("og35k60", 3), ("ff4k60", 4), ("hd35k60", 4)):
        qualify()
        handler(WIRES[lbl])
        do_copy()
        assert select() == 0
        mu.mem_write(view_sp + 4, struct.pack("<4i2H", 0, 480, 0, 720, 720, 480))
        mu.mem_write(widget + 30, struct.pack("<H", 1))  # LCD panel bit
        mu.reg_write(UC_ARM_REG_R0, accessor)
        mu.reg_write(UC_ARM_REG_R5, 1)
        mu.reg_write(UC_ARM_REG_SP, view_sp)
        mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(0x129930 | 1, 0x129934, timeout=2_000_000)
        assert mu.reg_read(UC_ARM_REG_R0) == exp_lcd_asp, (lbl, mu.reg_read(UC_ARM_REG_R0))
        mu.mem_write(widget + 30, struct.pack("<H", 0))  # HDMI stays stock
        mu.reg_write(UC_ARM_REG_R0, accessor)
        mu.reg_write(UC_ARM_REG_R5, 1)
        mu.reg_write(UC_ARM_REG_SP, view_sp)
        mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(0x129930 | 1, 0x129934, timeout=2_000_000)
        assert mu.reg_read(UC_ARM_REG_R0) == 4
    lines.append("tracking LCD 3:2 gate (0xA7=3/3:2 on LCD, 4/stock on HDMI/0xA6/0xA8) verified")

    # 6. ZPD 31-row OG + 2x2 SplitEE DDX projection
    qualify()
    handler(WIRES["og35k60"])
    do_copy()
    assert select() == 0
    zpd_dst, zpd_tidx = 0x0206A000, 0x0206A900
    put32(zpd_tidx, 2)
    assert call(0x5624F8, [zpd_dst, 0x900, zpd_tidx]) == 1
    assert struct.unpack("<HH", mu.mem_read(zpd_dst + 0xD6, 4)) == (31, 0x0100)
    assert call(0xBE9D8E, [2, 3]) != 0
    assert call(0xBE9CFC, [2, 0]) != 0

    src_ddx, scratch_ddx, dst_ddx, meta_ddx = 0x02070000, 0x02071000, 0x02072000, 0x02073000
    p1 = (10 << 16) | ((100 // 4) << 4) | (1 << (100 & 3))
    p2 = (100 << 16) | ((6000 // 4) << 4) | (1 << (6000 & 3))
    mu.mem_write(src_ddx, struct.pack("<4I", p1, p2, 0x3FFEFFE0, 0x3FFEFFE0))
    assert call(syms["k60_ddx_project"], [src_ddx, 16, 1, scratch_ddx, 64, dst_ddx, 256, meta_ddx]) == 0
    ptr_l, log_l, dma_l = struct.unpack("<3I", mu.mem_read(meta_ddx, 12))
    assert ptr_l == dst_ddx and log_l == 8 and dma_l == 16, (hex(ptr_l), log_l, dma_l)
    assert call(syms["k60_ddx_project"], [src_ddx, 16, 2, scratch_ddx, 64, dst_ddx, 256, meta_ddx]) == 0
    ptr_r, log_r, dma_r = struct.unpack("<3I", mu.mem_read(meta_ddx, 12))
    assert ptr_r == dst_ddx and log_r == 8 and dma_r == 16, (hex(ptr_r), log_r, dma_r)
    lines.append("ZPD 31-row OG table/grid/area hooks (tidx=2, entry=3, id48=0) + 2x2 SplitEE DDX projection verified")

    # 7. 0x0882 hooks: k58_catalog attached, k58_zaf_table_bridge & k58_slvsec_policy_bridge
    st_ptr = get32(syms["k60_stream_bound"])
    assert get32(st_ptr + 0x10) == 0, hex(get32(st_ptr + 0x10))
    zaf_arg = 0x02074000
    mu.mem_write(zaf_arg, struct.pack("<IIBBH", 0x0882, 0, 0, 0, 0))
    zaf_tbl = call(0x27B07C, [zaf_arg])
    assert zaf_tbl != 0 and (get32(zaf_tbl + 4) & 0xFFFF) == 0x0DC8 and get32(zaf_tbl + 0x88) == 640, (
        f"bad k58 ZafSgcTable ptr {zaf_tbl:#x}"
    )
    put32(MODE_PLAN, 0x0882)
    call(0x3CFCA4, [], 0x3CFCB0)
    assert mu.reg_read(UC_ARM_REG_PC) == 0x3CFCB0
    put32(MODE_PLAN, 0x0B20)
    assert call(0x3CFCA4, [], 0x3CFCA8) == 0x9999
    assert mu.reg_read(UC_ARM_REG_PC) == 0x3CFCA8
    lines.append("0x0882 catalog attach + ZafSgcTable + SLVS-EC policy hook verified")

    # 8. 0x0882 DDX 1:1 SplitEE bad-pixel mapping
    _verify_0882_ddx(cp_path)
    lines.append("0x0882 DDX 1:1 SplitEE bad-pixel mapping (idx 27/28, zero crop/shift, stock/bad-guard neg) verified")

    # 9. SplitEE preview cache key distinctness
    _verify_preview_cache_key_distinct(cp_path)
    lines.append("SplitEE preview cache key distinctness (0x0882 vs 0x5002 across Receiver/IPL0/IPL1/IPL2 + 0x0880 neg) verified")

    # 10. 0x0882 PDAF off-center crop scaling
    _verify_pdaf_crop_offset(cp_path)
    lines.append("0x0882 PDAF off-center crop scaling (0xA913C4 + EIS crop + stock 0x0880/0x0821/0x5002 neg) verified")

    return lines


def _encode_ddx_points(pts):
    by_block = {}
    for x, y in pts:
        by_block.setdefault((y, x >> 2), 0)
        by_block[(y, x >> 2)] |= 1 << (x & 3)
    words = [((y & 0x3FFF) << 16) | ((bx & 0xFFF) << 4) | m for (y, bx), m in sorted(by_block.items())]
    words.append(0x3FFEFFE0)
    if len(words) & 1:
        words.append(0x3FFEFFE0)
    logical = struct.pack(f"<{len(words)}I", *words)
    dma = logical + struct.pack("<2I", 0x3FFEFFE0, 0x3FFEFFE0) * ((((-len(logical)) & 15) // 8))
    return logical, dma


def _verify_0882_ddx(cp_path: Path) -> None:
    mu, syms_hex, _ = load_patched_cp_uc(cp_path)
    syms = {k: int(v, 16) for k, v in syms_hex.items()}
    mu.mem_map(0x02600000, 0x00400000)
    stop, sp = 0x020FF000, 0x020E0000
    mu.mem_write(stop, b"\x00\xbf\x00\xbf")
    factory_obj, user_obj = 0x01703704, 0x017057F4
    state_va, state_bytes = 0x02600000, STATE_BYTES
    ddx58k_va = state_va + DDX58K_OFF
    heap = [0x02640000]
    allocs, frees, cache_cleans, loader_calls = [], [], [], []

    def put(addr, *vals):
        mu.mem_write(addr, struct.pack("<" + "I" * len(vals), *vals))

    def get(addr):
        return struct.unpack("<I", mu.mem_read(addr, 4))[0]

    def read(addr, n):
        return bytes(mu.mem_read(addr, n))

    def ret(val=0):
        mu.reg_write(UC_ARM_REG_R0, val & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    mu.mem_write(state_va, bytes(state_bytes))
    put(state_va + 56, state_bytes)
    put(syms["k60_stream_bound"], state_va)

    def on_code(u, pc, _sz, _ud):
        r0, r1, r2, r3 = (u.reg_read(r) for r in REGS)
        if pc == 0x669868:
            p = heap[0]
            heap[0] = (heap[0] + r0 + 7) & ~7
            allocs.append((p, r0))
            ret(p)
        elif pc == 0x669908:
            frees.append(r0)
            ret(0)
        elif pc == 0x662DF8:
            cache_cleans.append((r0, r1))
            ret(0)
        elif pc == 0x9529DA:
            ret(0x33445566)
        elif pc == 0x38F618:
            loader_calls.append((read(r2, 32), read(r3, 12)))
            ret(0x89ABCDEF)

    for addr in (0x669868, 0x669908, 0x662DF8, 0x9529DA, 0x38F618):
        mu.hook_add(UC_HOOK_CODE, on_code, begin=addr, end=addr)

    def run_at(va, args=(), end=stop):
        for r, v in zip(REGS, args[:4]):
            mu.reg_write(r, v & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, end | 1)
        mu.emu_start(va | 1, end, count=10_000_000)
        assert mu.reg_read(UC_ARM_REG_PC) == end
        return mu.reg_read(UC_ARM_REG_R0)

    f_pts = [(10, 10), (447, 702), (448, 702), (1000, 1200), (2935, 1500), (2936, 1500), (3615, 2000), (6231, 3957), (6800, 4200)]
    u_pts = [(449, 703), (2940, 800), (7000, 4500)]
    f_raw, _ = _encode_ddx_points(f_pts)
    u_raw, _ = _encode_ddx_points(u_pts)
    mu.mem_write(0x02200000, f_raw)
    mu.mem_write(0x02280000, u_raw)
    for obj, buf, length in ((factory_obj, 0x02200000, len(f_raw)), (user_obj, 0x02280000, len(u_raw))):
        put(obj + 8, buf)
        put(obj + 16, 25, 51)
        put(obj + 2424, 0, length)
        put(obj + 0x20E8, 0)

    windows_0882 = {1: (448, 702, 3168, 3256), 2: (2936, 702, 3296, 3256)}
    oracle = {}
    for side, (x0, y0, ww, hh) in windows_0882.items():
        oracle[side] = []
        for pts in (f_pts, u_pts):
            cropped = [(x - x0, y - y0) for x, y in pts if x0 <= x < x0 + ww and y0 <= y < y0 + hh]
            logical, dma = _encode_ddx_points(cropped)
            oracle[side].append((len(logical), len(dma), dma))

    desc, win, info = 0x02610000, 0x02620000, 0x02630000

    def invoke(mode, side, win_xywh, flags=None, key=0x12C12C02):
        mu.mem_write(desc, struct.pack("<5I6H", key, 0x01900000, 0x01956C10, 0, 0, *([0] * 6)))
        mu.mem_write(info, struct.pack("<IB", mode, side if flags is None else flags))
        x, y, ww, hh = win_xywh
        mu.mem_write(win, struct.pack("<HHii", hh, ww, y, x))
        mu.reg_write(UC_ARM_REG_R6, info)
        return run_at(0x950B72, (0x01275F00, 0x02650000, desc, win), end=0x950B76)

    for side in (1, 2):
        assert invoke(0x0882, side, windows_0882[side]) == 0x89ABCDEF
        d = struct.unpack("<5I6H", loader_calls[-1][0])
        exp_idx = 26 + side
        assert d[0] == ((exp_idx << 20) | (exp_idx << 8) | 2), hex(d[0])
        (fl, fdma, fbytes), (ul, udma, ubytes) = oracle[side]
        assert d[3:5] == (fl, ul), (d[3:5], (fl, ul))
        x0, y0, ww, hh = windows_0882[side]
        assert d[5:] == (0, x0, y0, ww, hh, 1), d[5:]
        assert read(d[1], fdma) == fbytes
        assert read(d[2], udma) == ubytes
    assert len(allocs) == 2 and len(frees) == 0 and len(cache_cleans) == 2

    for side in (1, 2):
        assert invoke(0x0882, side, windows_0882[side]) == 0x89ABCDEF
    assert len(allocs) == 2 and len(cache_cleans) == 2
    _, select_hits, last_err = struct.unpack("<3I", read(ddx58k_va, 12))
    assert (select_hits, last_err) == (4, 0), (select_hits, last_err)

    assert invoke(0x5002, 1, (0, 0, 2024, 2344)) == 0x89ABCDEF
    d5002 = struct.unpack("<5I6H", loader_calls[-1][0])
    assert d5002[0] == ((25 << 20) | (25 << 8) | 2) and d5002[5] == 0x10 and d5002[10] == 54

    for mode, side, wxywh, fl, key in (
        (0x0880, 1, (0, 366, 3816, 3958), 1, 0x12C12C02),
        (0x0821, 1, (1168, 1022, 2664, 2644), 1, 0x12C12C02),
        (0x0882, 1, windows_0882[1], 0x18, 0x12C12C02),
        (0x0882, 1, windows_0882[1], 1, 0xFFFF),
        (0x0882, 1, (449, 702, 3168, 3256), 1, 0x12C12C02),
    ):
        before = struct.pack("<5I6H", key, 0x01900000, 0x01956C10, 0, 0, *([0] * 6))
        invoke(mode, side, wxywh, flags=fl, key=key)
        assert loader_calls[-1][0] == before

    assert run_at(0x9549A8, (), end=0x9549AC) == 0x33445566
    assert (get(ddx58k_va + 16), get(ddx58k_va + 16 + 48)) == (3, 3)


def _verify_preview_cache_key_distinct(cp_path: Path) -> None:
    mu, syms_hex, _ = load_patched_cp_uc(cp_path)
    syms = {k: int(v, 16) for k, v in syms_hex.items()}
    mu.mem_map(0x02600000, 0x00400000)
    stop, sp = 0x020FF000, 0x020E0000
    mu.mem_write(stop, b"\x00\xbf\x00\xbf")
    state_va, fam_va = 0x02680000, 0x02680000 + FAMILY_OFF
    owner, ctl = 0x018F94E0, 0x01380000
    pay_va = owner + 0x5AC + 0x24
    msg_va = 0x02670000

    def put(addr, *vals):
        mu.mem_write(addr, struct.pack("<" + "I" * len(vals), *vals))

    def get(addr):
        return struct.unpack("<I", mu.mem_read(addr, 4))[0]

    mu.mem_write(state_va, bytes(STATE_BYTES))
    put(syms["k60_stream_bound"], state_va)
    put(state_va + SLOT0_READY_OFF, 1)
    put(fam_va, 0x46355031)
    put(owner, 0x00F270D0, 1)
    put(ctl, 0x00DF61C4)
    put(ctl + 0x154, ctl + 0x888)

    def run_key_hook(hook_va: int, resume_va: int, reg_id: int, mode: int, store_off: int) -> int:
        req = bytearray(368)
        struct.pack_into("<I", req, 0x24, mode)
        put(owner + 0x5A4, mode)
        mu.mem_write(owner + 0x5AC, bytes(req))
        if mode in (0x0882, 0x5002):
            mu.mem_write(fam_va + 628, bytes(req))
        put(msg_va + 4, pay_va)
        put(ctl + store_off, 0xDEADBEEF)
        mu.reg_write(UC_ARM_REG_R4, ctl)
        mu.reg_write(reg_id, msg_va)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, stop | 1)
        mu.emu_start(hook_va | 1, resume_va, count=100000)
        assert mu.reg_read(UC_ARM_REG_PC) == resume_va
        assert mu.reg_read(UC_ARM_REG_SP) == sp
        return get(ctl + store_off)

    for name, hook_va, resume_va, reg_id, off in (
        ("receiver", 0x265B1C, 0x265B22, UC_ARM_REG_R5, 0xF8),
        ("ipl0",     0x265BC8, 0x265BCE, UC_ARM_REG_R5, 0xEC),
        ("ipl1",     0x265F1A, 0x265F20, UC_ARM_REG_R8, 0xF0),
        ("ipl2",     0x26627C, 0x266282, UC_ARM_REG_R8, 0xF4),
    ):
        k_882 = run_key_hook(hook_va, resume_va, reg_id, 0x0882, off)
        k_5002 = run_key_hook(hook_va, resume_va, reg_id, 0x5002, off)
        k_880 = run_key_hook(hook_va, resume_va, reg_id, 0x0880, off)
        assert k_882 == (fam_va ^ 0x0882), (name, hex(k_882))
        assert k_5002 == (fam_va ^ 0x5002), (name, hex(k_5002))
        assert k_882 != k_5002, (name, hex(k_882))
        assert k_880 == 0x0880, (name, hex(k_880))


def _verify_pdaf_crop_offset(cp_path: Path) -> None:
    mu, _, _ = load_patched_cp_uc(cp_path)
    stop, sp = 0x020FF000, 0x020E0000
    mu.mem_write(stop, b"\x00\xbf\x00\xbf")
    box_va, ctr_va = 0x02068000, 0x02069000

    def run_scale(mode: int, rc: tuple, box: tuple = (290, 184, 350, 244), center: tuple = (320, 214)):
        mu.mem_write(MODE_PLAN, struct.pack("<I", mode))
        mu.mem_write(MODE_PLAN + 0x964, struct.pack("<4I", *rc))
        mu.mem_write(box_va, struct.pack("<4i", *box))
        mu.mem_write(ctr_va, struct.pack("<2i", *center))
        s = sp - 8
        mu.mem_write(s, struct.pack("<I", 4096))
        mu.reg_write(UC_ARM_REG_R0, box_va)
        mu.reg_write(UC_ARM_REG_R1, ctr_va)
        mu.reg_write(UC_ARM_REG_R2, 640)
        mu.reg_write(UC_ARM_REG_R3, 428)
        mu.reg_write(UC_ARM_REG_SP, s)
        mu.reg_write(UC_ARM_REG_LR, stop | 1)
        mu.emu_start(0xA913C4 | 1, stop, count=200000)
        assert mu.reg_read(UC_ARM_REG_PC) == stop
        return list(struct.unpack("<4i", mu.mem_read(box_va, 16)))

    r882 = run_scale(0x0882, (448, 702, 5759, 3239))
    r882_eis = run_scale(0x0882, (650, 820, 5200, 2925))
    r_neg_880 = run_scale(0x0880, (448, 702, 5759, 3239))
    r_neg_821 = run_scale(0x0821, (448, 702, 5759, 3239))
    r_neg_5002 = run_scale(0x5002, (448, 702, 5759, 3239))
    assert r_neg_880 == r_neg_821 == r_neg_5002, (r_neg_880, r_neg_821, r_neg_5002)
    assert r882 != r_neg_880, (r882, r_neg_880)
    assert r882_eis != r882, (r882_eis, r882)


def main() -> None:
    env = os.environ.get("FX2_CPAPP_B")
    if len(sys.argv) > 1:
        cp_path = Path(sys.argv[1])
    elif env:
        cp_path = Path(env)
    else:
        raise SystemExit("Usage: emu_cp_fx2.py /path/to/cpapp-b.bin (or set FX2_CPAPP_B)")
    lines = run_all_tests(cp_path)
    for l in lines:
        print("PASS:", l)
    print(f"SUMMARY: {len(lines)}/{len(lines)} PASS (0 failures)")


if __name__ == "__main__":
    main()
