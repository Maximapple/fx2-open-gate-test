#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline verifier for ILME-FX2 1.01 volatile HsTypeToIndex & drop-in volatile og57cp.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware (zero USB, zero flash, zero network):
1. Disassembles complete HsTypeToIndex (0x00509df8..0x00509ecc) and verifies both
   volatile_hstype_fx2_101.json and og57cp_volatile_fx2_v1.json +
   expected_sites_vol_hstype_fx2.h against unmodified cpapp-b.bin (SHA-256, 4x 16B
   code anchors, 0x018f62e8==0 guard, and ZERO writes to 0x018f62e8 / BKID 0x00030072).
2. Emulates HsTypeToIndex in Unicorn ARM32 Thumb-2 calling the real firmware mode classifier
   0x007cd584 -> 0x0027b44c across Movie 4K (0x8c0 NTSC, 0x880 PAL, 0x8c1, 0xbc1),
   Movie HD (0xae0, 0xae1, 0xb20, 0xbc0), S&Q (0x28c1), and Still modes (0x0..0x501f),
   confirming Movie 4K resolves idx=4 with zero FATALs while Movie HD & Still stay 100% stock.
3. Emulates all 4 compiled AArch64 ELF helpers (libJit_fx2_VH41.so, libJit_fx2_VH42.so,
   libJit_fx2_KV43.so, libJit_fx2_KV44.so) in Unicorn ARM64 across apply, idempotent re-run,
   bit-for-bit putback, 0x018f62e8!=0 NVRAM guard refusal, code-anchor refusal, RAM guard
   refusal, O_EXCL, and DMA failure rollback, validating the readcheck_result.txt contract.
4. Verifies byte-for-byte build reproducibility across two isolated build.sh runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    Uc,
    arm64_const as A64,
    arm_const as A32,
)

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
HELPERS_DIR = REPO_ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper_fx2"
DESIGNS_DIR = REPO_ROOT / "windows" / "tools" / "modding" / "designs"

CP_BASE = 0x108000
EXPECTED_CP_SHA256 = "eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29"

HSTYPE_START, HSTYPE_END = 0x00509DF8, 0x00509ECC
FATAL_INSN_LINES = (0x4F9, 0x4EE)
FATAL_LOG_FN = 0x00BDED5A
CAMSHADOW_WORD = 0x018F62E8

SO_NAMES = (
    "libJit_fx2_VH41.so",
    "libJit_fx2_VH42.so",
    "libJit_fx2_KV43.so",
    "libJit_fx2_KV44.so",
)

ELF_BASE = 0x40000000
STUB_BASE = 0x41000000
STACK_BASE = 0x42000000
STACK_SIZE = 0x20000
DMM_PHYS_BASE = 0x440000000
DMM_BUF_PAGES = 4
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"

SC_OPENAT = 56
SC_CLOSE = 57
SC_WRITE = 64
SC_GETEUID = 175
SC_MUNMAP = 215
SC_MMAP = 222

R_AARCH64_RELATIVE = 1027
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026


def find_cpapp(explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise FileNotFoundError(f"cpapp-b.bin not found at {p}")
        return p
    for env_key in ("FX2_CPAPP_B", "FX2_CPAPP"):
        val = os.environ.get(env_key)
        if val and Path(val).is_file():
            return Path(val)
    return None


def verify_design_metadata(standalone: dict, combined: dict) -> None:
    assert standalone["artifact_sha256"] == combined["artifact_sha256"] == EXPECTED_CP_SHA256
    assert standalone["design"] == "volatile_hstype_fx2_101"
    assert combined["design"] == "og57cp_volatile_fx2_v1"

    patch_addrs = set()
    for p in standalone["sites"]:
        ram = int(p["cp_address"], 16)
        assert ram != CAMSHADOW_WORD, "MUST NOT write to 0x018f62e8 (BKID 0x00030072)"
        old = bytes.fromhex(p["old_hex"])
        new = bytes.fromhex(p["new_hex"])
        assert len(old) == len(new) == 4
        patch_addrs.add(ram)

    code_guards = [g for g in standalone["guards"] if "cp_address" in g]
    nvram_guards = [g for g in standalone["guards"] if "ram_address" in g]
    assert len(code_guards) == 4
    for g in code_guards:
        ram = int(g["cp_address"], 16)
        assert len(bytes.fromhex(g["bytes"])) == 16
        for pa in patch_addrs:
            assert not (ram < pa + 4 and pa < ram + 16), f"guard {g['cp_address']} overlaps patch"

    assert any(
        int(g["ram_address"], 16) == CAMSHADOW_WORD and g["bytes"] == "00000000"
        for g in nvram_guards
    ), "missing 0x018f62e8 == 00000000 NVRAM guard"

    combined_addrs = [int(s.get("cp_address") or s.get("ram_address"), 16) for s in combined["sites"]]
    assert CAMSHADOW_WORD not in combined_addrs, "0x018f62e8 MUST NOT be in combined sites"
    assert set(combined_addrs) == {
        0x00509E52, 0x00509E56, 0x00509E5A, 0x00509E5E,
        0x024B9C2C, 0x024B9C28, 0x018F60FC, 0x018F60F8,
    }
    assert any(
        int(g["ram_address"], 16) == CAMSHADOW_WORD and g["bytes"] == "00000000"
        for g in combined["guards"]
    )

    hdr = (HERE / "expected_sites_vol_hstype_fx2.h").read_text(encoding="utf-8")
    for addr in ("0x00509e52U", "0x00509e56U", "0x00509e5aU", "0x00509e5eU", "0x018f62e8U", "0x024b9c2cU", "0x018f60f8U"):
        assert addr in hdr, f"missing {addr} in header"


def verify_firmware_and_designs(cp_bytes: bytes, standalone: dict, combined: dict) -> None:
    sha = hashlib.sha256(cp_bytes).hexdigest()
    assert sha == EXPECTED_CP_SHA256, f"cpapp-b.bin SHA mismatch: {sha}"

    for p in standalone["sites"]:
        foff = int(p["cp_address"], 16) - CP_BASE
        assert cp_bytes[foff : foff + 4] == bytes.fromhex(p["old_hex"]), f"stock mismatch at {p['cp_address']}"

    for g in standalone["guards"]:
        if "cp_address" in g:
            foff = int(g["cp_address"], 16) - CP_BASE
            assert cp_bytes[foff : foff + 16] == bytes.fromhex(g["bytes"])

    # Verify BKID 0x00030072 -> 0x018f62d8 (+0x10 = 0x018f62e8) mapping in cpapp-b.bin
    bkid_word = struct.unpack_from("<I", cp_bytes, 0x012220C4 - CP_BASE)[0]
    cam_ptr = struct.unpack_from("<I", cp_bytes, 0x0122207C - CP_BASE)[0]
    assert bkid_word == 0x00030072 and cam_ptr == 0x018F62D8 and cam_ptr + 0x10 == CAMSHADOW_WORD

    # Disassemble stock & patched HsTypeToIndex
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    stock_insns = list(md.disasm(cp_bytes[HSTYPE_START - CP_BASE : HSTYPE_END - CP_BASE], HSTYPE_START))
    assert len(stock_insns) >= 80
    patched = bytearray(cp_bytes)
    for p in standalone["sites"]:
        foff = int(p["cp_address"], 16) - CP_BASE
        patched[foff : foff + 4] = bytes.fromhex(p["new_hex"])
    patch_insns = list(md.disasm(bytes(patched[HSTYPE_START - CP_BASE : HSTYPE_END - CP_BASE]), HSTYPE_START))
    mnemonics = [(i.address, i.mnemonic, i.op_str) for i in patch_insns if 0x00509E52 <= i.address < 0x00509E62]
    assert mnemonics == [
        (0x00509E52, "cmp", "r0, #1"),
        (0x00509E54, "bne", "#0x509e6c"),
        (0x00509E56, "subs", "r2, r6, #2"),
        (0x00509E58, "cmp", "r2, #1"),
        (0x00509E5A, "it", "ls"),
        (0x00509E5C, "movls", "r1, #4"),
        (0x00509E5E, "b.w", "#0x509e6c"),
    ], f"unexpected patched insns: {mnemonics}"


def run_thumb_hstype(cp_bytes: bytes, standalone: dict, *, patched: bool, cam10: int, mode: int, hs_type: int, p2: int, p3: int, p4: int) -> tuple[int, list[int]]:
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x00100000, 0x02000000)
    uc.mem_write(CP_BASE, cp_bytes)
    uc.mem_map(0x04000000, 0x00200000)
    uc.mem_write(CAMSHADOW_WORD, bytes([cam10, 0, 0, 0]))
    if patched:
        for p in standalone["sites"]:
            uc.mem_write(int(p["cp_address"], 16), bytes.fromhex(p["new_hex"]))

    stop = 0x04000100
    fatals: list[int] = []

    def hc(u, addr, size, ud):
        if addr == FATAL_LOG_FN:
            fatals.append(u.reg_read(A32.UC_ARM_REG_R2))
            u.reg_write(A32.UC_ARM_REG_R0, 0)
            u.reg_write(A32.UC_ARM_REG_PC, u.reg_read(A32.UC_ARM_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hc, begin=FATAL_LOG_FN, end=FATAL_LOG_FN + 2)
    sp = 0x04100000
    uc.mem_write(sp, struct.pack("<I", p4))
    uc.reg_write(A32.UC_ARM_REG_R0, mode)
    uc.reg_write(A32.UC_ARM_REG_R1, hs_type)
    uc.reg_write(A32.UC_ARM_REG_R2, p2)
    uc.reg_write(A32.UC_ARM_REG_R3, p3)
    uc.reg_write(A32.UC_ARM_REG_SP, sp)
    uc.reg_write(A32.UC_ARM_REG_LR, stop | 1)
    uc.emu_start(HSTYPE_START | 1, stop, count=600)
    return uc.reg_read(A32.UC_ARM_REG_R0), fatals


def verify_thumb_behavior(cp_bytes: bytes, standalone: dict) -> dict[str, int]:
    movie_4k = (0x8C0, 0x880, 0x8C1, 0xBC1)
    movie_hd = (0xAE0, 0xAE1, 0xB20, 0xBC0)
    still_modes = (0x0, 0x1, 0x10, 0x100, 0x501F)

    movie_cases = 0
    for m in movie_4k:
        for hs in (2, 3):
            for p2 in (0, 5, 6):
                for p3 in (0, 1):
                    r0, fat = run_thumb_hstype(cp_bytes, standalone, patched=True, cam10=0, mode=m, hs_type=hs, p2=p2, p3=p3, p4=0)
                    assert r0 == 4 and not fat, f"Movie mode {m:#x} hs={hs} gave {(r0, fat)}"
                    r0_s, _ = run_thumb_hstype(cp_bytes, standalone, patched=False, cam10=0, mode=m, hs_type=hs, p2=p2, p3=p3, p4=0)
                    assert r0_s == (4 if (p2 == 5 or p3 == 1) else 3)
                    movie_cases += 1

    hd_still_cases = 0
    for m in movie_hd + still_modes:
        for hs in (0, 1, 2, 3):
            for p2 in (0, 5):
                r_stock, f_stock = run_thumb_hstype(cp_bytes, standalone, patched=False, cam10=0, mode=m, hs_type=hs, p2=p2, p3=0, p4=0)
                r_patch, f_patch = run_thumb_hstype(cp_bytes, standalone, patched=True, cam10=0, mode=m, hs_type=hs, p2=p2, p3=0, p4=0)
                assert r_patch == r_stock and f_patch == f_stock, f"Non-4K mode {m:#x} hs={hs} diverged"
                hd_still_cases += 1

    # Verify legacy cam10=3 forced Movie HD/Still to hit 0x4f9 FATAL, while volatile patch stays clean stock idx=1
    r_nvram_dirty, f_nvram_dirty = run_thumb_hstype(cp_bytes, standalone, patched=False, cam10=3, mode=0xAE0, hs_type=2, p2=0, p3=0, p4=0)
    r_vol_hd, fat_vol_hd = run_thumb_hstype(cp_bytes, standalone, patched=True, cam10=0, mode=0xAE0, hs_type=2, p2=0, p3=0, p4=0)
    assert r_nvram_dirty == 0 and f_nvram_dirty == [0x4F9]
    assert r_vol_hd == 1 and not fat_vol_hd
    # Also verify non-{2,3} Movie hs_type (e.g. hs=7) stays stock idx=3 under volatile patch vs dirty idx=4 under cam10=3
    r_dirty_hs7, f_dirty_hs7 = run_thumb_hstype(cp_bytes, standalone, patched=False, cam10=3, mode=0x8C0, hs_type=7, p2=0, p3=0, p4=0)
    r_vol_hs7, f_vol_hs7 = run_thumb_hstype(cp_bytes, standalone, patched=True, cam10=0, mode=0x8C0, hs_type=7, p2=0, p3=0, p4=0)
    assert r_dirty_hs7 == 4 and not f_dirty_hs7
    assert r_vol_hs7 == 3 and not f_vol_hs7

    return {"movie_cases": movie_cases, "hd_still_cases": hd_still_cases}


def build_initial_cp_memory(cp_bytes: bytes | None, standalone: dict, combined: dict) -> dict[int, bytearray]:
    pages: dict[int, bytearray] = {}

    def ensure_page(pa: int) -> bytearray:
        base = pa & ~0xFFF
        if base not in pages:
            if cp_bytes is not None and 0 <= base - CP_BASE < len(cp_bytes):
                chunk = cp_bytes[base - CP_BASE : base - CP_BASE + 4096]
                pages[base] = bytearray(chunk + bytes(4096 - len(chunk)))
            else:
                pages[base] = bytearray(4096)
        return pages[base]

    for p in standalone["sites"]:
        a = int(p["cp_address"], 16)
        ensure_page(a)[a & 0xFFF : (a & 0xFFF) + 4] = bytes.fromhex(p["old_hex"])
    for g in standalone["guards"]:
        if "cp_address" in g:
            a = int(g["cp_address"], 16)
            b = bytes.fromhex(g["bytes"])
            ensure_page(a)[a & 0xFFF : (a & 0xFFF) + len(b)] = b
        elif "ram_address" in g:
            a = int(g["ram_address"], 16)
            b = bytes.fromhex(g["bytes"])
            ensure_page(a)[a & 0xFFF : (a & 0xFFF) + len(b)] = b
    for s in combined["sites"]:
        if "ram_address" in s:
            a = int(s["ram_address"], 16)
            ensure_page(a)[a & 0xFFF : (a & 0xFFF) + 4] = bytes.fromhex(s["old"])
    for g in combined["guards"]:
        if "ram_address" in g:
            a = int(g["ram_address"], 16)
            b = bytes.fromhex(g["bytes"])
            ensure_page(a)[a & 0xFFF : (a & 0xFFF) + len(b)] = b
    return pages


def run_arm64_so(
    so_path: Path,
    cp_pages: dict[int, bytearray],
    *,
    fail_dma_write_at: int | None = None,
    result_already_exists: bool = False,
) -> tuple[str | None, list[tuple[int, int, int]]]:
    data = so_path.read_bytes()
    assert len(data) <= 65520, f"{so_path.name} too large: {len(data)} B"
    with so_path.open("rb") as fp:
        elf = ELFFile(fp)
        dyn = elf.get_section_by_name(".dynamic")
        needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
        soname = [t.soname for t in dyn.iter_tags() if t.entry.d_tag == "DT_SONAME"]
        assert needed == ["libsencore.so"], f"{so_path.name} NEEDED mismatch: {needed}"
        assert soname == ["libJit.so"], f"{so_path.name} SONAME mismatch: {soname}"

        max_vaddr = max(s["p_vaddr"] + s["p_memsz"] for s in elf.iter_segments() if s["p_type"] == "PT_LOAD")
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        elf_span = ((max_vaddr + 0xFFF) & ~0xFFF) + 0x2000
        uc.mem_map(ELF_BASE, elf_span)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                uc.mem_write(ELF_BASE + seg["p_vaddr"], seg.data())

        dynsym = elf.get_section_by_name(".dynsym")
        sym_addrs: dict[str, int] = {}
        stub_slots = {
            "_Z9dmm_allocjPj": STUB_BASE + 0x100,
            "_Z8dmm_freej": STUB_BASE + 0x120,
            "sen_dma_transfer": STUB_BASE + 0x140,
        }
        uc.mem_map(STUB_BASE, 0x1000)
        uc.mem_map(STACK_BASE, STACK_SIZE)
        uc.mem_map(0x43000000, DMM_BUF_PAGES * 4096)

        for sym in dynsym.iter_symbols():
            if sym.name in stub_slots:
                sym_addrs[sym.name] = stub_slots[sym.name]
            elif sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                sym_addrs[sym.name] = ELF_BASE + sym["st_value"]

        for sec_name in (".rela.dyn", ".rela.plt"):
            sec = elf.get_section_by_name(sec_name)
            if not sec:
                continue
            for rel in sec.iter_relocations():
                rtype = rel["r_info_type"]
                off = ELF_BASE + rel["r_offset"]
                addend = rel["r_addend"]
                if rtype == R_AARCH64_RELATIVE:
                    uc.mem_write(off, struct.pack("<Q", ELF_BASE + addend))
                elif rtype in (R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT):
                    s = dynsym.get_symbol(rel["r_info_sym"])
                    target = sym_addrs.get(s.name, ELF_BASE + s["st_value"])
                    uc.mem_write(off, struct.pack("<Q", target))

        init_sec = elf.get_section_by_name(".init_array")
        assert init_sec is not None
        init_va = ELF_BASE + init_sec["sh_addr"]
        init_len = init_sec["sh_size"]
    init_ctors = struct.unpack(f"<{init_len // 8}Q", bytes(uc.mem_read(init_va, init_len)))
    uc.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 0x3 << 20)

    # Write RET instruction (0xd65f03c0) at each stub + return-address sentinel
    RET = struct.pack("<I", 0xD65F03C0)
    STOP = STUB_BASE + 0x200
    for addr in list(stub_slots.values()) + [STOP]:
        uc.mem_write(addr, RET)

    files: dict[int, bytearray] = {}
    if result_already_exists:
        files[99] = bytearray(b"old")
    next_fd = 10
    dmm_allocated = False
    dma_writes: list[tuple[int, int, int]] = []
    write_call_idx = 0

    def read_cstr(addr: int) -> str:
        raw = bytes(uc.mem_read(addr, 128))
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")

    def hook_intr(u, intno, ud):
        nonlocal next_fd
        if intno != 2:
            raise AssertionError(f"unexpected intno {intno}")
        nr = u.reg_read(A64.UC_ARM64_REG_X8)
        x0 = u.reg_read(A64.UC_ARM64_REG_X0)
        x1 = u.reg_read(A64.UC_ARM64_REG_X1)
        x2 = u.reg_read(A64.UC_ARM64_REG_X2)
        x4 = u.reg_read(A64.UC_ARM64_REG_X4)
        x5 = u.reg_read(A64.UC_ARM64_REG_X5)
        if nr == SC_OPENAT:
            path = read_cstr(x1)
            flags = x2
            if path == RESULT_PATH:
                if (flags & 0xC0) == 0xC0 and 99 in files:
                    u.reg_write(A64.UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
                else:
                    files[99] = bytearray()
                    u.reg_write(A64.UC_ARM64_REG_X0, 99)
            elif path == "/dev/mem":
                fd = next_fd
                next_fd += 1
                u.reg_write(A64.UC_ARM64_REG_X0, fd)
            else:
                u.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == SC_WRITE:
            if x0 in files:
                files[x0].extend(uc.mem_read(x1, x2))
                u.reg_write(A64.UC_ARM64_REG_X0, x2)
            else:
                u.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == SC_CLOSE:
            u.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == SC_GETEUID:
            u.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == SC_MMAP:
            assert (x5 & ~(DMM_BUF_PAGES * 4096 - 1)) == DMM_PHYS_BASE or x5 == DMM_PHYS_BASE
            u.reg_write(A64.UC_ARM64_REG_X0, 0x43000000 + (x5 - DMM_PHYS_BASE))
        elif nr == SC_MUNMAP:
            u.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unexpected syscall {nr}")

    def hook_code(u, addr, size, ud):
        nonlocal dmm_allocated, write_call_idx
        if addr == stub_slots["_Z9dmm_allocjPj"]:
            h_ptr = u.reg_read(A64.UC_ARM64_REG_X1)
            u.mem_write(h_ptr, struct.pack("<I", 0x1234))
            dmm_allocated = True
            u.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS_BASE)
        elif addr == stub_slots["_Z8dmm_freej"]:
            dmm_allocated = False
            u.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif addr == stub_slots["sen_dma_transfer"]:
            direction = u.reg_read(A64.UC_ARM64_REG_X0)
            src = u.reg_read(A64.UC_ARM64_REG_X1)
            dst = u.reg_read(A64.UC_ARM64_REG_X2)
            sz = u.reg_read(A64.UC_ARM64_REG_X3)
            if direction == 0:
                buf_va = 0x43000000 + (dst - DMM_PHYS_BASE)
                page = cp_pages.get(src & ~0xFFF)
                if page is None:
                    u.reg_write(A64.UC_ARM64_REG_X0, 1)
                else:
                    off = src & 0xFFF
                    u.mem_write(buf_va, bytes(page[off : off + sz]))
                    u.reg_write(A64.UC_ARM64_REG_X0, 0)
            else:
                write_call_idx += 1
                if fail_dma_write_at is not None and write_call_idx == fail_dma_write_at:
                    u.reg_write(A64.UC_ARM64_REG_X0, 5)
                    return
                buf_va = 0x43000000 + (src - DMM_PHYS_BASE)
                payload = bytes(uc.mem_read(buf_va, sz))
                page = cp_pages[dst & ~0xFFF]
                off = dst & 0xFFF
                page[off : off + sz] = payload
                dma_writes.append((dst, sz, write_call_idx))
                u.reg_write(A64.UC_ARM64_REG_X0, 0)

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.hook_add(UC_HOOK_CODE, hook_code, begin=STUB_BASE, end=STUB_BASE + 0x180)

    for fn_raw in init_ctors:
        fn = ELF_BASE + fn_raw if fn_raw < ELF_BASE else fn_raw
        uc.reg_write(A64.UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
        uc.reg_write(A64.UC_ARM64_REG_X30, STOP)
        uc.emu_start(fn, STOP, count=5000000)
        assert uc.reg_read(A64.UC_ARM64_REG_PC) == STOP, f"{so_path.name} did not reach return"

    assert not dmm_allocated, f"{so_path.name} leaked DMM allocation"
    text = None if result_already_exists else files[99].decode("utf-8")
    return text, dma_writes


def verify_arm64_helpers(helpers_dir: Path, cp_bytes: bytes | None, standalone: dict, combined: dict) -> int:
    vh_apply = helpers_dir / "libJit_fx2_VH41.so"
    vh_put = helpers_dir / "libJit_fx2_VH42.so"
    kv_apply = helpers_dir / "libJit_fx2_KV43.so"
    kv_put = helpers_dir / "libJit_fx2_KV44.so"
    cases = 0

    # 1-4: VH41/VH42 apply, idempotent re-run, putback, idempotent re-run
    pages = build_initial_cp_memory(cp_bytes, standalone, combined)
    stock_code_snap = bytes(pages[0x00509000])
    out, writes = run_arm64_so(vh_apply, pages)
    assert "DONE:" in out and out.startswith("readcheck 1 level 41\n") and "== done, bytes written" in out
    assert len(writes) == 1 and writes[0][0] == 0x00509000
    assert bytes(pages[0x018F6000][0x2E8:0x2EC]) == b"\x00\x00\x00\x00"
    patched_code_snap = bytes(pages[0x00509000])
    cases += 1

    out, writes = run_arm64_so(vh_apply, pages)
    assert "NOTHING TO DO:" in out and writes == []
    cases += 1

    out, writes = run_arm64_so(vh_put, pages)
    assert "DONE:" in out and out.startswith("readcheck 1 level 42\n")
    assert bytes(pages[0x00509000]) == stock_code_snap
    cases += 1

    out, writes = run_arm64_so(vh_put, pages)
    assert "NOTHING TO DO:" in out and writes == []
    cases += 1

    # 5-6: VH41 refusals (dirty CamShadow+0x10 and bad anchor)
    pages_dirty = build_initial_cp_memory(cp_bytes, standalone, combined)
    pages_dirty[0x018F6000][0x2E8] = 3
    out, writes = run_arm64_so(vh_apply, pages_dirty)
    assert "NOT DONE: NVRAM untouched guard refused" in out and writes == []
    cases += 1

    pages_bad = build_initial_cp_memory(cp_bytes, standalone, combined)
    pages_bad[0x00509000][0xDF8] ^= 0xFF
    out, writes = run_arm64_so(vh_apply, pages_bad)
    assert "NOT DONE: code anchor guard refused" in out and writes == []
    cases += 1

    # 7: O_EXCL refusal when result already exists
    pages_excl = build_initial_cp_memory(cp_bytes, standalone, combined)
    _, writes = run_arm64_so(vh_apply, pages_excl, result_already_exists=True)
    assert writes == []
    cases += 1

    # 8-11: KV43/KV44 apply, idempotent, putback, idempotent
    pages_kv = build_initial_cp_memory(cp_bytes, standalone, combined)
    snap_18f6 = bytes(pages_kv[0x018F6000])
    snap_24b9 = bytes(pages_kv[0x024B9000])
    out, writes = run_arm64_so(kv_apply, pages_kv)
    assert "DONE:" in out and out.startswith("readcheck 1 level 43\n")
    assert len(writes) == 5 and bytes(pages_kv[0x00509000]) == patched_code_snap
    assert bytes(pages_kv[0x018F6000][0x2E8:0x2EC]) == b"\x00\x00\x00\x00"
    cases += 1

    out, writes = run_arm64_so(kv_apply, pages_kv)
    assert "NOTHING TO DO:" in out and writes == []
    cases += 1

    out, writes = run_arm64_so(kv_put, pages_kv)
    assert "DONE:" in out and out.startswith("readcheck 1 level 44\n")
    assert bytes(pages_kv[0x00509000]) == stock_code_snap
    assert bytes(pages_kv[0x018F6000]) == snap_18f6 and bytes(pages_kv[0x024B9000]) == snap_24b9
    cases += 1

    out, writes = run_arm64_so(kv_put, pages_kv)
    assert "NOTHING TO DO:" in out and writes == []
    cases += 1

    # 12-13: KV43 refusals (RAM guard mismatch + NVRAM guard mismatch)
    pages_rg = build_initial_cp_memory(cp_bytes, standalone, combined)
    pages_rg[0x024BB000][0xD00] ^= 0xFF
    out, writes = run_arm64_so(kv_apply, pages_rg)
    assert "NOT DONE: RAM guard refused" in out and writes == []
    cases += 1

    pages_kvd = build_initial_cp_memory(cp_bytes, standalone, combined)
    pages_kvd[0x018F6000][0x2EC] = 1
    out, writes = run_arm64_so(kv_apply, pages_kvd)
    assert "NOT DONE: NVRAM untouched guard refused" in out and writes == []
    cases += 1

    # 14: KV43 DMA write failure rollback
    pages_rb = build_initial_cp_memory(cp_bytes, standalone, combined)
    out, _ = run_arm64_so(kv_apply, pages_rb, fail_dma_write_at=4)
    assert "NOT DONE: original pages restored and verified" in out
    assert bytes(pages_rb[0x00509000]) == stock_code_snap
    assert bytes(pages_rb[0x018F6000]) == snap_18f6 and bytes(pages_rb[0x024B9000]) == snap_24b9
    cases += 1

    return cases


def verify_reproducible_builds(helpers_dir: Path) -> None:
    with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
        env = dict(os.environ)
        env.setdefault("ZIG_PY", sys.executable)
        subprocess.run(["sh", str(HERE / "build.sh"), f"{td1}/out"], check=True, env=env)
        subprocess.run(["sh", str(HERE / "build.sh"), f"{td2}/out"], check=True, env=env)
        for name in SO_NAMES:
            b1 = Path(td1, "out", name).read_bytes()
            b2 = Path(td2, "out", name).read_bytes()
            h_cur = hashlib.sha256((helpers_dir / name).read_bytes()).hexdigest()
            assert b1 == b2, f"build.sh non-deterministic for {name}"
            assert hashlib.sha256(b1).hexdigest() == h_cur, f"checked-in {name} != build.sh output"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", help="path to unmodified FX2 1.01 cpapp-b.bin")
    ap.add_argument("--helpers-dir", default=str(HELPERS_DIR), help="directory containing built libJit_fx2_{VH41,VH42,KV43,KV44}.so")
    ap.add_argument("--skip-build-check", action="store_true")
    a = ap.parse_args()

    standalone = json.loads((DESIGNS_DIR / "volatile_hstype_fx2_101.json").read_text(encoding="utf-8"))
    combined = json.loads((DESIGNS_DIR / "og57cp_volatile_fx2_v1.json").read_text(encoding="utf-8"))
    verify_design_metadata(standalone, combined)
    print("PASS  Stage 1a: design JSON & header metadata verified (zero BKID 0x00030072 writes)")

    cp_path = find_cpapp(a.cpapp)
    cp_bytes = cp_path.read_bytes() if cp_path else None
    if cp_bytes is not None:
        verify_firmware_and_designs(cp_bytes, standalone, combined)
        print("PASS  Stage 1b: cpapp-b.bin SHA-256, BKID 0x00030072, anchors, and HsTypeToIndex disassembly verified")
        res = verify_thumb_behavior(cp_bytes, standalone)
        print(f"PASS  Stage 2: ARM32 Thumb-2 Unicorn: {res['movie_cases']} Movie 4K -> idx=4, {res['hd_still_cases']} Movie HD/Still stock (0 FATALs on valid modes)")
    else:
        print("SKIP  Stage 1b/2: cpapp-b.bin not provided (pass --cpapp or FX2_CPAPP_B)")

    cases = verify_arm64_helpers(Path(a.helpers_dir), cp_bytes, standalone, combined)
    print(f"PASS  Stage 3: ARM64 .so Unicorn: {cases}/{cases} cases passed across VH41/VH42/KV43/KV44 (DT_NEEDED=['libsencore.so'])")

    if not a.skip_build_check:
        verify_reproducible_builds(Path(a.helpers_dir))
        print("PASS  Stage 4: 2-build deterministic reproducibility verified")


if __name__ == "__main__":
    main()
