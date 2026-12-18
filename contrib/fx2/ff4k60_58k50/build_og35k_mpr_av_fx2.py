#!/usr/bin/env python3
"""
Build and AArch64-Unicorn-emulate ILME-FX2 1.01 3.5K Open Gate MP helper:
  og35k_mpr_av_fx2_v1 (FM19 apply / FM20 put back; LEVELS base FM: 4700):
  av-cam.bin + libmpr.so.

Relocates the 948 B libmpr.so stub region cleanly across:
  - P1: 0x9CA28..0x9CC78 (592 B inside dead _ZN3mpr3dbg5agingEiPPc, 1112 B available)
  - P2: 0x2E4660..0x2E47C4 (356 B in mapped LOAD[0] tail slack < 0x2E5000)
  - libmpr.so LOAD[1] BSS tail slots (after bss_end=0x459210):
      flag=0x459220, pb_wh=0x459224 (page 0x459000..0x45A000)
  - ELF guards: LOAD[0].p_filesz=0x2e465c (0x60), LOAD[1].p_vaddr=0x2f53a8 (0x88),
      LOAD[1].p_memsz=0x163e68 (0xa0) so A7C II / earlier builds fail closed with 0 writes.

100% volatile RAM-only; OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
SRC_C = HERE / "ff4k60_58k50_mp_av_lm.c"
PLAN_AV_FX2 = HERE / "plans/opengate_av_iso_35k_fx2.json"
PLAN_LM_FX2 = HERE / "plans/opengate_ap_libmpr_iso_35k_fx2.json"

AV_SHA256 = "93fc40d6e8f14ce08282287dc9d9d7a3154639d80f820a7b59cf42b14ab30567"
LM_SHA256 = "c749bfaf0bf66421509870458c26ba89599083bdc08f2d6d36c2e8cb30ef2950"

AV_PHYS = 0x401000000
AV_SPAN = 0xE00000
MAX_SO_BYTES = 65520

FX2_LM_LOAD0_END = 0x2E465C
FX2_LM_LOAD1_VA = 0x2F53A8
FX2_LM_LOAD1_FILESZ = 0x77C88
FX2_LM_LOAD1_MEMSZ = 0x163E68
FX2_LM_FLAG_VA = 0x459220
FX2_LM_PBWH_VA = 0x459224

P1_VA, P1_LEN = 0x9CA28, 0x250
P2_VA, P2_LEN = 0x2E4660, 948 - 0x250


def build_tables(av_raw: bytes, mpr_raw: bytes) -> tuple[list[dict], list[dict]]:
    assert hashlib.sha256(av_raw).hexdigest() == AV_SHA256, "av-cam.bin sha256 mismatch"
    assert hashlib.sha256(mpr_raw).hexdigest() == LM_SHA256, "libmpr.so sha256 mismatch"

    av_j = json.loads(PLAN_AV_FX2.read_text("utf-8"))
    mpr_j = json.loads(PLAN_LM_FX2.read_text("utf-8"))

    # Anti-overlap check against existing FX2 libmpr.so xml3x2 cave (0x69dd8..0x69e38)
    for p in mpr_j["patches"]:
        va = int(p["va"], 16)
        ln = len(bytes.fromhex(p["new"]))
        assert not (va < 0x69E38 and va + ln > 0x69DD8), f"Overlaps xml3x2 cave at {va:#x}"

    guards: list[dict] = []
    for g in av_j["guards"]:
        va = int(g["va"], 16)
        exp = bytes.fromhex(g["expected"])
        assert av_raw[va:va + len(exp)] == exp, f"av guard mismatch at {va:#x}"
        guards.append({"binary": "av-cam.bin", "va": va, "bytes": exp, "note": g.get("note", "")})

    # ELF build guards (fail closed on A7C II 2025101101 / 2025092301)
    guards.append({"binary": "libmpr.so", "va": 0x60, "bytes": struct.pack("<Q", FX2_LM_LOAD0_END),
                   "note": "LOAD[0].p_filesz == 0x2e465c (ILME-FX2 1.01)"})
    guards.append({"binary": "libmpr.so", "va": 0x88, "bytes": struct.pack("<Q", FX2_LM_LOAD1_VA),
                   "note": "LOAD[1].p_vaddr == 0x2f53a8"})
    guards.append({"binary": "libmpr.so", "va": 0xA0, "bytes": struct.pack("<Q", FX2_LM_LOAD1_MEMSZ),
                   "note": "LOAD[1].p_memsz == 0x163e68 (bss_end=0x459210)"})

    for g in mpr_j["guards"]:
        va = int(g["va"], 16)
        exp = bytes.fromhex(g["expected"])
        assert mpr_raw[va:va + len(exp)] == exp, f"lm guard mismatch at {va:#x}"
        guards.append({"binary": "libmpr.so", "va": va, "bytes": exp, "note": g.get("note", "")})

    # 16B guards bracketing FX2 P1 (0x9CA28) & P2 (0x2E4660) caves in libmpr.so
    guards.append({"binary": "libmpr.so", "va": P1_VA - 16,
                   "bytes": mpr_raw[P1_VA - 16:P1_VA], "note": "pre-aging cave guard"})
    guards.append({"binary": "libmpr.so", "va": P2_VA + P2_LEN,
                   "bytes": bytes(16), "note": "post-tail cave guard"})

    patches: list[dict] = []
    for p in av_j["patches"]:
        va = int(p["va"], 16)
        old_b = bytes.fromhex(p["old"])
        new_b = bytes.fromhex(p["new"])
        assert len(old_b) == len(new_b)
        assert av_raw[va:va + len(old_b)] == old_b, f"av patch old mismatch at {va:#x}"
        patches.append({"binary": "av-cam.bin", "kind": p.get("kind", "av"), "va": va,
                        "old": old_b, "new": new_b, "note": p.get("note", "")})

    for p in mpr_j["patches"]:
        va = int(p["va"], 16)
        old_b = bytes.fromhex(p["old"])
        new_b = bytes.fromhex(p["new"])
        assert len(old_b) == len(new_b)
        if va + len(old_b) <= FX2_LM_LOAD0_END:
            assert mpr_raw[va:va + len(old_b)] == old_b, f"lm patch old mismatch at {va:#x}"
        else:
            assert old_b == bytes(len(old_b))
        patches.append({"binary": "libmpr.so", "kind": p.get("kind", "hook"), "va": va,
                        "old": old_b, "new": new_b, "note": p.get("note", "")})

    return patches, guards


def write_header(patches: list[dict], guards: list[dict], hdr_path: Path) -> None:
    old_blob, new_blob, guard_blob = bytearray(), bytearray(), bytearray()
    s_lines, g_lines = [], []
    for p in patches:
        off = len(old_blob)
        old_blob.extend(p["old"])
        new_blob.extend(p["new"])
        is_av = 1 if p["binary"] == "av-cam.bin" else 0
        s_lines.append(f"    {{ {p['va']:#010x}u, {len(p['old'])}u, {is_av}u, {off}u }},")
    for g in guards:
        off = len(guard_blob)
        guard_blob.extend(g["bytes"])
        is_av = 1 if g["binary"] == "av-cam.bin" else 0
        g_lines.append(f"    {{ {g['va']:#010x}u, {len(g['bytes'])}u, {is_av}u, {off}u }},")

    def fmt_arr(name: str, data: bytes) -> str:
        rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
        return f"static const u8 {name}[{len(data)}] = {{\n    " + ",\n    ".join(rows) + "\n};"

    hdr_path.write_text("\n".join([
        '#define MP_DESIGN "og35k_mpr_av_fx2_v1"',
        f"#define AV_PHYS   {AV_PHYS:#x}ULL",
        f"#define AV_SPAN   {AV_SPAN:#x}ULL",
        fmt_arr("old_blob", bytes(old_blob)),
        fmt_arr("new_blob", bytes(new_blob)),
        fmt_arr("guard_blob", bytes(guard_blob)),
        "static const struct mp_site mp_sites[] = {", *s_lines, "};",
        "static const struct mp_guard mp_guards[] = {", *g_lines, "};", "",
    ]), encoding="ascii")


def verify_elf_abi(so_path: Path) -> None:
    elf = so_path.read_bytes()
    assert len(elf) <= MAX_SO_BYTES, f"{so_path.name} exceeds {MAX_SO_BYTES} B ({len(elf)} B)"
    assert elf[:4] == b"\x7fELF" and elf[4] == 2
    assert struct.unpack_from("<H", elf, 16)[0] == 3    # ET_DYN
    assert struct.unpack_from("<H", elf, 18)[0] == 183  # EM_AARCH64
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    soname = cstr(va2off(tags[5]) + tags[14])
    assert soname == "libJit.so", soname
    assert not needed, f"Unexpected DT_NEEDED: {needed}"
    assert tags[27] == 8, f"Unexpected DT_INIT_ARRAYSZ: {tags[27]}"
    leak_re = re.compile(
        b"(" + b"/" + b"Users/|\\." + b"para" + b"dev|camera_" + b"private|"
        + b"D08D60" + b"1F53D9|/log/ext_fmt|Backup\\.bin|/dev/mtd|sdboot)"
    )
    for s in re.findall(rb"[ -~]{4,}", elf):
        assert leak_re.search(s) is None, f"Leak string in {so_path.name}: {s!r}"


def compile_libs(hdr_dir: Path, hdr_name: str, out_dir: Path) -> dict[int, Path]:
    flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lvl in (19, 20):
        so = out_dir / f"libJit_fx2_FM{lvl}.so"
        subprocess.run(
            flags + [f"-DLEVEL={lvl}", f'-DMP_H="{hdr_name}"',
                     "-I", str(hdr_dir), str(SRC_C), "-o", str(so)],
            check=True, capture_output=True, text=True,
        )
        verify_elf_abi(so)
        built[lvl] = so
    return built


def _load_mp_uc(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, AV_VA, MPR_VA, STACK, STOP = 0x10000000, 0x20000000, 0x7F80000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (AV_VA, AV_SPAN), (MPR_VA, 0x500000), (STACK, 0x100000), (STOP, 0x1000)):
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
    return mu, SOB, AV_VA, MPR_VA, STACK, STOP, init


def run_mp_elf(so_path: Path, av_ram: bytearray, mpr_ram: bytearray,
               fail_write_after: int | None = None):
    mu, SOB, AV_VA, MPR_VA, STACK, STOP, init = _load_mp_uc(so_path)
    mu.mem_write(AV_VA, bytes(av_ram))
    mu.mem_write(MPR_VA, bytes(mpr_ram[:0x2E5000]))
    mu.mem_write(MPR_VA + FX2_LM_LOAD1_VA, bytes(mpr_ram[0x2E53A8:0x2E53A8 + FX2_LM_LOAD1_FILESZ]))
    maps_bytes = (
        f"7f70000000-7f70010000 r-xp 00000000 00:01 10 /lib/libc.so\n"
        f"{MPR_VA:x}-{MPR_VA + 0x2e5000:x} r-xp 00000000 00:01 11 /usr/local/lib/libmpr.so\n"
        f"{MPR_VA + 0x2f5000:x}-{MPR_VA + 0x45a000:x} rw-p 002e5000 00:01 11 /usr/local/lib/libmpr.so\n"
    ).encode()
    st = {"out": bytearray(), "fds": {}, "lm_writes": 0, "av_writes": 0, "total_writes": 0}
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
            elif p == "/dev/mem":
                r = 6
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
        elif nr == 67:
            assert a0 == 5 and MPR_VA <= a3 and a3 + a2 <= MPR_VA + 0x2E5000
            uc.mem_write(a1, bytes(uc.mem_read(a3, a2)))
            r = a2
        elif nr == 68:
            assert a0 == 5 and MPR_VA <= a3 and a3 + a2 <= MPR_VA + 0x2E5000
            st["total_writes"] += 1
            if fail_write_after is not None and st["total_writes"] == fail_write_after:
                r = a2
            else:
                uc.mem_write(a3, bytes(uc.mem_read(a1, a2)))
                st["lm_writes"] += 1
                r = a2
        elif nr in (57, 175, 215):
            r = 0
        elif nr == 222:
            assert a3 == 1 and uc.reg_read(X(4)) == 6 and uc.reg_read(X(5)) == AV_PHYS
            r = AV_VA
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)

    av_ram[:] = bytes(mu.mem_read(AV_VA, len(av_ram)))
    mpr_ram[:0x2E5000] = bytes(mu.mem_read(MPR_VA, 0x2E5000))
    return st["out"].decode(), st


def _verify_result_parse(lvl: int, out: str) -> None:
    data = out.encode("utf-8")
    assert out.startswith(f"readcheck 1 level {lvl}\n")
    head = re.search(rb"^== level (?:19|20): (apply|put back) the main-processor sites of (\S+)$", data, re.M)
    assert head and head.group(2).decode() == "og35k_mpr_av_fx2_v1"
    where = re.search(
        rb"^av-cam.bin at physical (0x[0-9a-f]+), (\d+) entries; libmpr\.so mapped at (0x[0-9a-f]+)-(0x[0-9a-f]+) (\S+), (\d+) entries$",
        data, re.M,
    )
    assert where and int(where.group(2)) == 17 and int(where.group(6)) == 37
    assert b"\nchecks passed: every guard is as in the file, 37 guards verified\n" in data
    assert not re.findall(rb"^(!! .*)$", data, re.M)
    assert any(ln.startswith("== done") for ln in out.strip().split("\n")[-2:])


def _verify_av_functional(stock_av: bytes, patched_av: bytes, built_so: Path) -> None:
    mu, _, AV_VA, _, STACK, STOP, _ = _load_mp_uc(built_so)
    mu.mem_write(AV_VA, patched_av)

    # 1) Verify av-cam.bin get_aspect_ratio (0x250588..0x2506d4) accepts 3456x2304, 3840x2560, 1728x1152, 1152x768 -> 1 (3:2)
    obj = STACK + 0x2000
    mu.mem_write(obj, struct.pack("<Q", STACK + 0x2100))
    mu.mem_write(STACK + 0x2100, struct.pack("<I", 0))
    for w, h in ((3456, 2304), (3840, 2560), (1728, 1152), (1152, 768)):
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(A.UC_ARM64_REG_X0, obj)
        mu.reg_write(A.UC_ARM64_REG_W1, w)
        mu.reg_write(A.UC_ARM64_REG_W2, h)
        mu.emu_start(AV_VA + 0x250588, STOP)
        assert mu.reg_read(A.UC_ARM64_REG_W0) == 1, f"aspect({w}x{h}) != 1"

    # 2) Verify av-cam.bin sub_21b780 lookup (0x236190..0x2362b0) matches 3456x2304 / 1728x1152 / 1152x768
    x19 = STACK + 0x3000
    cases = (
        (0xE, 0, 0x1A, 1, 1, 3456, 2304, 3, 0xA, 0x3C),
        (0x15, 0, 0x4, 0, 1, 1728, 1152, 2, 0x1, 0),
        (0x14, 0, 0x35, 0, 0, 1152, 768, 2, 0x1, 0),
    )
    for tbl_id, f8, f10, f14, f18, w, h, w8_v, w9_v, exp_fc in cases:
        mu.mem_write(x19, bytes(0xA0))
        mu.mem_write(x19 + 0x8, struct.pack("<HH", w, h))
        mu.mem_write(x19 + 0x18, struct.pack("<II", tbl_id, 0))
        mu.mem_write(x19 + 0x20, struct.pack("<II", 0, f8))
        mu.mem_write(x19 + 0x38, struct.pack("<I", f10))
        mu.mem_write(x19 + 0x78, struct.pack("<II", f14, f18))
        mu.mem_write(x19 + 0x88, struct.pack("<II", w8_v, w9_v))
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(A.UC_ARM64_REG_X19, x19)
        mu.reg_write(A.UC_ARM64_REG_X0, 0)
        mu.emu_start(AV_VA + 0x236190, AV_VA + 0x2361D4, count=64)
        assert mu.reg_read(A.UC_ARM64_REG_PC) == AV_VA + 0x2361D4
        assert mu.reg_read(A.UC_ARM64_REG_W3) == exp_fc
        exp_w = {3456: 3840, 1728: 1920, 1152: 1280}[w]
        exp_h = {2304: 2160, 1152: 1080, 768: 720}[h]
        assert mu.reg_read(A.UC_ARM64_REG_W16) == exp_w
        assert mu.reg_read(A.UC_ARM64_REG_W17) == exp_h
        # Continue table scan through 0x3ad030 -> must hit 0x2362f0 with valid table index (not -1)
        mu.emu_start(AV_VA + 0x2361D4, AV_VA + 0x2362F0, count=50000)
        assert mu.reg_read(A.UC_ARM64_REG_PC) == AV_VA + 0x2362F0
        assert mu.reg_read(A.UC_ARM64_REG_W0) != 0xFFFFFFFF

    # Verify stock av-cam.bin misses 3456x2304 (fresh Uc so JIT cache is clean -> returns -1 at 0x2362f0)
    mu_s, _, AV_VA_S, _, STACK_S, STOP_S, _ = _load_mp_uc(built_so)
    mu_s.mem_write(AV_VA_S, stock_av)
    x19_s = STACK_S + 0x3000
    mu_s.mem_write(x19_s, bytes(0xA0))
    mu_s.mem_write(x19_s + 0x8, struct.pack("<HH", 3456, 2304))
    mu_s.mem_write(x19_s + 0x18, struct.pack("<II", 0xE, 0))
    mu_s.mem_write(x19_s + 0x20, struct.pack("<II", 0, 0))
    mu_s.mem_write(x19_s + 0x38, struct.pack("<I", 0x1A))
    mu_s.mem_write(x19_s + 0x78, struct.pack("<II", 1, 1))
    mu_s.mem_write(x19_s + 0x88, struct.pack("<II", 3, 0xA))
    mu_s.reg_write(A.UC_ARM64_REG_SP, STACK_S + 0xF0000)
    mu_s.reg_write(A.UC_ARM64_REG_X30, STOP_S)
    mu_s.reg_write(A.UC_ARM64_REG_X19, x19_s)
    mu_s.reg_write(A.UC_ARM64_REG_X0, 0)
    mu_s.emu_start(AV_VA_S + 0x236190, AV_VA_S + 0x2362F0, count=50000)
    assert mu_s.reg_read(A.UC_ARM64_REG_PC) == AV_VA_S + 0x2362F0
    assert mu_s.reg_read(A.UC_ARM64_REG_W0) == 0xFFFFFFFF


def emulate_all(av_raw: bytes, mpr_raw: bytes, built: dict[int, Path], patches: list[dict]) -> tuple[list[str], dict]:
    av_ram, mpr_ram = bytearray(av_raw), bytearray(mpr_raw)
    lines = []
    results = {}

    o19, st19 = run_mp_elf(built[19], av_ram, mpr_ram)
    assert "DONE: every site holds the target bytes (apply)" in o19
    _verify_result_parse(19, o19)
    for p in patches:
        buf = av_ram if p["binary"] == "av-cam.bin" else mpr_ram
        assert bytes(buf[p["va"]:p["va"] + len(p["new"])]) == p["new"]
    lines.append(f"[1/6] level 19 (FM19) apply: {len(patches)} patches verified across av-cam.bin + libmpr.so, DONE")
    results["apply_fm19"] = {"passed": True, "sites": len(patches), "lm_writes": st19["lm_writes"]}

    patched_av, patched_mpr = bytes(av_ram), bytes(mpr_ram)

    o_id, st_id = run_mp_elf(built[19], av_ram, mpr_ram)
    assert "NOTHING TO DO" in o_id and st_id["lm_writes"] == 0
    _verify_result_parse(19, o_id)
    lines.append("[2/6] level 19 (FM19) idempotent re-apply: NOTHING TO DO, 0 writes")
    results["idempotent_fm19"] = {"passed": True, "lm_writes": st_id["lm_writes"]}

    # Functional AArch64 Unicorn proof of relocated libmpr.so P1/P2 + av-cam.bin
    mu, _, _, MPR_VA, STACK, STOP, _ = _load_mp_uc(built[19])
    mu.mem_write(MPR_VA, bytes(patched_mpr[:0x2E5000]))
    mu.mem_write(MPR_VA + FX2_LM_LOAD1_VA, bytes(patched_mpr[0x2E53A8:0x2E53A8 + FX2_LM_LOAD1_FILESZ]))
    param = STACK + 0x1000
    mu.mem_write(param, struct.pack("<II", 0, 0x08700F00))
    mu.mem_write(MPR_VA + FX2_LM_FLAG_VA, struct.pack("<I", 0))
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(A.UC_ARM64_REG_X27, param)
    mu.reg_write(A.UC_ARM64_REG_W25, 5)
    mu.emu_start(MPR_VA + P1_VA, STOP)
    assert mu.reg_read(A.UC_ARM64_REG_W0) == 3840

    mu.mem_write(MPR_VA + FX2_LM_FLAG_VA, struct.pack("<I", 1))
    for stream_kind, exp_w in ((5, 3456), (6, 1728), (0xB, 1152)):
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(A.UC_ARM64_REG_X27, param)
        mu.reg_write(A.UC_ARM64_REG_W25, stream_kind)
        mu.emu_start(MPR_VA + P1_VA, STOP)
        assert mu.reg_read(A.UC_ARM64_REG_W0) == exp_w

    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(A.UC_ARM64_REG_W0, 0x09000D80)
    mu.emu_start(MPR_VA + P2_VA, MPR_VA + 0x2217C4, count=16)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == MPR_VA + 0x2217C4

    _verify_av_functional(av_raw, patched_av, built[19])
    lines.append("[3/6] functional AArch64 proof: libmpr P1/P2 (3840->3456/1728/1152, packed->0x2217c4) + av-cam aspect/lookup")
    results["functional_proof"] = {"passed": True}

    o20, st20 = run_mp_elf(built[20], av_ram, mpr_ram)
    assert "DONE: every site holds the target bytes (put back)" in o20
    _verify_result_parse(20, o20)
    assert bytes(av_ram) == av_raw and bytes(mpr_ram) == mpr_raw
    o20_id, st20_id = run_mp_elf(built[20], av_ram, mpr_ram)
    assert "NOTHING TO DO" in o20_id and st20_id["lm_writes"] == 0
    _verify_result_parse(20, o20_id)
    lines.append("[4/6] level 20 (FM20) putback + stock idempotence: restored bit-exact av-cam.bin & libmpr.so")
    results["putback_fm20"] = {"passed": True, "lm_writes": st20["lm_writes"], "idempotent_writes": st20_id["lm_writes"]}

    refusals = 0
    for lvl, mut_fn in (
        (19, lambda a, m: m.__setitem__(slice(0x60, 0x68), struct.pack("<Q", 0x2E4534))),  # A7C II p_filesz
        (19, lambda a, m: m.__setitem__(slice(0x60, 0x68), struct.pack("<Q", 0x2E3EB4))),  # earlier libmpr p_filesz
        (19, lambda a, m: m.__setitem__(slice(0xA0, 0xA8), struct.pack("<Q", 0x163E18))),  # A7C II p_memsz
        (19, lambda a, m: m.__setitem__(0x21F428, m[0x21F428] ^ 0xFF)),                    # ogfile2560/57 conflict
        (19, lambda a, m: a.__setitem__(0x22EFA4, a[0x22EFA4] ^ 0xFF)),                    # av guard mismatch
        (20, lambda a, m: m.__setitem__(P1_VA - 8, m[P1_VA - 8] ^ 0xFF)),                  # pre-aging guard on putback
    ):
        a_b = bytearray(av_raw if lvl == 19 else patched_av)
        m_b = bytearray(mpr_raw if lvl == 19 else patched_mpr)
        mut_fn(a_b, m_b)
        a_before, m_before = bytes(a_b), bytes(m_b)
        o, st = run_mp_elf(built[lvl], a_b, m_b)
        assert st["lm_writes"] == 0 and bytes(a_b) == a_before and bytes(m_b) == m_before
        assert "nothing is written" in o
        refusals += 1
    lines.append(f"[5/6] wrong-guard & conflict refusals: {refusals}/{refusals} refused with 0 writes")
    results["wrong_guard_refusals"] = {"passed": True, "count": refusals}

    rollbacks = 0
    for lvl, base_av, base_mpr, fail_pt in ((19, av_raw, mpr_raw, 5), (19, av_raw, mpr_raw, 25), (20, patched_av, patched_mpr, 10)):
        a_b, m_b = bytearray(base_av), bytearray(base_mpr)
        o, _ = run_mp_elf(built[lvl], a_b, m_b, fail_write_after=fail_pt)
        assert bytes(a_b) == base_av and bytes(m_b) == base_mpr
        assert "NOT DONE: a step failed; every site this run touched was put back" in o
        rollbacks += 1
    lines.append(f"[6/6] readback-failure rollbacks: {rollbacks}/{rollbacks} restored bit-exact")
    results["rollbacks"] = {"passed": True, "count": rollbacks}
    return lines, results


def write_design_json(patches: list[dict], guards: list[dict], dest_path: Path, built: dict[int, Path]) -> dict:
    doc = {
        "design": "og35k_mpr_av_fx2_v1",
        "build": "fx2_101",
        "camera": "ILME-FX2",
        "levels": {"apply": "FM19", "putback": "FM20", "base": 4700, "apply_id": 4719, "putback_id": 4720},
        "title": "3.5K Open Gate (3456x2304 & 1728x1152/1152x768 Proxy) main-processor encoder/muxer (av-cam.bin + libmpr.so, ILME-FX2 1.01)",
        "kind": "main_processor",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "phys_base": hex(AV_PHYS),
        "artifact_sha256": {
            "av-cam.bin": AV_SHA256,
            "libmpr.so": LM_SHA256,
        },
        "libraries": {
            f"FM{lvl}": {
                "filename": p.name,
                "size_bytes": p.stat().st_size,
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            }
            for lvl, p in built.items()
        },
        "guards": [
            {"binary": g["binary"], "va": hex(g["va"]), "expected": g["bytes"].hex(), "note": g["note"]}
            for g in guards
        ],
        "patches": [
            {"binary": p["binary"], "kind": p["kind"], "va": hex(p["va"]),
             "old": p["old"].hex(), "new": p["new"].hex(), "note": p["note"]}
            for p in patches
        ],
        "summary": {
            "av_patches": sum(1 for p in patches if p["binary"] == "av-cam.bin"),
            "libmpr_patches": sum(1 for p in patches if p["binary"] == "libmpr.so"),
            "av_guards": sum(1 for g in guards if g["binary"] == "av-cam.bin"),
            "libmpr_guards": sum(1 for g in guards if g["binary"] == "libmpr.so"),
            "libmpr_flag_va": hex(FX2_LM_FLAG_VA),
            "libmpr_pbwh_va": hex(FX2_LM_PBWH_VA),
            "relocated_caves": {
                "P1": f"{P1_VA:#x}..{P1_VA + P1_LEN:#x}",
                "P2": f"{P2_VA:#x}..{P2_VA + P2_LEN:#x}",
            },
            "nvram_writes": 0,
        },
    }
    dest_path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    return doc


def main() -> None:
    ap = argparse.ArgumentParser(description="Build and Unicorn-verify og35k_mpr_av_fx2_v1 (FM19/FM20) for ILME-FX2 1.01.")
    ap.add_argument("--fw-dev", type=Path, default=None, help="Path to FX2 1.01 0700_part_image/dev directory (or set FX2_FW_DEV)")
    ap.add_argument("--out-dir", type=Path, default=HERE / "built", help="Directory for built .so files")
    ap.add_argument("--summary", type=Path, default=None, help="Optional summary.json output path")
    ap.add_argument("positional", nargs="*", help="Optional <av-cam.bin> <libmpr.so>")
    args = ap.parse_args()

    if len(args.positional) >= 2:
        av_path, mpr_path = Path(args.positional[0]), Path(args.positional[1])
    else:
        fw_dev_s = str(args.fw_dev) if args.fw_dev else os.environ.get("FX2_FW_DEV", "")
        if not fw_dev_s:
            raise SystemExit("Pass --fw-dev <dev_dir>, set FX2_FW_DEV, or pass <av-cam.bin> <libmpr.so>.")
        fw_dev = Path(fw_dev_s)
        av_path = fw_dev / "nflasha3_unpacked/av-cam.bin"
        mpr_path = fw_dev / "nflasha15_unpacked/lib/libmpr.so"

    args.out_dir.mkdir(parents=True, exist_ok=True)
    av_raw, mpr_raw = av_path.read_bytes(), mpr_path.read_bytes()
    patches, guards = build_tables(av_raw, mpr_raw)

    hdr_path = HERE / "expected_og35k_mpr_av_fx2_v1.h"
    write_header(patches, guards, hdr_path)
    built = compile_libs(HERE, hdr_path.name, args.out_dir)

    lines, emu_results = emulate_all(av_raw, mpr_raw, built, patches)
    for l in lines:
        print(l)
    for _, p in built.items():
        print(f"BUILT {p.name}: {p.stat().st_size} B sha256={hashlib.sha256(p.read_bytes()).hexdigest()}")

    design_path = HERE / "og35k_mpr_av_fx2_v1.json"
    doc = write_design_json(patches, guards, design_path, built)

    if args.summary:
        files_info = {}
        for p in (
            HERE / "build_og35k_mpr_av_fx2.py",
            SRC_C,
            PLAN_AV_FX2,
            PLAN_LM_FX2,
            hdr_path,
            design_path,
            built[19],
            built[20],
        ):
            files_info[str(p.relative_to(HERE))] = {
                "size_bytes": p.stat().st_size,
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            }
        summary = {
            "design": "og35k_mpr_av_fx2_v1",
            "camera": "ILME-FX2",
            "firmware": "1.01",
            "levels": doc["levels"],
            "status": doc["status"],
            "artifact_sha256": doc["artifact_sha256"],
            "caves": {
                "libmpr_P1": {"va": f"{P1_VA:#x}..{P1_VA + P1_LEN:#x}", "bytes": P1_LEN, "symbol": "_ZN3mpr3dbg5agingEiPPc", "available_bytes": 1112},
                "libmpr_P2": {"va": f"{P2_VA:#x}..{P2_VA + P2_LEN:#x}", "bytes": P2_LEN, "region": "LOAD[0] mapped tail slack (< 0x2e5000)"},
                "libmpr_bss_slots": {"flag": hex(FX2_LM_FLAG_VA), "pb_wh": hex(FX2_LM_PBWH_VA), "bss_end": "0x459210"},
                "av_caves": {
                    "pb_aspect": "0x22e0f4..0x22e138 (68 B)",
                    "lookup_starttbl": "0x22e554..0x22e73c (488 B)",
                    "dec_preset": "0x22e7f0..0x22e894 (164 B)",
                    "sub_21b780_createch_dualcore": "0x2360d0..0x236140 (112 B)",
                },
            },
            "guards": {
                "total": len(guards),
                "av_cam": doc["summary"]["av_guards"],
                "libmpr": doc["summary"]["libmpr_guards"],
                "elf_guards": {
                    "0x60_LOAD0_p_filesz": hex(FX2_LM_LOAD0_END),
                    "0x88_LOAD1_p_vaddr": hex(FX2_LM_LOAD1_VA),
                    "0xa0_LOAD1_p_memsz": hex(FX2_LM_LOAD1_MEMSZ),
                },
            },
            "sites": {
                "total": len(patches),
                "av_cam": doc["summary"]["av_patches"],
                "libmpr": doc["summary"]["libmpr_patches"],
            },
            "elfs": {
                "FM19": {"path": str(built[19].relative_to(HERE)), "size_bytes": built[19].stat().st_size, "sha256": doc["libraries"]["FM19"]["sha256"]},
                "FM20": {"path": str(built[20].relative_to(HERE)), "size_bytes": built[20].stat().st_size, "sha256": doc["libraries"]["FM20"]["sha256"]},
            },
            "unicorn_tests": emu_results,
            "files": files_info,
        }
        args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
