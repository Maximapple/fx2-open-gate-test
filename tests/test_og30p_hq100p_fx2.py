# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Offline Unicorn emulation, collision audit, and launcher tests for FX2 1.01 Wave 2.3:
  - og30p (NTSC 29.97p 7K-readout open gate in mode 0x880: 3840x2560, 4992x3328, 5248x3456, 5376x3520)
  - hq100p (PAL 1080p 100p 12-bit HQ readout ae0c8pal_fx2_v1 + 4:2:2 10-bit hd100pal422_fx2_v2)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_FX2 = CT6 / "helper_fx2"
DESIGNS = ROOT / "windows/tools/modding/designs"

sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import fx2_run as F  # noqa: E402

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc  # noqa: E402
from unicorn import arm64_const as A64  # noqa: E402

MAX_LIB_BYTES = 65520
CP_BASE = 0x108000
AVCAM_PHYS = 0x401000000
IMAGER = 0x1750860
CTRL_DRVPARAM = 0x6AC
IDS_VA = 0xE944B0
RECS_VA = 0x24DD92C
VTABLE_VA = 0xE9585C
REC_LEN = 0x170
MODE_COUNT = 32

NEW_STEPS = (
    "NT5", "NT6", "NH5", "NH6", "NK5", "NK6", "NT19", "NT20",
    "NA5", "NA6", "NA16", "NA17", "NA19", "NA20",
    "NB5", "NB6", "NB16", "NB17", "NB19", "NB20",
    "NC5", "NC6", "NC16", "NC17", "NC19", "NC20",
    "HQ5", "HQ6", "HQ19", "HQ20",
)
NEW_PREFIX_BASES = {3600, 3700, 3800, 4000, 4400, 4500, 4600}
NEW_DESIGNS = (
    "ogh2560880n_fx2_v1", "ogh2560880h488_fx2_v1", "ogh2560880h480_fx2_v1", "ogfile2560_hs_s_30_fx2_v1",
    "og4992n880_fx2_v1", "og4992cp_fx2_v1", "ogfile4992_30_fx2_v1",
    "og5248n880_fx2_v1", "og5248cp_fx2_v1", "ogfile5248_30_fx2_v1",
    "og5376x3520n880_fx2_v1", "og5376x3520cp_fx2_v1", "ogfile5376x3520_30_fx2_v1",
    "ae0c8pal_fx2_v1", "hd100pal422_fx2_v2",
)
STEP_TO_DESIGN = {
    "NT5": "ogh2560880n_fx2_v1", "NT6": "ogh2560880n_fx2_v1",
    "NH5": "ogh2560880h488_fx2_v1", "NH6": "ogh2560880h488_fx2_v1",
    "NK5": "ogh2560880h480_fx2_v1", "NK6": "ogh2560880h480_fx2_v1",
    "NA5": "og4992n880_fx2_v1", "NA6": "og4992n880_fx2_v1",
    "NB5": "og5248n880_fx2_v1", "NB6": "og5248n880_fx2_v1",
    "NC5": "og5376x3520n880_fx2_v1", "NC6": "og5376x3520n880_fx2_v1",
    "HQ5": "ae0c8pal_fx2_v1", "HQ6": "ae0c8pal_fx2_v1",
    "NA16": "og4992cp_fx2_v1", "NA17": "og4992cp_fx2_v1",
    "NB16": "og5248cp_fx2_v1", "NB17": "og5248cp_fx2_v1",
    "NC16": "og5376x3520cp_fx2_v1", "NC17": "og5376x3520cp_fx2_v1",
}


def _find_fw_dev() -> Path:
    if os.environ.get("FX2_FW_DEV"):
        return Path(os.environ["FX2_FW_DEV"])
    if os.environ.get("FX2_CPAPP_B"):
        return Path(os.environ["FX2_CPAPP_B"]).parents[1]
    return ROOT / "work/extracted/fx2_101/0700_part_image/dev"


def _dev_file(dev: Path, part: str, *rest: str) -> Path:
    for p in (dev / part / Path(*rest), dev / f"{part}_unpacked" / Path(*rest)):
        if p.is_file():
            return p
    raise FileNotFoundError(f"missing {part}/{'/'.join(rest)} under {dev}")


def _run_elf(so_path: Path, *, cp_ram: dict[int, bytearray] | None = None,
             av_buf: bytearray | None = None, lm_buf: bytearray | None = None) -> tuple[str, dict]:
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]

    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    AV_VA, LM_VA = 0x60000000, 0x70000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    if lm_buf is not None:
        lm_span = (len(lm_buf) + 0xFFF) & ~0xFFF
        mu.mem_map(LM_VA, lm_span)
        mu.mem_write(LM_VA, bytes(lm_buf))
    if av_buf is not None:
        mu.mem_map(AV_VA, 0x80000)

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
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            if (info & 0xFFFFFFFF) == 1027:
                val = SOB + add
            else:
                name = cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * (info >> 32))[0])
                val = stubs[name]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]

    def cp_read(addr, n):
        out = bytearray()
        for k in range(n):
            p = (addr + k) & ~0xFFF
            out.append(cp_ram[p][(addr + k) & 0xFFF] if p in cp_ram else 0)
        return bytes(out)

    def cp_write(addr, data):
        for k, b in enumerate(data):
            p = (addr + k) & ~0xFFF
            if p not in cp_ram:
                cp_ram[p] = bytearray(4096)
            cp_ram[p][(addr + k) & 0xFFF] = b

    st = {"out": bytearray(), "alloc": 0, "dma_writes": 0, "fds": {}, "open_fds": set(), "av_map": None}
    X = lambda n: getattr(A64, f"UC_ARM64_REG_X{n}")

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            st["alloc"] -= 1
            uc.reg_write(X(0), 0)
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            if d == 0:
                assert dst == PHYS and n % 64 == 0
                uc.mem_write(BUF, cp_read(src, n))
            elif d == 1:
                assert src == PHYS and 0 < n <= 4096 and n % 64 == 0 and (dst & 63) == 0
                cp_write(dst, bytes(uc.mem_read(BUF, n)))
                st["dma_writes"] += 1
            else:
                raise AssertionError(f"bad DMA dir {d}")
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:  # openat
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            if path == "/dev/mem":
                r = 4
            elif path.endswith("readcheck_result.txt"):
                r = 3
            elif path == "/proc/self/maps":
                lm_end = LM_VA + ((len(lm_buf) + 0xFFF) & ~0xFFF) if lm_buf is not None else LM_VA + 0x400000
                maps_txt = f"{LM_VA:x}-{lm_end:x} r-xp 00000000 00:00 0 /lib/libmpr.so\n".encode()
                st["fds"][6] = [maps_txt, 0]
                r = 6
            elif path == "/proc/self/mem":
                r = 7
            elif path.startswith("/proc/"):
                st["fds"][5] = [b"im.elf\x00", 0]
                r = 5
            else:
                r = -2
            if r >= 0:
                st["open_fds"].add(r)
        elif nr == 63:  # read
            if a0 in st["fds"]:
                buf, pos = st["fds"][a0]
                chunk = buf[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:  # write
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:  # pread64
            assert a0 == 4 and a3 >= AVCAM_PHYS
            off_av = a3 - AVCAM_PHYS
            if st["av_map"] is not None:
                m_off, m_len = st["av_map"]
                av_buf[m_off:m_off + m_len] = bytes(uc.mem_read(AV_VA, m_len))
            uc.mem_write(a1, bytes(av_buf[off_av:off_av + a2]))
            r = a2
        elif nr == 68:  # pwrite64
            assert a0 == 7 and lm_buf is not None
            data = bytes(uc.mem_read(a1, a2))
            uc.mem_write(a3, data)
            lm_off = a3 - LM_VA
            lm_buf[lm_off:lm_off + a2] = data
            r = a2
        elif nr == 57:  # close
            st["fds"].pop(a0, None)
            st["open_fds"].discard(a0)
            r = 0
        elif nr == 222:  # mmap
            assert a4 == 4
            if a5 == PHYS:
                r = BUF
            elif a5 >= AVCAM_PHYS and av_buf is not None:
                off_av = a5 - AVCAM_PHYS
                st["av_map"] = (off_av, a1)
                uc.mem_write(AV_VA, bytes(av_buf[off_av:off_av + a1]))
                r = AV_VA
            else:
                r = -1
        elif nr == 215:  # munmap
            if st["av_map"] is not None and a0 == AV_VA:
                m_off, m_len = st["av_map"]
                av_buf[m_off:m_off + m_len] = bytes(uc.mem_read(AV_VA, m_len))
                st["av_map"] = None
            r = 0
        elif nr in (61, 78, 160, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0, f"dmm_alloc leak: {st['alloc']}"
    assert not st["open_fds"], f"fd leak: {st['open_fds']}"
    assert st["av_map"] is None, "av_map leak"
    return st["out"].decode("utf8", "replace"), st


class TestOg30pHq100pFx2(unittest.TestCase):
    def test_pins_elf_size_and_no_nvram(self):
        seen_so = set()
        for step in NEW_STEPS:
            self.assertIn(step, F.PINS)
            self.assertIn(step, F.LEVELS)
            fn, sha = F.PINS[step]
            so = F.S3 / fn
            self.assertTrue(so.is_file(), f"missing {so}")
            low = fn.lower()
            self.assertNotIn(low, seen_so)
            seen_so.add(low)
            raw = so.read_bytes()
            self.assertLessEqual(len(raw), MAX_LIB_BYTES, f"{fn} exceeds {MAX_LIB_BYTES}")
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha, f"hash mismatch for {fn}")
            self.assertEqual(raw[:4], b"\x7fELF")
            self.assertEqual(struct.unpack_from("<HH", raw, 16), (3, 183))  # ET_DYN, EM_AARCH64

        for design in NEW_DESIGNS:
            txt = (DESIGNS / f"{design}.json").read_text(encoding="utf8")
            self.assertNotIn("BKID", txt)
            self.assertNotIn("0x00030072", txt)
            self.assertNotIn("Backup.bin", txt)

    def test_collision_audit_across_fork_branches(self):
        # Pre-existing C5/CP5 = 4305 on origin/main is left untouched; verify ZERO collisions involving Wave 2.3 steps.
        self.assertEqual(F.LEVELS["C5"], 4305)
        self.assertEqual(F.LEVELS["CP5"], 4305)
        new_set = set(NEW_STEPS)
        other_levels = {k: v for k, v in F.LEVELS.items() if k not in new_set}
        other_sos = {v[0].lower(): k for k, v in F.PINS.items() if k not in new_set}
        new_sos = {F.PINS[k][0].lower() for k in NEW_STEPS}
        new_designs = {d.lower() for d in NEW_DESIGNS}

        for step in NEW_STEPS:
            lvl = F.LEVELS[step]
            so_low = F.PINS[step][0].lower()
            lvl_hits = [k for k, v in other_levels.items() if v == lvl]
            self.assertEqual(lvl_hits, [], f"level collision for {step} ({lvl}): {lvl_hits}")
            self.assertNotIn(so_low, other_sos, f".so collision for {step}: {so_low}")
        self.assertEqual(len({F.LEVELS[k] for k in NEW_STEPS}), len(NEW_STEPS))
        self.assertEqual(len({v[0].lower() for v in F.PINS.values()}), len(F.PINS))

        refs = subprocess.check_output(["git", "-C", str(ROOT), "for-each-ref", "--format=%(refname:short)"], text=True).splitlines()
        base_ref = next((r for r in ("origin/main", "upstream/main", "main") if r in refs), None)
        fork_refs = [r for r in refs if r.startswith("fork/") and not r.endswith("/feat/og30p-hq100p-fx2")]
        check_refs = ([base_ref] if base_ref else []) + fork_refs
        for ref in check_refs:
            src = subprocess.check_output(
                ["git", "-C", str(ROOT), "show", f"{ref}:windows/tools/camera_tests/CT6_memory_read_check/fx2_run.py"],
                text=True,
            )
            branch_sos = {m.group(0).lower() for m in re.finditer(r"libJit_fx2_[A-Za-z0-9_]+\.so", src)}
            branch_keys = {m.group(1).lower() for m in re.finditer(r'"([A-Za-z0-9_]+)"\s*:\s*\("libJit_fx2_', src)}
            for step in NEW_STEPS:
                self.assertNotIn(F.PINS[step][0].lower(), branch_sos, f"{step} .so collides with {ref}")
                self.assertNotIn(step.lower(), branch_keys, f"{step} key collides with {ref}")
            m_bases = re.search(r"PREFIX_BASES\s*=\s*\{([^}]+)\}", src) or re.search(r"LEVELS\.update\(\{k:\s*\{([^}]+)\}", src)
            if m_bases:
                bases = {int(v) for v in re.findall(r":\s*(\d+)", m_bases.group(1))}
                self.assertEqual(bases & NEW_PREFIX_BASES, set(), f"PREFIX_BASES collision with {ref}: {bases & NEW_PREFIX_BASES}")

            if base_ref and ref != base_ref:
                files = subprocess.check_output(["git", "-C", str(ROOT), "diff", "--name-only", f"{base_ref}..{ref}"], text=True).splitlines()
                for f in files:
                    bn = Path(f).name.lower()
                    self.assertNotIn(bn, new_sos, f".so collision with {ref}: {bn}")
                    if "/designs/" in f and bn.endswith(".json"):
                        self.assertNotIn(bn[:-5], new_designs, f"design collision with {ref}: {bn}")

    def test_unicorn_sensor_and_cp_libraries(self):
        sys.path.insert(0, str(ROOT / "windows/tools/modding/fx2"))
        import build_og30p_hq100p_fx2 as B  # noqa: E402
        dev = _find_fw_dev()
        cp = _dev_file(dev, "nflasha8", "cpapp-b.bin").read_bytes()
        ids = struct.unpack_from(f"<{MODE_COUNT}I", cp, IDS_VA - CP_BASE)
        idx_880 = ids.index(0x880)
        idx_ae0 = ids.index(0xAE0)
        rec880_ntsc_stock = B._emulate_record(cp, 0x880, [], pal=False)[0]
        rec880_pal_stock = B._emulate_record(cp, 0x880, [], pal=True)[0]
        rec_ae0_pal_stock = B._emulate_ae0_pal_record(cp)[0]

        def make_cp_ram(pal_880: bool = False):
            ram: dict[int, bytearray] = {}
            for off in range(0, len(cp), 4096):
                ram[CP_BASE + off] = bytearray(cp[off:off + 4096].ljust(4096, b"\0"))
            ctrl, obj = 0x1500000, 0x1500800
            for addr, val in ((IMAGER, ctrl), (ctrl + CTRL_DRVPARAM, obj)):
                p = addr & ~0xFFF
                ram.setdefault(p, bytearray(4096))
                struct.pack_into("<I", ram[p], addr & 0xFFF, val)
            p_obj = obj & ~0xFFF
            ram.setdefault(p_obj, bytearray(4096))
            struct.pack_into("<6I", ram[p_obj], obj & 0xFFF, VTABLE_VA, MODE_COUNT, IDS_VA, 0, RECS_VA, 0xE9452C)
            rec_880 = rec880_pal_stock if pal_880 else rec880_ntsc_stock
            for mode_idx, full_rec in ((idx_880, rec_880), (idx_ae0, rec_ae0_pal_stock)):
                rec_addr = RECS_VA + mode_idx * REC_LEN
                for o, b in enumerate(full_rec):
                    a = rec_addr + o
                    ram.setdefault(a & ~0xFFF, bytearray(4096))[a & 0xFFF] = b
            return ram

        for s5, s6 in (("NT5", "NT6"), ("NH5", "NH6"), ("NK5", "NK6"), ("NA5", "NA6"), ("NB5", "NB6"), ("NC5", "NC6"), ("HQ5", "HQ6")):
            ram = make_cp_ram(pal_880=False)
            out, st = _run_elf(F.S3 / F.PINS[s5][0], cp_ram=ram)
            self.assertIn("DONE:", out, f"{s5} failed: {out}")
            if s5 in ("NH5", "NK5", "NA5", "NB5", "NC5"):
                self.assertIn("all 15 sites hold the target bytes", out)
            self.assertGreater(st["dma_writes"], 0)
            out2, st2 = _run_elf(F.S3 / F.PINS[s5][0], cp_ram=ram)
            self.assertIn("NOTHING TO DO:", out2)
            self.assertEqual(st2["dma_writes"], 0)
            out3, _ = _run_elf(F.S3 / F.PINS[s6][0], cp_ram=ram)
            self.assertIn("DONE:", out3)
            if s5 in ("NT5", "NH5", "NK5", "NA5", "NB5", "NC5"):
                rec_addr = RECS_VA + idx_880 * REC_LEN
                got_rec = bytes(ram[(rec_addr + o) & ~0xFFF][(rec_addr + o) & 0xFFF] for o in range(REC_LEN))
                self.assertEqual(got_rec, rec880_ntsc_stock, f"{s6} did not restore full 368-byte 60 Hz stock record")
                row_va = 0xE94CB0 + 9 * 24
                got_row = bytes(ram[(row_va + o) & ~0xFFF][(row_va + o) & 0xFFF] for o in range(24))
                self.assertEqual(got_row, struct.pack("<6I", 500, 2400, 0x10201, 500, 2400, 0x10201), f"{s6} did not restore 0x880 timing row")
            d = json.loads((DESIGNS / f"{STEP_TO_DESIGN[s5]}.json").read_text(encoding="utf8"))
            a0 = int(d["patches"][0]["addr"], 16)
            ram[a0 & ~0xFFF][a0 & 0xFFF] ^= 0xFF
            out4, st4 = _run_elf(F.S3 / F.PINS[s5][0], cp_ram=ram)
            self.assertIn("!!", out4)
            self.assertEqual(st4["dma_writes"], 0)

        for step_key in ("NT5", "NT6", "NH5", "NH6", "NK5", "NK6", "NA5", "NA6", "NB5", "NB6", "NC5", "NC6"):
            ram_pal = make_cp_ram(pal_880=True)
            out_r, st_r = _run_elf(F.S3 / F.PINS[step_key][0], cp_ram=ram_pal)
            self.assertIn("!!", out_r, f"{step_key} should refuse on 50 Hz PAL record: {out_r}")
            self.assertEqual(st_r["dma_writes"], 0)

        ram_ntsc = make_cp_ram(pal_880=False)
        out_p5, st_p5 = _run_elf(F.S3 / F.PINS["P5"][0], cp_ram=ram_ntsc)
        self.assertIn("!!", out_p5, f"PAL P5 should refuse on 60 Hz NTSC record: {out_p5}")
        self.assertEqual(st_p5["dma_writes"], 0)

        for s16, s17 in (("NA16", "NA17"), ("NB16", "NB17"), ("NC16", "NC17")):
            d = json.loads((DESIGNS / f"{STEP_TO_DESIGN[s16]}.json").read_text(encoding="utf8"))
            ram = make_cp_ram()
            for s in d["sites"]:
                a, b = int(s["ram_address"], 16), bytes.fromhex(s["old"])
                for k, val in enumerate(b):
                    ram.setdefault((a + k) & ~0xFFF, bytearray(4096))[(a + k) & 0xFFF] = val
            for g in d["guards"]:
                a, b = int(g["ram_address"], 16), bytes.fromhex(g["bytes"])
                for k, val in enumerate(b):
                    ram.setdefault((a + k) & ~0xFFF, bytearray(4096))[(a + k) & 0xFFF] = val
            out, _ = _run_elf(F.S3 / F.PINS[s16][0], cp_ram=ram)
            self.assertIn("DONE:", out, f"{s16} failed: {out}")
            out2, st2 = _run_elf(F.S3 / F.PINS[s16][0], cp_ram=ram)
            self.assertIn("NOTHING TO DO:", out2)
            self.assertEqual(st2["dma_writes"], 0)
            out3, _ = _run_elf(F.S3 / F.PINS[s17][0], cp_ram=ram)
            self.assertIn("DONE:", out3)
            ga = int(d["guards"][0]["ram_address"], 16)
            ram[ga & ~0xFFF][ga & 0xFFF] ^= 1
            out4, st4 = _run_elf(F.S3 / F.PINS[s16][0], cp_ram=ram)
            self.assertIn("!!", out4)
            self.assertEqual(st4["dma_writes"], 0)

    def test_unicorn_mp_libraries(self):
        dev = _find_fw_dev()
        av_orig = _dev_file(dev, "nflasha3", "av-cam.bin").read_bytes()
        lm_orig = _dev_file(dev, "nflasha15", "lib", "libmpr.so").read_bytes()
        for s19, s20 in (("NT19", "NT20"), ("NA19", "NA20"), ("NB19", "NB20"), ("NC19", "NC20"), ("HQ19", "HQ20")):
            av = bytearray(av_orig)
            lm = bytearray(lm_orig)
            out, _ = _run_elf(F.S3 / F.PINS[s19][0], av_buf=av, lm_buf=lm)
            self.assertIn("DONE:", out, f"{s19} failed: {out}")
            out2, _ = _run_elf(F.S3 / F.PINS[s19][0], av_buf=av, lm_buf=lm)
            self.assertIn("NOTHING TO DO:", out2, f"{s19} idempotency failed")
            out3, _ = _run_elf(F.S3 / F.PINS[s20][0], av_buf=av, lm_buf=lm)
            self.assertIn("DONE:", out3, f"{s20} putback failed")
            self.assertEqual(bytes(av), av_orig, f"{s19}/{s20} av-cam not restored")
            self.assertEqual(bytes(lm), lm_orig, f"{s19}/{s20} libmpr not restored")

    def test_unicorn_thumb2_ae0c8pal_calculator(self):
        sys.path.insert(0, str(ROOT / "windows/tools/modding/fx2"))
        import build_og30p_hq100p_fx2 as B  # noqa: E402
        dev = _find_fw_dev()
        cp = _dev_file(dev, "nflasha8", "cpapp-b.bin").read_bytes()
        r_stock, r_new, offs = B._emulate_ae0_pal_record(cp)
        self.assertEqual(len(offs), 64)
        self.assertNotEqual(r_stock, r_new)

    def test_og30p_60hz_ntsc_0x880_record(self):
        expected_ntsc = {
            0xBC: (0xEF, 0xDD), 0xBD: (0x81, 0x1A),
            0xE8: (0x60, 0xE4), 0xE9: (0x0A, 0xDC), 0xEA: (0x6B, 0x7E),
            0xF4: (0x67, 0x7A), 0xF8: (0x67, 0x7A),
            0x154: (0x10, 0x49), 0x155: (0x33, 0xA2),
            0x160: (0x90, 0xAD), 0x164: (0x90, 0xAD),
        }
        expected_retimed_h488 = {
            0xBC: (0xEF, 0xFD), 0xBD: (0x81, 0xFA),
            0xE8: (0x60, 0xC5), 0xE9: (0x0A, 0xC4), 0xEA: (0x6B, 0x7B),
            0xF4: (0x67, 0xAF), 0xF8: (0x67, 0xAF),
            0x154: (0x10, 0xD7), 0x155: (0x33, 0x91),
            0x160: (0x90, 0xA8), 0x164: (0x90, 0xA8),
        }
        cases = (
            ("ogh2560880n_fx2_v1", 31, expected_ntsc),
            ("ogh2560880h488_fx2_v1", 54, expected_retimed_h488),
            ("og4992n880_fx2_v1", 54, expected_retimed_h488),
            ("og5248n880_fx2_v1", 54, expected_retimed_h488),
            ("og5376x3520n880_fx2_v1", 54, expected_retimed_h488),
        )
        for name, want_len, want_bytes in cases:
            htxt = (CT6 / "helper" / f"expected_sites_{name}.h").read_text(encoding="utf8")
            roffs = [int(x, 16) for x in re.search(r"rec_offs\[\d+\]\s*=\s*\{([^}]+)\}", htxt).group(1).split(",")]
            rstock = [int(x, 16) for x in re.search(r"rec_stock\[\d+\]\s*=\s*\{([^}]+)\}", htxt).group(1).split(",")]
            rnew = [int(x, 16) for x in re.search(r"rec_new\[\d+\]\s*=\s*\{([^}]+)\}", htxt).group(1).split(",")]
            self.assertEqual(len(roffs), want_len, name)
            by_off = {o: (s, n) for o, s, n in zip(roffs, rstock, rnew)}
            self.assertNotEqual((by_off[0xBC][0], by_off[0xBD][0]), (0xC8, 0x80))
            for off, want in want_bytes.items():
                self.assertEqual(by_off[off], want, f"{name} offset {off:#x}")

    def test_og30p_retimed_rows_are_exact_2997(self):
        from fractions import Fraction
        for name in (
            "ogh2560880h488_fx2_v1",
            "ogh2560880h480_fx2_v1",
            "og4992n880_fx2_v1",
            "og5248n880_fx2_v1",
            "og5376x3520n880_fx2_v1",
        ):
            d = json.loads((DESIGNS / f"{name}.json").read_text(encoding="utf8"))
            row = bytes.fromhex(next(p["new"] for p in d["patches"] if p["kind"] == "T"))
            self.assertEqual(row[:12], row[12:], name)
            hmax, vmax, one, den, num, zero = struct.unpack("<IIBBBB", row[:12])
            self.assertEqual((one, zero), (1, 0), name)
            self.assertEqual(Fraction(36_000_000) / ((hmax + Fraction(num, den)) * vmax), Fraction(30000, 1001), name)

    def test_fx2_apply_30p_closing_and_wiring(self):
        import contextlib
        import io
        from unittest import mock
        import fx2_apply  # noqa: E402

        self.assertEqual(fx2_apply.STEPS["og30p2560"], ("L13", "NH5", "L16", "NT19", "S16"))
        self.assertEqual(fx2_apply.STEPS["putback-30p2560"], ("S17", "NT20", "L17", "NH6", "L14"))
        self.assertEqual(fx2_apply.STEPS["og30p2560-h488"], fx2_apply.STEPS["og30p2560"])
        self.assertEqual(fx2_apply.STEPS["putback-og30p2560-h488"], fx2_apply.STEPS["putback-30p2560"])
        self.assertEqual(fx2_apply.STEPS["og30p2560-h480"], ("L13", "NK5", "L16", "NT19", "S16"))
        self.assertIn("NT5", fx2_apply.fx2_run.PINS)
        self.assertIn("NT6", fx2_apply.fx2_run.PINS)

        for form in ("og30p2560", "og30p2560-h488", "og30p2560-h480", "og30p4992", "og30p5248", "og30p5376"):
            buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["fx2_apply.py", form]),
                mock.patch.object(fx2_apply, "last_family", return_value=None),
                mock.patch.object(fx2_apply, "one_session_apply", return_value=None),
                mock.patch("builtins.input", side_effect=["1.01", "YES"]),
                contextlib.redirect_stdout(buf),
            ):
                fx2_apply.main()
            out = buf.getvalue()
            self.assertIn("30p (29.97p)", out, form)
            self.assertIn("XAVC S 4K", out, form)
            self.assertNotIn("24p (23.98p)", out, form)
            self.assertEqual(fx2_apply.MOVIE, "MOVIE (the Still/Movie switch on MOVIE; File Format XAVC S 4K, 30p (29.97p))")

    def test_cli_selftest_desktop_and_launchers(self):
        for args in (
            ["og30p2560", "--selftest"],
            ["putback-30p2560", "--selftest"],
            ["og30p2560-h488", "--ntsc", "--selftest"],
            ["putback-og30p2560-h488", "--ntsc", "--selftest"],
            ["og30p2560-h480", "--ntsc", "--selftest"],
            ["putback-og30p2560-h480", "--ntsc", "--selftest"],
            ["og30p4992", "--selftest"],
            ["putback-30p4992", "--selftest"],
            ["og30p5248", "--selftest"],
            ["putback-30p5248", "--selftest"],
            ["og30p5376", "--selftest"],
            ["putback-30p5376", "--selftest"],
            ["hq100p", "--selftest"],
            ["hq100p", "--hq100p-preset", "10bit", "--selftest"],
            ["putback-hq100p", "--selftest"],
        ):
            r = subprocess.run([sys.executable, str(CT6 / "fx2_apply.py"), *args], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"failed {args}: {r.stdout}\n{r.stderr}")

        for args in (
            ["og30p2560-h488", "--pal", "--selftest"],
            ["putback-og30p2560-h488", "--pal", "--selftest"],
            ["og30p2560-h480", "--pal", "--selftest"],
            ["putback-og30p2560-h480", "--pal", "--selftest"],
        ):
            r = subprocess.run([sys.executable, str(CT6 / "fx2_apply.py"), *args], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, f"--pal should reject {args}")
            self.assertIn("NTSC 29.97p only", r.stdout + r.stderr)

        ko = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = [tuple(a["args"]) for a in ko["actions"]]
        for want in (
            ("og30p2560",), ("og30p4992",), ("og30p5248",), ("og30p5376",),
            ("putback-30p2560",), ("putback-30p4992",), ("putback-30p5248",), ("putback-30p5376",),
            ("hq100p",), ("putback-hq100p",),
        ):
            self.assertIn(want, action_args)

        for name in (
            "open_gate_ntsc30p_4k", "open_gate_ntsc30p_4992", "open_gate_ntsc30p_5248", "open_gate_ntsc30p_5376",
            "open_gate_putback_ntsc30p_4k", "open_gate_putback_ntsc30p_4992", "open_gate_putback_ntsc30p_5248", "open_gate_putback_ntsc30p_5376",
            "hq100p_apply", "hq100p_putback",
        ):
            self.assertTrue((ROOT / "windows" / f"{name}.cmd").is_file())
            self.assertTrue((ROOT / "macos" / f"{name}.command").is_file())
            self.assertTrue((ROOT / "linux" / f"{name}.sh").is_file())
