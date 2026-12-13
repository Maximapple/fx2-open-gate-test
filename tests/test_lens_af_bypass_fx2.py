"""Offline AArch64 + Thumb-2 Unicorn emulation and consistency tests for lens_af_bypass_fx2_v1 (LA16/LA17).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_FX2 = CT6 / "helper_fx2"
DESIGN = ROOT / "windows/tools/modding/designs/lens_af_bypass_fx2_v1.json"
WORDS_H = CT6 / "helper/expected_words_lens_af_bypass_fx2_v1.h"

sys.path.insert(0, str(CT6))
import fx2_apply  # noqa: E402
import fx2_run  # noqa: E402

from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB
from unicorn import arm64_const as A64
from unicorn import arm_const as A32

CP_BASE = 0x108000
MAX_LIB_BYTES = 65520
CPAPP_SHA256 = "eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29"


def _find_cpapp() -> Path:
    cands = []
    if os.environ.get("FX2_CPAPP_B"):
        cands.append(Path(os.environ["FX2_CPAPP_B"]))
    if os.environ.get("FX2_FW"):
        fw = Path(os.environ["FX2_FW"])
        cands.extend([fw / "nflasha8_unpacked/cpapp-b.bin", fw / "nflasha8/cpapp-b.bin", fw / "cpapp-b.bin"])
    cands.extend([
        ROOT / "work/extracted/fx2_101/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin",
        ROOT / "windows/work/extracted/fx2_101/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin",
    ])
    for p in cands:
        if p.is_file():
            return p
    raise AssertionError("Set FX2_CPAPP_B or FX2_FW to FX2 1.01 firmware directory")


def _elf_needed(so_path: Path) -> list[str]:
    elf = so_path.read_bytes()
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
    return [cstr(va2off(tags[5]) + n) for n in needed]


def _run_cp_elf(so_path: Path, ram: bytearray, fail_write_nth: int | None = None) -> tuple[str, list[tuple[int, int, int, int]]]:
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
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
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    assert [cstr(va2off(tags[5]) + n) for n in needed] == ["libsencore.so"]
    name = lambda i: cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            val = SOB + add if info & 0xFFFFFFFF == 1027 else stubs[name(info >> 32)]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]

    st = {"out": bytearray(), "dma": [], "writes": 0, "alloc": 0}
    X = lambda n: getattr(A64, f"UC_ARM64_REG_X{n}")

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X(0)) == 0x42
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            st["dma"].append((d, src, dst, n))
            if d == 0:
                assert dst == PHYS and n in (64, 4096) and src % 64 == 0
                lo = max(src, CP_BASE)
                hi = min(src + n, CP_BASE + len(ram))
                chunk = bytearray(n)
                if hi > lo:
                    chunk[lo - src:hi - src] = ram[lo - CP_BASE:hi - CP_BASE]
                uc.mem_write(BUF, bytes(chunk))
                uc.reg_write(X(0), 0)
            elif d == 1:
                assert src == PHYS and n == 64 and dst % 64 == 0
                st["writes"] += 1
                if fail_write_nth is not None and st["writes"] == fail_write_nth:
                    uc.reg_write(X(0), 1)
                else:
                    ram[dst - CP_BASE:dst - CP_BASE + n] = bytes(mu.mem_read(BUF, n))
                    uc.reg_write(X(0), 0)
            else:
                raise AssertionError(f"bad dma dir {d}")

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            r = 4 if path == "/dev/mem" else 3 if path.endswith("readcheck_result.txt") else -2
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr in (57, 61, 63, 175, 215):
            r = 0
        elif nr in (48, 83):
            r = -2
        elif nr == 222:
            assert a0 == 0 and a1 <= 0x2000 and a4 == 4 and a5 == PHYS
            r = BUF
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, STUB, STUB + 48)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0x80000)
        mu.reg_write(A64.UC_ARM64_REG_LR, STOP)
        mu.emu_start(fn, STOP, count=20_000_000)
    assert st["alloc"] == 0, "DMM buffer leak"
    return st["out"].decode("utf8", "replace"), st["dma"]


def _thumb_run_erlla_05(ram: bytearray, lens_id: int) -> tuple[int, int, bytes]:
    """Run FX2 Erlla Method 05 setter 0xb37796, getter 0xb377d8, and caller 0x451df4..0x451e06."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    img_base, img_size = 0x100000, 0x1C00000
    obj_base, stack_base, stop = 0x2000000, 0x3000000, 0x4000000
    mu.mem_map(img_base, img_size)
    mu.mem_write(CP_BASE, bytes(ram))
    mu.mem_map(obj_base, 0x1000)
    mu.mem_map(stack_base, 0x4000)

    sentinel = bytes(range(1, 0x41))
    mu.mem_write(obj_base, sentinel)
    mu.mem_write(0x131A597, b"\x00")
    mu.mem_write(0x19C143A, b"\x00")

    # 1. Run setter 0xb37796(lens_id)
    mu.reg_write(A32.UC_ARM_REG_SP, stack_base + 0x1000)
    mu.reg_write(A32.UC_ARM_REG_LR, stop | 1)
    mu.reg_write(A32.UC_ARM_REG_R0, lens_id)
    mu.emu_start(0xB37796 | 1, stop, count=500)
    flag_val = mu.mem_read(0x19C143A, 1)[0]

    # 2. Run getter 0xb377d8()
    mu.reg_write(A32.UC_ARM_REG_SP, stack_base + 0x1000)
    mu.reg_write(A32.UC_ARM_REG_LR, stop | 1)
    mu.reg_write(A32.UC_ARM_REG_R0, 99)
    mu.emu_start(0xB377D8 | 1, stop, count=50)
    getter_val = mu.reg_read(A32.UC_ARM_REG_R0)

    # 3. Run caller 0x451df8..0x451e06 with r4=obj_base
    mu.reg_write(A32.UC_ARM_REG_SP, stack_base + 0x1000)
    mu.reg_write(A32.UC_ARM_REG_R4, obj_base)
    mu.emu_start(0x451DF8 | 1, 0x451E06, count=500)
    after_obj = bytes(mu.mem_read(obj_base, 0x40))
    return flag_val, getter_val, after_obj


class LensAfBypassFx2Tests(unittest.TestCase):
    def test_pins_levels_and_design_consistency(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        words_text = WORDS_H.read_text(encoding="utf8")
        self.assertEqual(design["design"], "lens_af_bypass_fx2_v1")
        self.assertFalse(design["persistent_writes"])
        self.assertIn("OFFLINE-EMULATED ONLY", design["status"])
        self.assertIn('#define WORDS_DESIGN "lens_af_bypass_fx2_v1"', words_text)
        for s in design["sites"]:
            self.assertIn(s["ram_address"], words_text)
        for step in ("LA16", "LA17"):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            p = HELPER_FX2 / name
            blob = p.read_bytes()
            self.assertLessEqual(len(blob), MAX_LIB_BYTES)
            self.assertEqual(hashlib.sha256(blob).hexdigest(), sha, step)
            self.assertEqual(_elf_needed(p), ["libsencore.so"])
            for marker in (b"/" + b"Users/", b"." + b"paradev", b"camera_" + b"private", b"D08D601" + b"F53D9", b"/" + b"tmp/"):
                self.assertNotIn(marker, blob)
        self.assertEqual(fx2_run.LEVELS["LA16"], 3416)
        self.assertEqual(fx2_run.LEVELS["LA17"], 3417)

    def test_cli_wiring_launchers_and_kit_options(self):
        self.assertEqual(fx2_apply.STEPS["lens-af"], ("LA16",))
        self.assertEqual(fx2_apply.STEPS["lens-af-putback"], ("LA17",))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["lens-af"], True), ("check", "LA16"))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["lens-af-putback"], False), ("LA17",))

        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        self.assertIn(["--lens-af-bypass"], [b["args"] for b in ui["boxes"]])
        for act in (("lens-af",), ("lens-af-putback",)):
            self.assertIn(act, [tuple(a["args"]) for a in ui["actions"]])
        for rel in ("macos/lens_af_apply.command", "macos/lens_af_putback.command", "windows/lens_af_apply.cmd", "windows/lens_af_putback.cmd"):
            p = ROOT / rel
            self.assertTrue(p.is_file(), rel)
            if rel.endswith(".command"):
                self.assertTrue(os.access(p, os.X_OK), rel)

        for cmd in (["lens-af", "--selftest"], ["lens-af-putback", "--selftest"], ["lens-af", "--dry-run"], ["og2560", "--lens-af-bypass", "--dry-run"]):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx2_apply.py"), *cmd],
                               capture_output=True, text=True, check=True)
            self.assertEqual(r.returncode, 0, cmd)

    def test_elf_lifecycle_refusals_and_rollback(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        ram0 = bytearray(_find_cpapp().read_bytes())
        self.assertEqual(hashlib.sha256(ram0).hexdigest(), CPAPP_SHA256)

        la16, la17 = (HELPER_FX2 / fx2_run.PINS[k][0] for k in ("LA16", "LA17"))
        ram = bytearray(ram0)

        out, _ = _run_cp_elf(la16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        for s in design["sites"]:
            fo = int(s["file_off"], 16)
            self.assertEqual(ram[fo:fo + 4], bytes.fromhex(s["new"]))

        out, dma = _run_cp_elf(la16, ram)
        self.assertIn("NOTHING TO DO:", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        ram_pb = bytearray(ram)
        out, _ = _run_cp_elf(la17, ram_pb)
        self.assertIn("DONE: every site holds the target bytes (put back)", out)
        self.assertEqual(ram_pb, ram0)

        bad_guard = bytearray(ram0)
        g0 = int(design["guards"][0]["file_off"], 16)
        bad_guard[g0] ^= 0xFF
        out, dma = _run_cp_elf(la16, bad_guard)
        self.assertIn("nothing is written", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        bad_site = bytearray(ram0)
        s0 = int(design["sites"][0]["file_off"], 16)
        bad_site[s0] ^= 0xFF
        out, dma = _run_cp_elf(la16, bad_site)
        self.assertIn("nothing is written", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        rb = bytearray(ram0)
        out, _ = _run_cp_elf(la16, rb, fail_write_nth=1)
        self.assertIn("NOT DONE:", out)
        self.assertEqual(rb, ram0)

    def test_thumb2_erlla_method05_bypass(self):
        ram0 = bytearray(_find_cpapp().read_bytes())

        # Stock Sony lens (lens_id >> 14 == 2): filter flag 0, getter 0, AF capability bytes preserved
        flag, g, obj = _thumb_run_erlla_05(ram0, 0x8001)
        self.assertEqual((flag, g), (0, 0))
        self.assertEqual(obj, bytes(range(1, 0x41)))

        # Stock third-party lens (lens_id >> 14 == 3): setter sets flag=1, getter returns 1, caller strips AF bits via 0xb377e4
        flag, g, obj = _thumb_run_erlla_05(ram0, 0xC001)
        self.assertEqual((flag, g), (1, 1))
        self.assertEqual(obj[8], 0)
        self.assertEqual(obj[9], 0xA0)
        self.assertEqual(struct.unpack_from("<H", obj, 1)[0], struct.unpack_from("<H", bytes(range(1, 0x41)), 1)[0] & 0x3F3)

        # Patched via LA16 ELF: setter sets flag=1, getter returns 0, caller skips 0xb377e4 and preserves AF capability bytes!
        ram = bytearray(ram0)
        _run_cp_elf(HELPER_FX2 / fx2_run.PINS["LA16"][0], ram)
        flag, g, obj = _thumb_run_erlla_05(ram, 0xC001)
        self.assertEqual((flag, g), (1, 0))
        self.assertEqual(obj, bytes(range(1, 0x41)))

        # Putback via LA17 ELF restores stock filtering
        _run_cp_elf(HELPER_FX2 / fx2_run.PINS["LA17"][0], ram)
        flag, g, obj = _thumb_run_erlla_05(ram, 0xC001)
        self.assertEqual((flag, g), (1, 1))
        self.assertEqual(obj[8], 0)


if __name__ == "__main__":
    unittest.main()
