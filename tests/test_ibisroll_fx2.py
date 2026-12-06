"""Offline tests and Unicorn emulation for ibisroll_fx2_v1 (ILME-FX2 1.01 4-Axis Anamorphic IBIS Roll Lock).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
import unicorn.arm_const as AR
import unicorn.arm64_const as A64

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx2_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import fx2_run  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/ibisroll_fx2_v1.json"
HEADER = CT6 / "helper/expected_words_ibisroll_fx2_v1.h"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None
BASE = 0x108000
XN_LIMIT = 0x00CCD000


def _find_cpapp_b():
    p = os.environ.get("FX2_CPAPP_B")
    if p and Path(p).is_file():
        return Path(p)
    return None


def _parse_header():
    text = HEADER.read_text(encoding="utf8")
    words_block = text.split("ram_words[] = {")[1].split("};")[0]
    words = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*\{([^}]+)\},\s*\{([^}]+)\}", words_block):
        addr = int(m.group(1), 16)
        stock = bytes(int(x, 16) for x in m.group(2).split(","))
        changed = bytes(int(x, 16) for x in m.group(3).split(","))
        words.append((addr, stock, changed))
    guards_block = text.split("ram_guards[] = {")[1].split("};")[0]
    guards = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*\{([^}]+)\}", guards_block):
        addr = int(m.group(1), 16)
        ln = int(m.group(2))
        raw = bytes(int(x, 16) for x in m.group(3).split(","))[:ln]
        guards.append((addr, ln, raw))
    return words, guards


def _load_elf(so_path):
    elf = Path(so_path).read_bytes()
    eh = struct.unpack_from("<16sHHIQQQIHHHHHH", elf, 0)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, eh[5] + i * eh[9]) for i in range(eh[10])]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x40000000, 0x41000000, 0x42000000, 0x480000000, 0x50000000, 0x4F000000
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
    PAGE = 0x1000
    page_perms = {}
    for p in ph:
        if p[0] != 1:
            continue
        p_flags, p_va, p_memsz = p[1], p[3], p[6]
        prot = (UC_PROT_READ if p_flags & 4 else 0) | (UC_PROT_WRITE if p_flags & 2 else 0) | (UC_PROT_EXEC if p_flags & 1 else 0)
        lo = p_va & ~(PAGE - 1)
        hi_p = (p_va + p_memsz + PAGE - 1) & ~(PAGE - 1)
        for pa in range(lo, hi_p, PAGE):
            page_perms[pa] = page_perms.get(pa, 0) | prot
    for pa, prot in page_perms.items():
        mu.mem_protect(SOB + pa, PAGE, prot)
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, STUB, BUF, PHYS, STACK, STOP, init


def _run_elf(so_path, ram, fail_readback_after=None):
    mu, SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_elf(so_path)
    st = {"out": bytearray(), "writes": [], "alloc": 0, "n_writes": 0, "corrupt_next": False, "fds": {}}
    X = lambda n: getattr(A64, f"UC_ARM64_REG_X{n}")

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            if d == 0:
                data = bytearray(ram[src - BASE:src - BASE + n])
                if st["corrupt_next"]:
                    data = bytearray(b ^ 0x55 for b in data)
                    st["corrupt_next"] = False
                uc.mem_write(BUF, bytes(data))
            else:
                new_line = bytes(uc.mem_read(BUF, 64))
                ram[dst - BASE:dst - BASE + 64] = new_line
                st["writes"].append(dst)
                st["n_writes"] += 1
                if fail_readback_after == st["n_writes"]:
                    st["corrupt_next"] = True
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, _a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            if path == "/dev/mem":
                r = 4
            elif path.endswith("readcheck_result.txt"):
                r = 3
            elif path.startswith("/proc/") or path.startswith("/sys/"):
                r = 5
                st["fds"][5] = [b"", 0]
            else:
                r = -2
        elif nr == 63:
            r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 57:
            r = 0
        elif nr == 222:
            assert a4 == 4 and a5 == PHYS
            r = BUF
        elif nr in (61, 78, 160, 215, 172, 173, 174, 175, 176, 177):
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
    assert st["alloc"] == 0
    return st["out"].decode(), st


class IbisRollFX2Tests(unittest.TestCase):
    def test_libraries_are_present_pinned_and_valid_aarch64_elfs(self):
        for step in ("i16", "i17"):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            so_path = fx2_run.S3 / name
            self.assertEqual(c.sha256(so_path.read_bytes()), sha, step)
            elf = ELFFile(so_path.open("rb"))
            self.assertEqual(elf["e_machine"], "EM_AARCH64")
            self.assertEqual(elf["e_type"], "ET_DYN")
            dyn = elf.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            self.assertEqual(needed, ["libsencore.so"])

    def test_level_letters_and_numbers_do_not_collide(self):
        levels = fx2_run.LEVELS
        self.assertEqual(levels["i16"], 5516)
        self.assertEqual(levels["i17"], 5517)
        for step in ("i16", "i17"):
            self.assertNotIn(levels[step], [v for k, v in levels.items() if k != step])
        other_letters = {k[0] for k in fx2_run.WRITE_STEPS if k not in ("i16", "i17")}
        self.assertNotIn("i", other_letters)

    def test_design_and_header_match(self):
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(d["design"], "ibisroll_fx2_v1")
        self.assertEqual(d["build"], "fx2_101")
        self.assertEqual(len(d["sites"]), 3)
        self.assertEqual(len(d["guards"]), 5)
        words, guards = _parse_header()
        self.assertEqual(len(words), 3)
        self.assertEqual(len(guards), 5)
        for s, (wa, stk, chg) in zip(d["sites"], words):
            self.assertEqual(int(s["ram_address"], 16), wa)
            self.assertEqual(s["old"], stk.hex())
            self.assertEqual(s["new"], chg.hex())
            self.assertEqual(wa % 4, 0)
            self.assertLess(wa, XN_LIMIT)

    def test_plans_launchers_and_desktop_options(self):
        self.assertEqual(fx2_apply.STEPS["ibisroll"], ("i16",))
        self.assertEqual(fx2_apply.STEPS["ibisroll-putback"], ("i17",))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["ibisroll"], True), ("check", "i16"))
        for name in ("ibisroll_apply", "ibisroll_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file())
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("ibisroll",), args)
        self.assertIn(("ibisroll-putback",), args)
        boxes = [tuple(b["args"]) for b in d["boxes"]]
        self.assertIn(("--ibisroll",), boxes)

    def test_cli_selftest_and_dry_run(self):
        script = str(CT6 / "fx2_apply.py")
        for args in (["ibisroll"], ["ibisroll-putback"], ["og2560", "--ibisroll"], ["putback-2560", "--ibisroll"]):
            for flag in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", script] + args + [flag],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (args, flag, r.stdout[-400:], r.stderr[-400:]))

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_unicorn_elf_and_thumb2_firmware(self):
        cp_path = _find_cpapp_b()
        if not cp_path:
            self.skipTest("FX2_CPAPP_B not set")
        cp = cp_path.read_bytes()
        self.assertEqual(hashlib.sha256(cp).hexdigest(), json.loads(DESIGN.read_text(encoding="utf8"))["artifact_sha256"])

        # 1. ELF DMA apply / idempotent / putback / guard refusals / rollbacks
        lib16 = str(fx2_run.S3 / fx2_run.WRITE_STEPS["i16"][0])
        lib17 = str(fx2_run.S3 / fx2_run.WRITE_STEPS["i17"][0])
        ram = bytearray(cp)
        o16, s16 = _run_elf(lib16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", o16)
        self.assertEqual(len(s16["writes"]), 3)
        o16_idem, s16_idem = _run_elf(lib16, ram)
        self.assertIn("NOTHING TO DO", o16_idem)
        self.assertEqual(s16_idem["writes"], [])

        applied_snap = bytes(ram)
        words, guards = _parse_header()

        # Guard-flip & site-flip refusals
        for key_lib, base_img in ((lib16, cp), (lib17, applied_snap)):
            for ga, gln, _ in guards:
                bad = bytearray(base_img)
                bad[ga - BASE + gln // 2] ^= 0x01
                snap = bytes(bad)
                o, s = _run_elf(key_lib, bad)
                self.assertEqual(s["writes"], [])
                self.assertEqual(bytes(bad), snap)
                self.assertIn("nothing is written", o)
            for wa, _, _ in words:
                bad = bytearray(base_img)
                bad[wa - BASE] ^= 0xFF
                snap = bytes(bad)
                o, s = _run_elf(key_lib, bad)
                self.assertEqual(s["writes"], [])
                self.assertEqual(bytes(bad), snap)
                self.assertIn("nothing is written", o)

        # Rollback on every write 1..3
        for key_lib, base_img in ((lib16, cp), (lib17, applied_snap)):
            for k in (1, 2, 3):
                bad = bytearray(base_img)
                o, _ = _run_elf(key_lib, bad, fail_readback_after=k)
                self.assertEqual(bytes(bad), base_img)

        # Put back -> bit-exact stock
        o17, s17 = _run_elf(lib17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", o17)
        self.assertEqual(bytes(ram), cp)

        # 2. Thumb-2 execution on real cpapp-b.bin (.text < 0xccd000 RX, .rodata >= 0xccd000 READ ONLY)
        def run_thumb2_probe(fw_bytes):
            uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            fw_start = BASE & ~0xFFF
            fw_end = (BASE + len(fw_bytes) + 0xFFF) & ~0xFFF
            uc.mem_map(fw_start, XN_LIMIT - fw_start, UC_PROT_READ | UC_PROT_EXEC)
            uc.mem_map(XN_LIMIT, fw_end - XN_LIMIT, UC_PROT_READ)
            uc.mem_write(BASE, fw_bytes)
            for baddr, bsz in ((0x018A0000, 0x10000), (0x01960000, 0x10000), (0x019C0000, 0x10000), (0x02000000, 0x10000)):
                uc.mem_map(baddr, bsz, UC_PROT_READ | UC_PROT_WRITE)

            uc.mem_write(0x018AC000, struct.pack("<HHHHHHHH", 0x0011, 0x0022, 0, 0, 0, 0, 0x0044, 0))
            uc.mem_write(0x018ACE60, struct.pack("<I", 0x018AC000))
            RET = 0x00AA3F00
            # Stub external calls inside 0x00b494cc
            trace = {"integrator": False}

            def hc(u, addr, _sz, _):
                if addr in (0x00B56732, 0x00B42EF0):
                    u.reg_write(AR.UC_ARM_REG_R0, 0)
                    u.reg_write(AR.UC_ARM_REG_PC, u.reg_read(AR.UC_ARM_REG_LR))
                elif addr == 0x00B49530:
                    trace["integrator"] = True
                    u.reg_write(AR.UC_ARM_REG_PC, RET | 1)

            uc.hook_add(UC_HOOK_CODE, hc)

            # Seed live Roll values: roll_out = 0x12345678, roll_angle = -450
            uc.mem_write(0x018ACA24, struct.pack("<I", 0x12345678))
            uc.mem_write(0x01968364, struct.pack("<h", -450))
            uc.mem_write(0x02001000, struct.pack("<HH", 0xAAAA, 0xBBBB))

            uc.reg_write(AR.UC_ARM_REG_SP, 0x02008000)
            uc.reg_write(AR.UC_ARM_REG_LR, RET | 1)
            uc.reg_write(AR.UC_ARM_REG_R0, 0x100)
            uc.emu_start(0x00B494CC | 1, RET, count=5000)

            ang_after_filter = struct.unpack("<h", bytes(uc.mem_read(0x01968364, 2)))[0]

            # Reseed to verify getters suppress residual RAM values when applied
            uc.mem_write(0x018ACA24, struct.pack("<I", 0x12345678))
            uc.mem_write(0x01968364, struct.pack("<h", -450))

            uc.reg_write(AR.UC_ARM_REG_SP, 0x02008000)
            uc.reg_write(AR.UC_ARM_REG_LR, RET | 1)
            uc.reg_write(AR.UC_ARM_REG_R0, 0x02001000)
            uc.reg_write(AR.UC_ARM_REG_R1, 0x02001002)
            uc.emu_start(0x00B49D8E | 1, RET, count=500)
            rx, ry = struct.unpack("<HH", bytes(uc.mem_read(0x02001000, 4)))

            uc.reg_write(AR.UC_ARM_REG_SP, 0x02008000)
            uc.reg_write(AR.UC_ARM_REG_LR, RET | 1)
            uc.emu_start(0x00B49D96 | 1, RET, count=500)
            roll_out = uc.reg_read(AR.UC_ARM_REG_R0)

            uc.reg_write(AR.UC_ARM_REG_SP, 0x02008000)
            uc.reg_write(AR.UC_ARM_REG_LR, RET | 1)
            uc.emu_start(0x00B49DA2 | 1, RET, count=500)
            roll_angle = struct.unpack("<h", struct.pack("<H", uc.reg_read(AR.UC_ARM_REG_R0) & 0xFFFF))[0]
            return trace["integrator"], ang_after_filter, (rx, ry), roll_out, roll_angle

        # Stock: integrator runs, roll_angle preserved, get_roll_xy already (0,0), get_roll_out=0x12345678, get_roll_angle=-450
        self.assertEqual(run_thumb2_probe(cp), (True, -450, (0, 0), 0x12345678, -450))
        # Applied (i16): integrator skipped -> reset runs (0x01968364 zeroed!), all getters return 0!
        self.assertEqual(run_thumb2_probe(applied_snap), (False, 0, (0, 0), 0, 0))
        # Restored (i17): back to stock 5-axis behavior!
        self.assertEqual(run_thumb2_probe(bytes(ram)), (True, -450, (0, 0), 0x12345678, -450))


if __name__ == "__main__":
    unittest.main()
