"""Offline Unicorn ARM32 Thumb-2, AArch64 ELF, and lifecycle tests for ILME-FX2 1.01 De-Squeeze AF/Remote/Tracking Fix (DA43..DA45).

Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
"""
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ERR_FETCH_PROT,
    UC_ERR_WRITE_PROT,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import ct1_common as c  # noqa: E402
import fx2_apply  # noqa: E402
import fx2_run  # noqa: E402

DESIGNS = ROOT / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
CP_BASE = 0x108000
CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x02000000


def find_cpapp():
    for var in ("FX2_CPAPP_B", "FX2_CPAPP"):
        env = os.environ.get(var)
        if env and Path(env).is_file():
            return Path(env)
    return None


def parse_elf64(path: Path) -> dict:
    elf = path.read_bytes()
    assert len(elf) <= 65520, f"{path.name}: {len(elf)} > 65520"
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1
    e_type, e_machine = struct.unpack_from("<HH", elf, 0x10)
    assert e_type == 3 and e_machine == 183
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff, pf))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    assert dyn_ph is not None
    va2off = lambda va: next(poff + va - pva for pva, pfsz, _, poff, _ in loads if pva <= va < pva + pfsz)
    cstr = lambda off: elf[off : elf.index(b"\0", off)].decode("ascii")
    dyns = []
    off = dyn_ph[2]
    while off < dyn_ph[2] + dyn_ph[1]:
        t, v = struct.unpack_from("<qQ", elf, off)
        off += 16
        if t == 0:
            break
        dyns.append((t, v))
    dmap = {t: v for t, v in dyns}
    strtab = va2off(dmap[5])
    symtab = va2off(dmap[6])
    assert [cstr(strtab + v) for t, v in dyns if t == 1] == ["libsencore.so"]
    assert cstr(strtab + dmap[14]) == "libJit.so"
    assert dmap.get(27, 0) == 8
    _, nchain = struct.unpack_from("<II", elf, va2off(dmap[4]))
    syms, undef = {}, set()
    for si in range(nchain):
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", elf, symtab + si * 24)
        nm = cstr(strtab + st_name) if st_name else ""
        syms[si] = nm
        if si > 0 and st_shndx == 0:
            undef.add(nm)
    assert undef == {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}, undef
    relas = []
    for bt, st in ((7, 8), (23, 2)):
        if bt in dmap:
            ro = va2off(dmap[bt])
            for j in range(0, dmap[st], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, ro + j)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "init_array_va": dmap[25], "syms": syms, "relas": relas}


def run_elf_on_ram(elf_info: dict, ram: bytearray, fail_on_write_num=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    SO_BASE, STUB_BASE, DMA_BUF, DMA_PHYS = 0x10000000, 0x20000000, 0x30000000, 0x410000000
    STACK, STOP = 0x40000000, 0x50000000
    for b, sz in ((SO_BASE, 0x100000), (STUB_BASE, 0x1000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(b, sz)
    mu.mem_map(DMA_BUF, 0x2000, UC_PROT_READ)
    elf = elf_info["bytes"]
    for pva, pfsz, _, poff, _ in elf_info["loads"]:
        mu.mem_write(SO_BASE + pva, elf[poff : poff + pfsz])
    stubs = {"_Z9dmm_allocjPj": STUB_BASE, "_Z8dmm_freej": STUB_BASE + 16, "sen_dma_transfer": STUB_BASE + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for r_off, r_type, r_sym, r_add in elf_info["relas"]:
        if r_type == 1027:
            val = SO_BASE + r_add
        elif r_type in (1025, 1026):
            val = stubs[elf_info["syms"][r_sym]] + r_add
        else:
            raise AssertionError(f"unsupported reloc {r_type}")
        mu.mem_write(SO_BASE + r_off, struct.pack("<Q", val))

    st = {"dma_reads": [], "dma_writes": [], "alloc": 0, "files": {}, "mmap_rw": 0, "mmap_ro": 0, "dma_prot": UC_PROT_READ}
    xs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5]

    def ret(v):
        mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
        mu.reg_write(UC_ARM64_REG_PC, mu.reg_read(UC_ARM64_REG_LR))

    def on_alloc(*_):
        mu.mem_write(mu.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 1))
        st["alloc"] += 1
        ret(DMA_PHYS)

    def on_free(*_):
        st["alloc"] -= 1
        ret(0)

    def on_dma(*_):
        d, src, dst, n = (mu.reg_read(r) for r in xs[:4])
        if d == 0:
            assert dst == DMA_PHYS and src % 64 == 0 and n % 64 == 0 and n <= 4096
            st["dma_reads"].append((src, n))
            mu.mem_protect(DMA_BUF, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
            mu.mem_write(DMA_BUF, bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n]))
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            ret(0)
        elif d == 1:
            assert src == DMA_PHYS and dst % 64 == 0 and n == 64
            st["dma_writes"].append(dst)
            if fail_on_write_num and len(st["dma_writes"]) == fail_on_write_num:
                ret(1)
                return
            ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = mu.mem_read(DMA_BUF, n)
            ret(0)
        else:
            raise AssertionError(f"invalid dma dir {d}")

    mu.hook_add(UC_HOOK_CODE, on_alloc, begin=stubs["_Z9dmm_allocjPj"], end=stubs["_Z9dmm_allocjPj"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_free, begin=stubs["_Z8dmm_freej"], end=stubs["_Z8dmm_freej"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_dma, begin=stubs["sen_dma_transfer"], end=stubs["sen_dma_transfer"] + 3)

    def on_svc(*_):
        nr = mu.reg_read(UC_ARM64_REG_X8)
        a = [mu.reg_read(r) for r in xs]
        r = 0
        if nr == 56:
            p = bytearray()
            while (b := mu.mem_read(a[1] + len(p), 1)[0]) != 0:
                p.append(b)
            path = p.decode("utf8", "replace")
            if path == "/tmp_wbshd/readcheck_result.txt":
                st["files"][10] = bytearray()
                r = 10
            elif path == "/dev/mem":
                r = 11
            else:
                r = -2
        elif nr == 64:
            if a[0] == 10:
                st["files"][10] += mu.mem_read(a[1], a[2])
                r = a[2]
            else:
                r = -9
        elif nr == 63:
            r = 0
        elif nr == 222:
            assert a[4] == 11 and a[5] == (DMA_PHYS & ~0xFFF)
            if a[2] & 2:
                st["mmap_rw"] += 1
                st["dma_prot"] = UC_PROT_READ | UC_PROT_WRITE
            else:
                st["mmap_ro"] += 1
                st["dma_prot"] = UC_PROT_READ
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            r = DMA_BUF
        elif nr not in (57, 61, 175, 215):
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(UC_ARM64_REG_X0, r)

    mu.hook_add(UC_HOOK_INTR, on_svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(UC_ARM64_REG_LR, STOP)
    ctor = struct.unpack("<Q", mu.mem_read(SO_BASE + elf_info["init_array_va"], 8))[0]
    mu.emu_start(ctor, STOP, count=50_000_000)
    assert st["alloc"] == 0, "DMA buffer leaked"
    return st["files"][10].decode("utf8"), st


def make_ram_from_design(cpapp=None) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    if cpapp is not None:
        img = cpapp.read_bytes()
        ram[CP_BASE - CP_RAM_BASE : CP_BASE - CP_RAM_BASE + len(img)] = img
    else:
        d = json.loads((DESIGNS / "desqueeze_af_fx2_v1.json").read_text(encoding="utf8"))
        for s in d["sites"]:
            a = int(s["ram_address"], 16)
            ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
        for g in d["guards"]:
            a = int(g["ram_address"], 16)
            b = bytes.fromhex(g["bytes"])
            ram[a - CP_RAM_BASE : a - CP_RAM_BASE + len(b)] = b
    return ram


def apply_design_to_ram(ram: bytearray, design_name: str):
    d = json.loads((DESIGNS / f"{design_name}.json").read_text(encoding="utf8"))
    for s in d["sites"]:
        a = int(s["ram_address"], 16)
        ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])


def make_thumb_uc(ram: bytearray):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Enable VFP/NEON (CP10/CP11 full access + FPEXC.EN) before Thumb-2 floating point tests
    mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
    mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
    mu.mem_map(0x00100000, 0x00CCD000 - 0x00100000, UC_PROT_ALL)
    mu.mem_map(0x00CCD000, 0x02100000 - 0x00CCD000, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_write(0x00100000, bytes(ram[:0x02000000]))
    STACK, STOP = 0x20000000, 0x22000000
    mu.mem_map(STACK, 0x20000)
    mu.mem_map(STOP, 0x1000)
    mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
    mu.reg_write(UC_ARM_REG_LR, STOP | 1)
    return mu, STACK, STOP


class DesqueezeOsdFx2Tests(unittest.TestCase):
    def test_libraries_present_pinned_and_audited(self):
        for step, lvl in (("DA43", 3343), ("DA44", 3344), ("DA45", 3345)):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            p = fx2_run.S3 / name
            self.assertTrue(p.is_file(), name)
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            self.assertEqual(fx2_run.LEVELS[step], lvl)
            parse_elf64(p)

    def test_levels_unique_and_zero_design_overlap(self):
        new_keys = {"DA43", "DA44", "DA45"}
        other_lvls = {fx2_run.LEVELS[k] for k in fx2_run.WRITE_STEPS if k not in new_keys}
        da_lvls = [fx2_run.LEVELS[k] for k in sorted(new_keys)]
        self.assertEqual(len(da_lvls), len(set(da_lvls)))
        self.assertFalse(set(da_lvls) & other_lvls)

        d = json.loads((DESIGNS / "desqueeze_af_fx2_v1.json").read_text(encoding="utf8"))
        self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
        hdr = (HELPER / "expected_words_desqueeze_af_fx2_v1.h").read_text(encoding="utf8")
        self.assertIn('#define WORDS_DESIGN "desqueeze_af_fx2_v1"', hdr)
        self.assertIn("#define WORDS_ORDERED 1", hdr)
        c0, c1 = (int(x, 16) for x in d["cave_range"])
        self.assertGreaterEqual(c0, 0x00CCC700)
        self.assertLessEqual(c1, 0x00CCCE00)
        self.assertLess(c1, 0x00CCD000)
        self.assertEqual(int(d["guards"][0]["ram_address"], 16), 0x00CCC6F0)

        ours = []
        seen = set()
        for s in d["sites"]:
            a = int(s["ram_address"], 16)
            self.assertEqual(a % 4, 0, s)
            seen.add(a)
            ours.append((a, a + 4))
        for g in d["guards"]:
            a = int(g["ram_address"], 16)
            n = len(bytes.fromhex(g["bytes"]))
            for sa in seen:
                self.assertFalse(a < sa + 4 and sa < a + n, f"guard {a:#x} overlaps site {sa:#x}")

        for path in sorted(DESIGNS.glob("*.json")):
            if path.name == "desqueeze_af_fx2_v1.json":
                continue
            other = json.loads(path.read_text(encoding="utf8"))
            other_ranges = []
            patches = other.get("patches")
            sites_list = other.get("sites")
            guards_list = other.get("guards")
            for p in (patches if isinstance(patches, list) else []) + (sites_list if isinstance(sites_list, list) else []):
                if not isinstance(p, dict) or p.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = p.get("ram_address") or p.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = p.get("length", len(bytes.fromhex(p["old"])) if "old" in p else 4)
                other_ranges.append((a, a + l))
            for g in (guards_list if isinstance(guards_list, list) else []):
                if not isinstance(g, dict) or g.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = g.get("ram_address") or g.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = g.get("length", len(bytes.fromhex(g["bytes"])) if "bytes" in g else 16)
                other_ranges.append((a, a + l))
            for ma, mb in ours:
                for oa, ob in other_ranges:
                    self.assertFalse(ma < ob and oa < mb, f"desqueeze_af [{ma:#x},{mb:#x}) overlaps {path.name} [{oa:#x},{ob:#x})")

    def test_aarch64_elf_emulation_roundtrip_and_refusals(self):
        cpapp = find_cpapp()
        ram0 = make_ram_from_design(cpapp)
        elves = {k: parse_elf64(fx2_run.S3 / fx2_run.WRITE_STEPS[k][0]) for k in ("DA43", "DA44", "DA45")}

        ram = bytearray(ram0)
        txt, st = run_elf_on_ram(elves["DA43"], ram)
        self.assertEqual(st["mmap_rw"], 0)
        self.assertGreaterEqual(st["mmap_ro"], 1)
        self.assertEqual(len(st["dma_writes"]), 0)
        self.assertIn("verdict: READY:", txt)

        txt, _ = run_elf_on_ram(elves["DA44"], ram)
        self.assertIn("DONE:", txt)

        txt, st = run_elf_on_ram(elves["DA43"], ram)
        self.assertEqual(len(st["dma_writes"]), 0)
        self.assertIn("verdict: APPLIED:", txt)

        txt, _ = run_elf_on_ram(elves["DA44"], ram)
        self.assertIn("NOTHING TO DO", txt)

        txt, _ = run_elf_on_ram(elves["DA45"], ram)
        self.assertIn("DONE:", txt)

        txt, _ = run_elf_on_ram(elves["DA43"], ram)
        self.assertIn("verdict: READY:", txt)
        self.assertEqual(ram, ram0)

        d = json.loads((DESIGNS / "desqueeze_af_fx2_v1.json").read_text(encoding="utf8"))
        ga = int(d["guards"][0]["ram_address"], 16)
        bad = bytearray(ram0)
        bad[ga - CP_RAM_BASE] ^= 0xFF
        txt, _ = run_elf_on_ram(elves["DA43"], bad)
        self.assertIn("verdict: NOT READY:", txt)
        txt, st = run_elf_on_ram(elves["DA44"], bad)
        self.assertIn("nothing is written", txt)
        self.assertEqual(len(st["dma_writes"]), 0)

        fail_ram = bytearray(ram0)
        txt, _ = run_elf_on_ram(elves["DA44"], fail_ram, fail_on_write_num=3)
        self.assertIn("NOT DONE:", txt)
        self.assertEqual(fail_ram, ram0)

    def test_arm32_af_remotesend_and_tracking_frames_unicorn(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("FX2 cpapp-b.bin not set in FX2_CPAPP_B")

        ram_stock = make_ram_from_design(cpapp)
        ram_patched = make_ram_from_design(cpapp)
        apply_design_to_ram(ram_patched, "desqueeze_af_fx2_v1")

        # 1. Verify XN=1 on .rodata (>= 0x00ccd000)
        mu_xn, _, STOP_XN = make_thumb_uc(ram_patched)
        with self.assertRaises(UcError) as ctx:
            mu_xn.emu_start(0x00CCD000 | 1, STOP_XN, count=10)
        self.assertEqual(ctx.exception.errno, UC_ERR_FETCH_PROT)

        def run_af(ram, panel_type, aspect_enum, panel_w, panel_h, y1, y2, x1, x2):
            mu, STACK, STOP = make_thumb_uc(ram)
            obj = STACK + 0x2000
            mu.mem_write(obj + 0x1E58, struct.pack("<I", aspect_enum))

            def on_hook(uc, addr, size, _):
                if addr == 0x692802:
                    uc.reg_write(UC_ARM_REG_R0, 0)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x6A14DA:
                    uc.reg_write(UC_ARM_REG_R0, panel_type)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x6929EA:
                    rect_p = uc.reg_read(UC_ARM_REG_R1)
                    pw_p = uc.reg_read(UC_ARM_REG_R3)
                    ph_p = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP), 4))[0]
                    uc.mem_write(rect_p, struct.pack("<4i", y1, y2, x1, x2))
                    uc.mem_write(pw_p, struct.pack("<H", panel_w))
                    uc.mem_write(ph_p, struct.pack("<H", panel_h))
                    uc.reg_write(UC_ARM_REG_R0, 1)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x692C6A:
                    uc.reg_write(UC_ARM_REG_R0, 2)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

            for fn_va in (0x692802, 0x6A14DA, 0x6929EA, 0x692C6A):
                mu.hook_add(UC_HOOK_CODE, on_hook, begin=fn_va, end=fn_va + 3)
            mu.reg_write(UC_ARM_REG_R0, obj)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x128438 | 1, STOP, count=20000)
            return mu.reg_read(UC_ARM_REG_R0)

        def run_rs(ram, panel_idx, aspect_enum, panel_w, panel_h, y1, y2, x1, x2):
            mu, STACK, STOP = make_thumb_uc(ram)
            obj = STACK + 0x2000
            mu.mem_write(obj + 0x4D8, struct.pack("<I", aspect_enum))

            def on_hook(uc, addr, size, _):
                if addr == 0x694EB4:
                    uc.reg_write(UC_ARM_REG_R0, 0)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x694F68:
                    rect_p = uc.reg_read(UC_ARM_REG_R1)
                    pw_p = uc.reg_read(UC_ARM_REG_R3)
                    ph_p = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP), 4))[0]
                    uc.mem_write(rect_p, struct.pack("<4i", y1, y2, x1, x2))
                    uc.mem_write(pw_p, struct.pack("<H", panel_w))
                    uc.mem_write(ph_p, struct.pack("<H", panel_h))
                    uc.reg_write(UC_ARM_REG_R0, 1)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x695140:
                    uc.reg_write(UC_ARM_REG_R0, 2 if panel_idx else 0)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

            for fn_va in (0x694EB4, 0x694F68, 0x695140):
                mu.hook_add(UC_HOOK_CODE, on_hook, begin=fn_va, end=fn_va + 3)
            mu.reg_write(UC_ARM_REG_R0, obj)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x128D60 | 1, STOP, count=20000)
            return mu.reg_read(UC_ARM_REG_R0)

        def run_trk(ram, panel_type, aspect_enum, panel_w, panel_h, y1_norm, y2_norm, x1_norm, x2_norm):
            mu, STACK, STOP = make_thumb_uc(ram)
            obj = STACK + 0x2000

            def on_hook(uc, addr, size, _):
                if addr == 0x6A14DA:
                    uc.reg_write(UC_ARM_REG_R0, panel_type)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x69ED9C:
                    uc.mem_write(uc.reg_read(UC_ARM_REG_R1), struct.pack("<4i", y1_norm, y2_norm, x1_norm, x2_norm))
                    uc.reg_write(UC_ARM_REG_R0, 1)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x69EE06:
                    uc.mem_write(uc.reg_read(UC_ARM_REG_R2), struct.pack("<H", panel_w))
                    uc.mem_write(uc.reg_read(UC_ARM_REG_R3), struct.pack("<H", panel_h))
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x69F11C:
                    uc.reg_write(UC_ARM_REG_R0, 2)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif addr == 0x69F12A:
                    uc.reg_write(UC_ARM_REG_R0, aspect_enum)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

            for fn_va in (0x6A14DA, 0x69ED9C, 0x69EE06, 0x69F11C, 0x69F12A):
                mu.hook_add(UC_HOOK_CODE, on_hook, begin=fn_va, end=fn_va + 3)
            mu.reg_write(UC_ARM_REG_R0, obj)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1297E8 | 1, STOP, count=20000)
            return mu.reg_read(UC_ARM_REG_R0)

        # Stock rejects de-squeezed LCD/EVF (1.3x..2.0x) and 3:2 HDMI; patched accepts them and still rejects invalid bounds!
        self.assertEqual(run_af(ram_stock, 1, 4, 800, 600, 150, 450, 0, 800), 0)
        self.assertEqual(run_af(ram_stock, 2, 4, 800, 600, 150, 450, 0, 800), 0)
        self.assertEqual(run_af(ram_stock, 8, 4, 1920, 1080, 0, 1080, 150, 1770), 0)
        self.assertEqual(run_rs(ram_stock, 1, 4, 800, 600, 150, 450, 0, 800), 0)
        self.assertEqual(run_trk(ram_stock, 1, 4, 800, 600, 120, 360, 0, 640), 0)
        self.assertEqual(run_trk(ram_stock, 2, 4, 800, 600, 120, 360, 0, 640), 0)
        self.assertEqual(run_trk(ram_stock, 8, 4, 1920, 1080, 0, 480, 50, 590), 0)

        af_rs_cases = (
            # (panel_type, aspect_enum, w, h, y1, y2, x1, x2, want)  # 1=3:2 LCD, 2=4:3 EVF, 8=HDMI
            (1, 4, 800, 600, 47, 553, 0, 800, 1),       # Stock 16:9 on 3:2 LCD
            (1, 4, 800, 600, 0, 600, 0, 800, 1),        # S16 full 3:2 LCD
            (1, 4, 800, 600, 90, 510, 0, 800, 1),       # 1.3x de-squeeze on 3:2 LCD
            (1, 4, 800, 600, 120, 480, 0, 800, 1),      # 1.5x de-squeeze on 3:2 LCD
            (1, 4, 800, 600, 150, 450, 0, 800, 1),      # 1.8x / 2.0x de-squeeze on 3:2 LCD
            (1, 4, 800, 600, 150, 450, 100, 700, 1),    # 2.0x 4:3 centre crop on 3:2 LCD
            (1, 4, 800, 600, 220, 380, 0, 800, 0),      # invalid too short (h < 160 in 480-space)
            (1, 4, 800, 600, 47, 553, 200, 600, 0),     # invalid narrow X on 3:2 LCD
            (2, 4, 800, 600, 75, 525, 0, 800, 1),       # Stock 16:9 on 4:3 EVF
            (2, 4, 800, 600, 150, 450, 0, 800, 1),      # 2.0x de-squeeze on 4:3 EVF
            (2, 4, 800, 600, 150, 450, 100, 700, 1),    # 2.0x 4:3 centre crop on 4:3 EVF
            (2, 4, 800, 600, 47, 553, 200, 600, 0),     # invalid narrow X on 4:3 EVF
            (8, 4, 1920, 1080, 0, 1080, 0, 1920, 1),    # HDMI 16:9 full
            (8, 4, 1920, 1080, 0, 1080, 150, 1770, 1),  # HDMI 3:2 pillarboxed
            (8, 4, 1920, 1080, 270, 810, 150, 1770, 1), # HDMI 2.0x de-squeeze 3:2
            (8, 4, 1920, 1080, 0, 1080, 0, 2100, 0),    # invalid X > 645
        )
        for ptype, aenum, pw, ph, y1, y2, x1, x2, want in af_rs_cases:
            self.assertEqual(run_af(ram_patched, ptype, aenum, pw, ph, y1, y2, x1, x2), want, f"AF {(ptype, pw, ph, y1, y2, x1, x2)}")
            if ptype == 1:
                self.assertEqual(run_rs(ram_patched, 1, aenum, pw, ph, y1, y2, x1, x2), want, f"RS {(ptype, pw, ph, y1, y2, x1, x2)}")

        trk_cases = (
            (1, 4, 800, 600, 38, 442, 0, 640, 1),       # Stock 16:9 on 3:2 LCD
            (1, 4, 800, 600, 0, 480, 0, 640, 1),        # S16 3:2 fill on 3:2 LCD
            (1, 4, 800, 600, 120, 360, 0, 640, 1),      # de-squeeze on 3:2 LCD
            (1, 4, 800, 600, 120, 360, 80, 560, 1),     # 2.0x 4:3 centre crop on 3:2 LCD
            (1, 4, 800, 600, 180, 300, 0, 640, 0),      # invalid h < 160 on 3:2 LCD
            (1, 4, 800, 600, 38, 442, 160, 480, 0),     # invalid narrow X on 3:2 LCD
            (2, 4, 800, 600, 60, 420, 0, 640, 1),       # Stock 16:9 on 4:3 EVF
            (2, 4, 800, 600, 120, 360, 0, 640, 1),      # de-squeeze on 4:3 EVF
            (2, 4, 800, 600, 60, 420, 160, 480, 0),     # invalid narrow X on 4:3 EVF
            (8, 4, 1920, 1080, 0, 480, 50, 590, 1),     # HDMI 3:2 pillarbox
            (8, 4, 1920, 1080, 120, 360, 50, 590, 1),   # HDMI 2.0x de-squeeze 3:2
            (8, 4, 1920, 1080, 0, 480, 0, 700, 0),      # invalid X > 645
        )
        for ptype, aenum, pw, ph, y1n, y2n, x1n, x2n, want in trk_cases:
            self.assertEqual(run_trk(ram_patched, ptype, aenum, pw, ph, y1n, y2n, x1n, x2n), want, f"TRK {(ptype, y1n, y2n, x1n, x2n)}")

    def test_launchers_and_desktop_options(self):
        for name in ("desqueeze_af_check", "desqueeze_af_apply", "desqueeze_af_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file())
            self.assertTrue((ROOT / "linux" / (name + ".sh")).is_file())
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        for act in ("desqueeze-af-check", "desqueeze-af", "desqueeze-af-putback"):
            self.assertIn((act,), args)
        boxes = [tuple(b["args"]) for b in d["boxes"]]
        self.assertIn(("--desqueeze-af",), boxes)

    def test_fx2_apply_cli_selftest_and_dry_run(self):
        apply_py = CT6 / "fx2_apply.py"
        for argv in (
            ["desqueeze-af-check", "--selftest"],
            ["desqueeze-af", "--selftest"],
            ["desqueeze-af-putback", "--selftest"],
            ["og2560", "--ntsc", "--hdmi32", "--hdmi32-pro", "--desqueeze-af", "--selftest"],
            ["putback-2560", "--ntsc", "--hdmi32", "--hdmi32-pro", "--desqueeze-af", "--selftest"],
            ["desqueeze-af", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(apply_py)] + argv, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{argv}: {r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
