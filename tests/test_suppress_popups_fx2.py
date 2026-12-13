# SPDX-License-Identifier: GPL-3.0-only
"""Offline Unicorn and lifecycle tests for suppress_popups on Sony FX2 (ILME-FX2, firmware 1.01).

Covers Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  - hs10bit_fx2_v1 (31 sites: 14 seg0 + 17 data .data.rel.ro, 0x44e -> 0x4bb): immediate in RAM
  - ntscpal_fx2_v1 (2 sites, 0x36c / 0x374): warm standby/resume cycles only

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import fx2_run as F  # noqa: E402

CONTRIB = ROOT / "contrib/fx2/suppress_popups"
DESIGNS = ROOT / "windows/tools/modding/designs"
S3 = CT6 / "helper_fx2"
LIB_MAX = 65520
SEG1_DELTA = 0x10000

NTSC1_SNIP = (0x023AA0F8, bytes.fromhex(
    "b4050034a0af40b9e00400341f040071e004005434ed00f056b500b094ce0c91d6a23291e10314aae00316aaa21e8052"
    "33ed00f0752a01f073a20f9133395a94b5fa2091e10313aae00315aa2f395a94e10314aae00316aaa21e8052cadf5994"
    "e10313aae00315aac7df5994a21e805240b500b0e10314aa00e03291b79ad79740b500b0e10313aa00243391b39ad797"
    "00d490522000a072d49cd7975a7d5694d1feff17826d805239ffff17826e805237ffff17fc010034e203192a34ffff17"
    "e00315aa09f6ff97"
))
NTSC2_SNIP = (0x023AA650, bytes.fromhex(
    "74040034a0af40b9600300341f040071a003005434ed00f056b500b094ce0c91d6a23291e10314aae00316aa023f8052"
    "33ed00f0752a01f073a20f91dd375a94b5fa2091e10313aae00315aad9375a94e10314aae00316aa023f805274de5994"
    "e10313aae00315aa71de5994023f8052aafeff17826d8052ff060071c1bdff5430ffff17826e8052fcffff17ff060071"
    "41d8ff54629780522affff17e00315aa"
))
HS_REC_SNIP = (0x01DD84D8, bytes.fromhex(
    "a10321aae1020037c0898052e30314aaa2130191a1030191a04300b960978052a0830829e00315aa49ffff970d000014"
))
HS_FMT_SNIP = (0x01DDB230, bytes.fromhex(
    "dfa2037141040054c089805275e20591b7030191a04300b960978052e20317aaa0830829"
))
HS_GET1_SNIP = (0x01F6F7A4, bytes.fromhex("9f060071c1898052405980520080811af35341a9fd7bc3a8c0035fd6"))
HS_GET6_SNIP = (0x01F6FAC0, bytes.fromhex("7f4200716097805241000054c0898052f35341a9fd7bc3a8c0035fd6"))
HS_GET9_SNIP = (0x01F6FBDC, bytes.fromhex("1f080071b396805241000054d3898052e00314aa27db4894f51340f9e003132af35341a9fd7bc4a8c0035fd6"))


def _build_appfw_pages(design: dict, patched: bool = False) -> dict[int, bytearray]:
    pages: dict[int, bytearray] = {}

    def put_bytes(off: int, data: bytes) -> None:
        for i, b in enumerate(data):
            p = (off + i) & ~0xFFF
            if p not in pages:
                pages[p] = bytearray(b"\x00" * 0x1000)
            pages[p][(off + i) & 0xFFF] = b

    for g in design["guards"]:
        put_bytes(int(g["file_off"], 16), bytes.fromhex(g["expected"]))
    for p in design["patches"]:
        put_bytes(int(p["file_off"], 16), bytes.fromhex(p["new" if patched else "old"]))
    return pages


def _read_appfw(pages: dict[int, bytearray], off: int, n: int) -> bytes:
    return bytes(pages[(off + i) & ~0xFFF][(off + i) & 0xFFF] for i in range(n))


def _va_to_foff(va: int) -> int:
    return va if va < 0x04F6B200 else va - SEG1_DELTA


def _emulate_pb_elf(so_path: Path, pages: dict[int, bytearray], fail_on_pwrite_idx: int | None = None) -> tuple[str, int]:
    AP_BASE = 0x10000000
    SEG0_END = AP_BASE + 0x04F5B000
    SEG1_BEG = AP_BASE + 0x04F6B000
    SEG1_END = AP_BASE + 0x0A04B000
    ELF_BASE = 0x20000000
    STACK_TOP = 0x210F0000
    STOP_ADDR = 0x22000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(ELF_BASE, 0x40000)
    mu.mem_map(0x21000000, 0x100000)
    mu.mem_map(STOP_ADDR, 0x1000)
    mu.mem_write(STOP_ADDR, b"\xc0\x03\x5f\xd6")

    raw = so_path.read_bytes()
    with so_path.open("rb") as f:
        ef = ELFFile(f)
        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(ELF_BASE + seg["p_vaddr"], raw[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]])
        rela = ef.get_section_by_name(".rela.dyn")
        if rela:
            for r in rela.iter_relocations():
                if r["r_info_type"] == 1027:
                    mu.mem_write(ELF_BASE + r["r_offset"], struct.pack("<Q", ELF_BASE + r["r_addend"]))
        ia_sec = ef.get_section_by_name(".init_array")
        ia = mu.mem_read(ELF_BASE + ia_sec["sh_addr"], ia_sec["sh_size"])
        inits = [struct.unpack_from("<Q", ia, i)[0] for i in range(0, len(ia), 8) if struct.unpack_from("<Q", ia, i)[0]]

    maps_bytes = (
        f"{AP_BASE:x}-{SEG0_END:x} r-xp 00000000 00:00 1 /usr/lib/appFw.so\n"
        f"{SEG1_BEG:x}-{SEG1_END:x} rw-p 04f5b000 00:00 1 /usr/lib/appFw.so\n"
    ).encode("ascii")
    fds: dict[int, tuple[str, int]] = {}
    nxt = [10]
    out = bytearray()
    pwrite_calls = [0]

    def cstr(ptr: int) -> str:
        b = bytearray()
        while len(b) < 256:
            ch = mu.mem_read(ptr + len(b), 1)[0]
            if ch == 0:
                break
            b.append(ch)
        return b.decode("utf8", errors="replace")

    def on_intr(uc, intno, _ud):
        if intno != 2:
            uc.emu_stop()
            return
        nr = uc.reg_read(A.UC_ARM64_REG_X8)
        x0, x1, x2, x3 = (uc.reg_read(r) for r in (A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X1, A.UC_ARM64_REG_X2, A.UC_ARM64_REG_X3))
        if nr == 56:
            path = cstr(x1)
            fd = nxt[0]
            nxt[0] += 1
            fds[fd] = (path, 0)
            uc.reg_write(A.UC_ARM64_REG_X0, fd)
        elif nr == 57:
            fds.pop(x0, None)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 63:
            path, pos = fds.get(x0, ("", 0))
            if path == "/proc/self/maps":
                chunk = maps_bytes[pos:pos + x2]
                mu.mem_write(x1, chunk)
                fds[x0] = (path, pos + len(chunk))
                uc.reg_write(A.UC_ARM64_REG_X0, len(chunk))
            else:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 64:
            out.extend(mu.mem_read(x1, x2))
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 67:
            off = _va_to_foff(x3 - AP_BASE)
            mu.mem_write(x1, _read_appfw(pages, off, x2))
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 68:
            pwrite_calls[0] += 1
            if fail_on_pwrite_idx is not None and pwrite_calls[0] == fail_on_pwrite_idx:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                return
            off = _va_to_foff(x3 - AP_BASE)
            buf = bytes(mu.mem_read(x1, x2))
            for i, b in enumerate(buf):
                p = (off + i) & ~0xFFF
                if p not in pages:
                    pages[p] = bytearray(b"\x00" * 0x1000)
                pages[p][(off + i) & 0xFFF] = b
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 175:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    for fn in inits:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP_ADDR)
        mu.emu_start(fn, STOP_ADDR, count=500000)
    return out.decode("utf8", errors="replace"), pwrite_calls[0]


def _patch_snippet(base: int, snip: bytes, patches: list[dict]) -> bytes:
    buf = bytearray(snip)
    for p in patches:
        va = int(p["va"], 16)
        if base <= va < base + len(buf):
            buf[va - base:va - base + 4] = bytes.fromhex(p["new"])
    return bytes(buf)


def _emu_ntsc_site(snip_tuple: tuple[int, bytes], patch_list: list[dict], patched: bool, w20: int, sys_val: int) -> tuple[str, int | None]:
    base, snip = snip_tuple
    code = _patch_snippet(base, snip, patch_list) if patched else snip
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for mbase in (0x23A9000, 0x23AA000, 0x7000000):
        mu.mem_map(mbase, 0x1000)
    mu.mem_write(base, code)
    stop_caution = 0x23A9E84
    stop_skip = 0x23AA1AC if base == 0x023AA0F8 else 0x23AA6DC
    for a in (stop_caution, stop_skip):
        mu.mem_write(a, b"\xc0\x03\x5f\xd6")
    mu.reg_write(A.UC_ARM64_REG_SP, 0x7000800)
    mu.reg_write(A.UC_ARM64_REG_X29, 0x7000000)
    mu.mem_write(0x70000AC, struct.pack("<I", sys_val))
    mu.reg_write(A.UC_ARM64_REG_W20, w20)
    mu.reg_write(A.UC_ARM64_REG_W23, 0)
    mu.reg_write(A.UC_ARM64_REG_X30, stop_skip)

    outcome: list[tuple[str, int | None]] = []

    def on_code(uc, addr, _sz, _ud):
        if addr == stop_caution:
            outcome.append(("caution", uc.reg_read(A.UC_ARM64_REG_W2)))
            uc.emu_stop()
        elif addr == stop_skip:
            outcome.append(("skipped", None))
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(base, stop_skip + 4, count=64)
    return outcome[0] if outcome else ("timeout", None)


class SuppressPopupsFX2Tests(unittest.TestCase):
    def _load(self, name: str) -> tuple[dict, dict]:
        d = json.loads((DESIGNS / f"{name}.json").read_text(encoding="utf8"))
        c_d = json.loads((CONTRIB / f"{name}.json").read_text(encoding="utf8"))
        return d, c_d

    def test_designs_headers_elfs_and_leak_scan(self):
        leak_needles = (
            b"/" + b"Users/",
            b"." + b"paradev",
            b"camera_" + b"private",
            b"D08D601F" + b"53D9",
        )
        step_map = {
            "hs10bit_fx2_v1": ("HS36", "HS37", "HS38", 31, 19, "d5c6597ae7597dff110e17f538dcb007"),
            "ntscpal_fx2_v1": ("SP36", "SP37", "SP38", 2, 5, "a1e7c887424406e21a0e62f372e08b6c"),
        }
        for name, (k36, k37, k38, n_patches, n_guards, build_id) in step_map.items():
            d, c_d = self._load(name)
            self.assertEqual(d, c_d)
            self.assertEqual(len(d["patches"]), n_patches)
            self.assertEqual(len(d["guards"]), n_guards)
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertFalse(d["persistent_writes"])

            hdr = (CONTRIB / f"expected_pb_{name}.h").read_text(encoding="utf8")
            self.assertIn(f'#define PB_DESIGN "{name}"', hdr)
            self.assertIn(f'#define PB_BUILD_ID "{build_id}"', hdr)

            for k in (k36, k37, k38):
                so_name, pin_sha, _ = F.WRITE_STEPS[k]
                so_path = S3 / so_name
                self.assertTrue(so_path.is_file(), so_name)
                raw = so_path.read_bytes()
                self.assertLessEqual(len(raw), LIB_MAX, so_name)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), pin_sha, so_name)
                with so_path.open("rb") as f:
                    ef = ELFFile(f)
                    dyn = ef.get_section_by_name(".dynamic")
                    needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"] if dyn else []
                    self.assertEqual(needed, [], so_name)
                for needle in leak_needles:
                    self.assertNotIn(needle, raw, f"leak {needle!r} in {so_name}")

    def test_zero_overlap_with_all_existing_designs(self):
        ours: list[tuple[int, int, str]] = []
        for name in ("hs10bit_fx2_v1", "ntscpal_fx2_v1"):
            d, _ = self._load(name)
            for p in d["patches"]:
                off = int(p["file_off"], 16)
                ours.append((off, off + 4, f"{name}:{p['id']}"))
        for i, (s1, e1, n1) in enumerate(ours):
            for s2, e2, n2 in ours[i + 1:]:
                self.assertFalse(s1 < e2 and s2 < e1, f"{n1} overlaps {n2}")
        for jp in DESIGNS.glob("*.json"):
            if jp.stem in ("hs10bit_fx2_v1", "ntscpal_fx2_v1"):
                continue
            doc = json.loads(jp.read_text(encoding="utf8"))
            for key in ("patches", "s0_patches", "ds_patches"):
                for item in doc.get(key, []):
                    if not isinstance(item, dict) or item.get("binary", "appFw.so") != "appFw.so" or "file_off" not in item:
                        continue
                    off = int(str(item["file_off"]), 16)
                    ln = len(bytes.fromhex(item["old"].replace("0x", ""))) if isinstance(item.get("old"), str) else int(item.get("length", 4))
                    for s1, e1, n1 in ours:
                        self.assertFalse(s1 < off + ln and off < e1, f"{n1} overlaps {jp.name} @ {off:#x}")

    def test_unicorn_elf_check_apply_putback_refusal_rollback(self):
        saved_which = F.WHICH
        try:
            for name, (k36, k37, k38) in (
                ("hs10bit_fx2_v1", ("HS36", "HS37", "HS38")),
                ("ntscpal_fx2_v1", ("SP36", "SP37", "SP38")),
            ):
                d, _ = self._load(name)
                stock_pages = _build_appfw_pages(d, patched=False)
                pages = {k: bytearray(v) for k, v in stock_pages.items()}

                F.WHICH = k36
                so36 = S3 / F.WRITE_STEPS[k36][0]
                txt36, wr36 = _emulate_pb_elf(so36, pages)
                self.assertEqual(wr36, 0)
                r36 = F.write_result(txt36.encode("utf8"))
                self.assertTrue(r36["complete"])
                self.assertEqual(r36["s3"]["outcome"], "READY")
                self.assertTrue(r36["s3"]["ok"])

                F.WHICH = k37
                so37 = S3 / F.WRITE_STEPS[k37][0]
                txt37, _ = _emulate_pb_elf(so37, pages)
                r37 = F.write_result(txt37.encode("utf8"))
                self.assertTrue(r37["complete"])
                self.assertEqual(r37["s3"]["outcome"], "DONE")
                self.assertTrue(r37["s3"]["ok"])
                for p in d["patches"]:
                    self.assertEqual(_read_appfw(pages, int(p["file_off"], 16), 4), bytes.fromhex(p["new"]))
                for g in d["guards"]:
                    self.assertEqual(_read_appfw(pages, int(g["file_off"], 16), g["len"]), bytes.fromhex(g["expected"]))

                F.WHICH = k36
                txt36_app, _ = _emulate_pb_elf(so36, pages)
                self.assertEqual(F.write_result(txt36_app.encode("utf8"))["s3"]["outcome"], "APPLIED")

                F.WHICH = k37
                txt37_idem, wr37_idem = _emulate_pb_elf(so37, pages)
                self.assertEqual(wr37_idem, 0)
                self.assertEqual(F.write_result(txt37_idem.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

                F.WHICH = k38
                so38 = S3 / F.WRITE_STEPS[k38][0]
                txt38, _ = _emulate_pb_elf(so38, pages)
                r38 = F.write_result(txt38.encode("utf8"))
                self.assertTrue(r38["complete"])
                self.assertEqual(r38["s3"]["outcome"], "DONE")
                self.assertEqual(pages, stock_pages)

                txt38_idem, wr38_idem = _emulate_pb_elf(so38, pages)
                self.assertEqual(wr38_idem, 0)
                self.assertEqual(F.write_result(txt38_idem.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

                bad_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                g_off = int(d["guards"][1]["file_off"], 16)
                bad_pages[g_off & ~0xFFF][g_off & 0xFFF] ^= 0xFF
                F.WHICH = k37
                txt_ref, wr_ref = _emulate_pb_elf(so37, bad_pages)
                self.assertEqual(wr_ref, 0)
                self.assertIn("!! refused:", txt_ref)

                rb_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                txt_rb, _ = _emulate_pb_elf(so37, rb_pages, fail_on_pwrite_idx=2)
                self.assertIn("NOT DONE: a step failed; every site this run touched was put back", txt_rb)
                self.assertEqual(rb_pages, stock_pages)
        finally:
            F.WHICH = saved_which

    def test_unicorn_execution_proof_ntscpal_and_hs10bit(self):
        d_ntsc, _ = self._load("ntscpal_fx2_v1")
        d_hs, _ = self._load("hs10bit_fx2_v1")

        for snip in (NTSC1_SNIP, NTSC2_SNIP):
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w20=1, sys_val=0), ("caution", 0x36C))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w20=1, sys_val=1), ("caution", 0x374))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w20=1, sys_val=0), ("skipped", None))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w20=1, sys_val=1), ("skipped", None))

        # hs10bit Rec Setting caller (0x1dd84dc)
        for patched, expected in ((False, "caution_0x44e"), (True, "skipped")):
            base, snip = HS_REC_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1DD8000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x01DD8538, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_X1, 1)  # mvn x1, x1 clears bit 0 so tbnz falls through when unpatched
            seen = []

            def on_rec(uc, addr, _sz, _ud):
                if addr == 0x01DD84E4:
                    seen.append(f"caution_{uc.reg_read(A.UC_ARM64_REG_W0):#x}")
                    uc.emu_stop()
                elif addr == 0x01DD8538:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_rec)
            mu.emu_start(base, 0x01DD853C, count=32)
            self.assertEqual(seen, [expected])

        # hs10bit File Format 0xe8 caller (0x1ddb234)
        for patched, expected in ((False, "caution_0x44e"), (True, "skipped")):
            base, snip = HS_FMT_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1DDB000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x01DDB2BC, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_W22, 0xE8)
            seen = []

            def on_fmt(uc, addr, _sz, _ud):
                if addr == 0x01DDB23C:
                    seen.append(f"caution_{uc.reg_read(A.UC_ARM64_REG_W0):#x}")
                    uc.emu_stop()
                elif addr == 0x01DDB2BC:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_fmt)
            mu.emu_start(base, 0x01DDB2C0, count=32)
            self.assertEqual(seen, [expected])

        # Getter 1 (csel)
        for patched, w20, want in ((False, 1, 0x44E), (True, 1, 0x4BB), (False, 2, 0x2CA), (True, 2, 0x2CA)):
            base, snip = HS_GET1_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1F6F000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_W20, w20)
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

        # Getter 6 (cmp w19, #0x10 -> 0x44e -> 0x4bb; w19=0 preserves 0x4bb)
        for patched, w19, want in ((False, 0x10, 0x44E), (True, 0x10, 0x4BB), (False, 0, 0x4BB)):
            base, snip = HS_GET6_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1F6F000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_W19, w19)
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

        # Getter 9 (0x1f6fbe8: w0 == 2 returns 0x44e -> 0x4bb; w0 != 2 preserves 0x4b5)
        for patched, w0, want in ((False, 2, 0x44E), (True, 2, 0x4BB), (False, 0, 0x4B5), (True, 0, 0x4B5)):
            base, snip = HS_GET9_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1F6F000, 0x1000)
            mu.mem_map(0x31A6000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x031A688C, b"\xc0\x03\x5f\xd6")
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_X20, 0x7001500)
            mu.reg_write(A.UC_ARM64_REG_W0, w0)
            mu.emu_start(base, stop, count=32)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

    def test_cli_selftest_dry_run_desktop_launchers_and_docs(self):
        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        for flag in ("--suppress-popups-check", "--suppress-hs10bit-only", "--suppress-hs10bit-putback",
                     "--suppress-ntsc-pal-only", "--suppress-ntsc-pal-putback", "--suppress-popups-only", "--suppress-popups-putback"):
            self.assertIn((flag,), act_args)
        box_args = [tuple(b["args"]) for b in ui["boxes"]]
        self.assertIn(("--suppress-hs10bit",), box_args)
        self.assertIn(("--suppress-ntsc-pal",), box_args)
        for flag in ("--suppress-hs10bit", "--suppress-ntsc-pal", "--suppress-popups"):
            self.assertIn(flag, ui["extra"])

        for rel in ("macos/suppress_popups_check.command", "macos/suppress_popups_apply.command", "macos/suppress_popups_putback.command",
                    "windows/suppress_popups_check.cmd", "windows/suppress_popups_apply.cmd", "windows/suppress_popups_putback.cmd"):
            self.assertTrue((ROOT / rel).is_file(), rel)

        readme = (ROOT / "README.md").read_text(encoding="utf8")
        c_readme = (CONTRIB / "README.md").read_text(encoding="utf8")
        for doc in (readme, c_readme):
            self.assertIn("OFFLINE-EMULATED ONLY", doc)
            self.assertIn("warm standby/resume", doc)
            self.assertIn("immediately in RAM", doc)

        for cmd in (
            ["--suppress-popups-check", "--selftest"],
            ["--suppress-popups-only", "--selftest"],
            ["--suppress-popups-putback", "--selftest"],
            ["--suppress-hs10bit-check", "--selftest"],
            ["--suppress-hs10bit-only", "--selftest"],
            ["--suppress-hs10bit-putback", "--selftest"],
            ["--suppress-ntsc-pal-check", "--selftest"],
            ["--suppress-ntsc-pal-only", "--selftest"],
            ["--suppress-ntsc-pal-putback", "--selftest"],
            ["--suppress-popups-only", "--popup-mode", "hs10bit", "--dry-run"],
            ["--suppress-popups-only", "--popup-mode", "ntsc-pal", "--dry-run"],
            ["og2560", "--ntsc", "--suppress-popups", "--selftest"],
            ["og2560", "--ntsc", "--suppress-hs10bit", "--suppress-ntsc-pal", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx2_apply.py"), *cmd],
                               capture_output=True, text=True, encoding="utf8", errors="replace", timeout=60)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr[-400:]}")
