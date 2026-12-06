"""Offline tests and Unicorn emulation for cardspeed400_fx2_v1 (ILME-FX2 1.01 tiered V30/V60 cap <= 400 Mbps).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx2_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import fx2_run  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/cardspeed400_fx2_v1.json"
CONTRIB_DESIGN = ROOT / "contrib/fx2/cardspeed400/cardspeed400_fx2_v1.json"
HEADER = CT6 / "helper/expected_cardspeed400_fx2_v1.h"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


def _find_libmpr():
    candidates = []
    if os.environ.get("FX2_LIBMPR"):
        candidates.append(Path(os.environ["FX2_LIBMPR"]))
    for p in candidates:
        if p.is_file():
            return p
    return None


class CardSpeed400FX2Tests(unittest.TestCase):
    def test_libraries_are_present_pinned_and_valid_aarch64_elfs(self):
        for step in ("c36", "c37", "c38"):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            so_path = fx2_run.S3 / name
            self.assertEqual(c.sha256(so_path.read_bytes()), sha, step)
            elf = ELFFile(so_path.open("rb"))
            self.assertEqual(elf["e_machine"], "EM_AARCH64")
            self.assertEqual(elf["e_type"], "ET_DYN")
            dyn = elf.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            self.assertEqual(needed, [], f"{name} must have zero DT_NEEDED")
            rela = elf.get_section_by_name(".rela.dyn")
            relocs = list(rela.iter_relocations())
            self.assertEqual(len(relocs), 1)
            self.assertEqual(relocs[0]["r_info_type"], 1027)

    def test_level_letters_and_numbers_do_not_collide(self):
        levels = fx2_run.LEVELS
        self.assertEqual(levels["c36"], 5436)
        self.assertEqual(levels["c37"], 5437)
        self.assertEqual(levels["c38"], 5438)
        for step in ("c36", "c37", "c38"):
            self.assertNotIn(levels[step], [v for k, v in levels.items() if k != step])
        other_letters = {k[0] for k in fx2_run.WRITE_STEPS if k not in ("c36", "c37", "c38")}
        self.assertNotIn("c", other_letters)

    def test_design_header_and_guard_layout(self):
        self.assertEqual(DESIGN.read_text(encoding="utf8"), CONTRIB_DESIGN.read_text(encoding="utf8"))
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(d["design"], "cardspeed400_fx2_v1")
        self.assertEqual(d["build"], "fx2_101")
        self.assertTrue(HEADER.is_file())
        hdr = HEADER.read_text(encoding="utf8")
        self.assertIn(d["design"], hdr)
        self.assertIn(d["artifact_sha256"]["libmpr.so"][:16], hdr)

        g = int(d["guard"]["va"], 16)
        stock = bytes.fromhex(d["guard"]["stock"])
        self.assertEqual(len(stock), d["guard"]["len"])
        self.assertEqual(len(d["sites"]), 2)
        for s in d["sites"]:
            va = int(s["va"], 16)
            self.assertTrue(g <= va and va + 4 <= g + len(stock))
            self.assertEqual(stock[va - g:va - g + 4].hex(), s["stock"])

        dguards = [(int(dg["va"], 16), bytes.fromhex(dg["stock"])) for dg in d["data_guards"]]
        self.assertEqual(len(d["data_sites"]), 8)
        for s in d["data_sites"]:
            va = int(s["va"], 16)
            self.assertEqual(s["stock"], "04")
            self.assertEqual(s["new"], "03")
            matched = [dg for dg in dguards if dg[0] <= va < dg[0] + len(dg[1])]
            self.assertEqual(len(matched), 1)
            gva, gbytes = matched[0]
            self.assertEqual(gbytes[va - gva:va - gva + 1].hex(), s["stock"])
        # 500M (0x30a8b1) and 600M (0x30a899) in Normal_AVC_Intra_4K remain untouched at rateClass 4
        g4k_va, g4k_bytes = dguards[0]
        self.assertEqual(g4k_bytes[0x30A899 - g4k_va], 4)
        self.assertEqual(g4k_bytes[0x30A8B1 - g4k_va], 4)

    def test_plan_and_verdict_parsing(self):
        self.assertEqual(fx2_apply.STEPS["cardspeed400-check"], ("c36",))
        self.assertEqual(fx2_apply.STEPS["cardspeed400"], ("c36", "c37"))
        self.assertEqual(fx2_apply.STEPS["cardspeed400-putback"], ("c38",))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["cardspeed400"], True), ("c36", "c37"))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["apply"], True)[0], "check")
        prev = fx2_run.WHICH
        try:
            fx2_run.WHICH = "c36"
            f = fx2_run.write_result(
                b"readcheck 1 level 36\neuid 0\n== level 36 verdict: READY: ok\n== done\n"
            )
            self.assertTrue(f["header_ok"] and f["complete"] and f["s3"]["ok"])
            self.assertEqual(f["s3"]["outcome"], "CHECK READY")
            fx2_run.WHICH = "c37"
            u = fx2_run.write_result(
                b"readcheck 1 level 37\neuid 0\nUNDO INCOMPLETE: cold boot\n== done\n"
            )
            self.assertEqual(u["s3"]["outcome"], "UNDO INCOMPLETE")
            self.assertFalse(u["s3"]["ok"])
        finally:
            fx2_run.WHICH = prev

    def test_launchers_and_desktop_options(self):
        for name in ("cardspeed400_apply", "cardspeed400_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file())
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("cardspeed400",), args)
        self.assertIn(("cardspeed400-putback",), args)

    def test_cli_selftest_and_dry_run(self):
        script = str(CT6 / "fx2_apply.py")
        for form in ("cardspeed400-check", "cardspeed400", "cardspeed400-putback"):
            for flag in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", script, form, flag],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (form, flag, r.stdout[-400:], r.stderr[-400:]))

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_unicorn_elf_emulation_and_real_firmware(self):
        sys.path.insert(0, str(ROOT / "contrib/fx2/cardspeed400"))
        import emu_cs400_fx2  # noqa: E402

        design = json.loads(DESIGN.read_text(encoding="utf8"))
        libs = {
            36: str(fx2_run.S3 / fx2_run.WRITE_STEPS["c36"][0]),
            37: str(fx2_run.S3 / fx2_run.WRITE_STEPS["c37"][0]),
            38: str(fx2_run.S3 / fx2_run.WRITE_STEPS["c38"][0]),
        }
        mpr_path = _find_libmpr()
        mpr_bytes = mpr_path.read_bytes() if mpr_path else emu_cs400_fx2.sparse_libmpr_from_design(design)
        n_checks, fails, _ = emu_cs400_fx2.run_elf_suite(design, libs, mpr_bytes)
        self.assertEqual(fails, [], fails)
        self.assertEqual(n_checks, 32)
        if mpr_path:
            emu_cs400_fx2.verify_applied_process_in_unicorn(mpr_path, libs)


if __name__ == "__main__":
    unittest.main()
