"""Offline tests and Unicorn emulation for xml3x2_fx2_v1 (ILME-FX2 1.01 NRT XML 3:2 + Long-GOP AVC level fix).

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

DESIGN = ROOT / "windows/tools/modding/designs/xml3x2_fx2_v1.json"
CONTRIB_DESIGN = ROOT / "contrib/fx2/xml3x2/xml3x2_fx2_v1.json"
HEADER = CT6 / "helper/expected_pb_xml3x2_fx2_v1.h"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


def _find_libmpr():
    p = os.environ.get("FX2_LIBMPR")
    if p and Path(p).is_file():
        return Path(p)
    return None


class Xml3x2FX2Tests(unittest.TestCase):
    def test_libraries_are_present_pinned_and_valid_aarch64_elfs(self):
        for step in ("x19", "x20"):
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
        self.assertEqual(levels["x19"], 5319)
        self.assertEqual(levels["x20"], 5320)
        for step in ("x19", "x20"):
            self.assertNotIn(levels[step], [v for k, v in levels.items() if k != step])
        other_letters = {k[0] for k in fx2_run.WRITE_STEPS if k not in ("x19", "x20")}
        self.assertNotIn("x", other_letters)

    def test_design_disjoint_from_existing_fx2_libmpr_patches(self):
        self.assertEqual(DESIGN.read_text(encoding="utf8"), CONTRIB_DESIGN.read_text(encoding="utf8"))
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(d["design"], "xml3x2_fx2_v1")
        self.assertEqual(d["build"], "fx2_101")
        self.assertTrue(HEADER.is_file())
        spans = [(int(p["file_off"], 16), len(p["old"]) // 2) for p in d["patches"]]
        for f in sorted((ROOT / "windows/tools/modding/designs").glob("ogfile*.json")):
            for p in json.loads(f.read_text(encoding="utf8")).get("patches", []):
                if p.get("binary") == "libmpr.so":
                    a, n = int(p["file_off"], 16), len(p["old"]) // 2
                    self.assertFalse(any(a < s + m and s < a + n for s, m in spans), f"{f.name} overlaps {a:#x}")

    def test_plans_launchers_and_desktop_options(self):
        self.assertEqual(fx2_apply.STEPS["xml3x2"], ("x19",))
        self.assertEqual(fx2_apply.STEPS["xml3x2-putback"], ("x20",))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["xml3x2"], True), ("check", "x19"))
        for name in ("xml3x2_apply", "xml3x2_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file())
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("xml3x2",), args)
        self.assertIn(("xml3x2-putback",), args)

    def test_cli_selftest_and_dry_run(self):
        script = str(CT6 / "fx2_apply.py")
        for form in ("xml3x2", "xml3x2-putback"):
            for flag in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", script, form, flag],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (form, flag, r.stdout[-400:], r.stderr[-400:]))

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_unicorn_elf_and_firmware(self):
        mpr_path = _find_libmpr()
        if not mpr_path:
            self.skipTest("FX2_LIBMPR not set")
        sys.path.insert(0, str(ROOT / "contrib/fx2/xml3x2"))
        import emu_xml3x2_fx2  # noqa: E402

        design = json.loads(DESIGN.read_text(encoding="utf8"))
        lib19 = str(fx2_run.S3 / fx2_run.WRITE_STEPS["x19"][0])
        lib20 = str(fx2_run.S3 / fx2_run.WRITE_STEPS["x20"][0])
        n_checks, fails = emu_xml3x2_fx2.run_elf_suite(design, lib19, lib20, mpr_path.read_bytes())
        self.assertEqual(fails, [], fails)
        self.assertEqual(n_checks, 13)


if __name__ == "__main__":
    unittest.main()
