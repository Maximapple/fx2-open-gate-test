"""Offline tests and Unicorn emulation for ddxbase_fx2_v1 (ILME-FX2 1.01 open-gate hot/dead-pixel fix).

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

DESIGN = ROOT / "windows/tools/modding/designs/ddxbase_fx2_v1.json"
CONTRIB_DESIGN = ROOT / "contrib/fx2/ddxbase/ddxbase_fx2_v1.json"
HDR_CAVE = CT6 / "helper/expected_words_ddxbase_cave_fx2_v1.h"
HDR_MAIN = CT6 / "helper/expected_words_ddxbase_main_fx2_v1.h"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


def _find_cpapp_b():
    p = os.environ.get("FX2_CPAPP_B")
    if p and Path(p).is_file():
        return Path(p)
    return None


class DdxBaseFX2Tests(unittest.TestCase):
    def test_libraries_are_present_pinned_and_valid_aarch64_elfs(self):
        for step in ("d16", "d17", "e16", "e17"):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            so_path = fx2_run.S3 / name
            self.assertEqual(c.sha256(so_path.read_bytes()), sha, step)
            elf = ELFFile(so_path.open("rb"))
            self.assertEqual(elf["e_machine"], "EM_AARCH64")
            self.assertEqual(elf["e_type"], "ET_DYN")
            dyn = elf.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            self.assertEqual(needed, ["libsencore.so"], f"{name} DT_NEEDED")

    def test_level_letters_and_numbers_do_not_collide(self):
        levels = fx2_run.LEVELS
        self.assertEqual(levels["d16"], 5116)
        self.assertEqual(levels["d17"], 5117)
        self.assertEqual(levels["e16"], 5216)
        self.assertEqual(levels["e17"], 5217)
        for step in ("d16", "d17", "e16", "e17"):
            self.assertNotIn(levels[step], [v for k, v in levels.items() if k != step])
        other_letters = {k[0] for k in fx2_run.WRITE_STEPS if k not in ("d16", "d17", "e16", "e17")}
        self.assertNotIn("d", other_letters)
        self.assertNotIn("e", other_letters)

    def test_design_headers_and_cave_bounds_within_xn0(self):
        self.assertEqual(DESIGN.read_text(encoding="utf8"), CONTRIB_DESIGN.read_text(encoding="utf8"))
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(d["design"], "ddxbase_fx2_v1")
        self.assertEqual(d["build"], "fx2_101")
        self.assertTrue(HDR_CAVE.is_file() and HDR_MAIN.is_file())
        cave_lo = int(d["cave"]["va"], 16)
        cave_end = cave_lo + d["cave"]["bytes"]
        xn_limit = int(d["cave"]["xn_limit"], 16)
        self.assertEqual(xn_limit, 0xCCD000)
        self.assertGreaterEqual(cave_lo, 0xCCC4A8)
        self.assertLess(cave_end, xn_limit)
        self.assertEqual(len(d["words"]), 30)

    def test_plans_launchers_and_desktop_options(self):
        self.assertEqual(fx2_apply.STEPS["ddxbase"], ("d16", "e16"))
        self.assertEqual(fx2_apply.STEPS["ddxbase-putback"], ("e17", "d17"))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["ddxbase"], True), ("check", "d16", "e16"))
        for name in ("ddxbase_apply", "ddxbase_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file())
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("ddxbase",), args)
        self.assertIn(("ddxbase-putback",), args)
        boxes = [tuple(b["args"]) for b in d["boxes"]]
        self.assertIn(("--ddxbase",), boxes)

    def test_cli_selftest_and_dry_run(self):
        script = str(CT6 / "fx2_apply.py")
        for args in (["ddxbase"], ["ddxbase-putback"], ["og2560", "--ddxbase"], ["putback-2560", "--ddxbase"]):
            for flag in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", script] + args + [flag],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (args, flag, r.stdout[-400:], r.stderr[-400:]))

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_unicorn_thumb2_and_elf_emulation(self):
        cp_path = _find_cpapp_b()
        if not cp_path:
            self.skipTest("FX2_CPAPP_B not set")
        sys.path.insert(0, str(ROOT / "contrib/fx2/ddxbase"))
        import build_ddxbase_fx2  # noqa: E402
        import emu_ddxbase_fx2  # noqa: E402

        cp = cp_path.read_bytes()
        rows_cave, rows_main, g_cave, g_main = build_ddxbase_fx2.gen_headers_and_design(
            cp, CT6 / "helper", [DESIGN, CONTRIB_DESIGN]
        )
        built = {
            k: fx2_run.S3 / fx2_run.WRITE_STEPS[k][0]
            for k in ("d16", "d17", "e16", "e17")
        }
        refusals, rollbacks = build_ddxbase_fx2.emulate_all(cp, built, rows_cave, rows_main, g_cave, g_main)
        self.assertEqual(refusals, 84)
        self.assertEqual(rollbacks, 8)
        res, _ = emu_ddxbase_fx2.run_all_tests(cp)
        self.assertEqual(len(res), 21)


if __name__ == "__main__":
    unittest.main()
