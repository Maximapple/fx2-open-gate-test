import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "windows/tools/camera_tests/CT6_memory_read_check"))
import fx2_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import fx2_run  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/cardspeed_off_fx2_v1.json"
CONTRIB_DESIGN = ROOT / "contrib/fx2/cardspeed/cardspeed_off_fx2_v1.json"


class CardSpeedFx2Tests(unittest.TestCase):
    def test_libraries_are_present_and_pinned(self):
        for step, lvl in (("F18", 918), ("F19", 919), ("F20", 920)):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            self.assertEqual(c.sha256((fx2_run.S3 / name).read_bytes()), sha, step)
            self.assertEqual(fx2_run.LEVELS[step], lvl)
            self.assertIn(step, fx2_run.PINS)

    def test_design_is_two_nops_inside_guard_and_disjoint_from_cardspeed400(self):
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(d, json.loads(CONTRIB_DESIGN.read_text(encoding="utf8")))
        self.assertEqual(d["design"], "cardspeed_off_fx2_v1")
        self.assertEqual(d["build"], "fx2_101")
        g = int(d["guard"]["va"], 16)
        stock = bytes.fromhex(d["guard"]["stock"])
        self.assertEqual(len(stock), d["guard"]["len"])
        self.assertEqual(len(d["sites"]), 2)
        site_vas = set()
        for s in d["sites"]:
            va = int(s["va"], 16)
            site_vas.add(va)
            self.assertEqual(s["new"], "1f2003d5")
            self.assertEqual(s["stock"], "600200b9")
            self.assertTrue(g <= va and va + 4 <= g + len(stock))
            self.assertEqual(stock[va - g:va - g + 4].hex(), s["stock"])
        # Wave 1 cardspeed400 patches 0x105884 and 0x105894 inside RateCheck::GetMediaTransferRateInh: must stay untouched & guarded
        self.assertFalse(site_vas & {0x105884, 0x105894})
        self.assertTrue(g <= 0x105884 and 0x105894 + 4 <= g + len(stock))

    def test_plan_and_verdict_parsing(self):
        self.assertEqual(fx2_apply.STEPS["cardspeed-check"], ("F18",))
        self.assertEqual(fx2_apply.STEPS["cardspeed"], ("F18", "F19"))
        self.assertEqual(fx2_apply.STEPS["cardspeed-putback"], ("F20",))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["cardspeed"], True), ("F18", "F19"))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["apply"], True)[0], "check")
        prev = fx2_run.WHICH
        try:
            fx2_run.WHICH = "F18"
            f = fx2_run.write_result(
                b"readcheck 1 level 18\neuid 0\n== level 18 verdict: READY: ok\n== done, bytes written before this line: 50\n"
            )
            self.assertTrue(f["header_ok"] and f["complete"] and f["s3"]["ok"])
            self.assertEqual(f["s3"]["outcome"], "CHECK READY")
        finally:
            fx2_run.WHICH = prev

    def test_launchers_and_desktop_options(self):
        for name in ("cardspeed_check", "cardspeed_apply", "cardspeed_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file())
            self.assertTrue((ROOT / "linux" / (name + ".sh")).is_file())
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("cardspeed-check",), args)
        self.assertIn(("cardspeed",), args)
        self.assertIn(("cardspeed-putback",), args)
        boxes = [tuple(b["args"]) for b in d["boxes"]]
        self.assertIn(("--cardspeed",), boxes)

    def test_selftest_cardspeed_and_putback(self):
        script = str(ROOT / "windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py")
        for args in (["cardspeed-check"], ["cardspeed"], ["cardspeed-putback"],
                     ["og2560", "--ntsc", "--cardspeed"], ["putback-2560", "--ntsc", "--cardspeed"]):
            r = subprocess.run([sys.executable, "-I", "-B", script, *args, "--selftest"],
                               capture_output=True, text=True, encoding="utf8", errors="replace")
            self.assertEqual(r.returncode, 0, f"{args} failed:\n{r.stdout}\n{r.stderr}")

    @unittest.skipUnless(os.environ.get("FX2_LIBMPR"), "set FX2_LIBMPR to run ELF + Unicorn card-speed check")
    def test_emulate_cardspeed_with_firmware(self):
        libmpr = Path(os.environ["FX2_LIBMPR"])
        emu = ROOT / "contrib/fx2/cardspeed/emu_cs_fx2.py"
        h = ROOT / "contrib/fx2/cardspeed"
        r = subprocess.run([
            sys.executable, "-B", str(emu),
            str(DESIGN),
            str(h / "libJit_fx2_F18.so"),
            str(h / "libJit_fx2_F19.so"),
            str(h / "libJit_fx2_F20.so"),
            str(libmpr),
        ], capture_output=True, text=True, encoding="utf8", errors="replace")
        self.assertEqual(r.returncode, 0, f"emu_cs_fx2.py failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("all 29 checks passed", r.stdout)


if __name__ == "__main__":
    unittest.main()
