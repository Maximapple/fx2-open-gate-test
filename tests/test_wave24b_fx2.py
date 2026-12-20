import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx2_apply as A
import fx2_run as R

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    needed = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    needed += 1
    return needed


class Wave24BFx2Tests(unittest.TestCase):
    def test_libs_pinned_clean_and_unique_levels(self):
        entries = [
            ("HL16", "libJit_fx2_histlvl_apply.so", "9c518940a910270947c8faba37c301b0c15ac377b6bd67ecf3249f44161e1554", 0, "histlvl_fx2_v1"),
            ("HL17", "libJit_fx2_histlvl_putback.so", "d3e8dfc1dd6e29b3744247d8cc4c18459284965d14d10dd5f2dc1f4f2ac47f59", 0, "histlvl_fx2_v1"),
            ("DC16", "libJit_fx2_lcddcal_apply.so", "1c2bfb8a54e4ffbd304231d6f90a35cdbde11647d3a2d89d9b167ecd488dc391", 1, "lcddcal_fx2_v1"),
            ("DC17", "libJit_fx2_lcddcal_putback.so", "e8cd8b8f6dfa243b478cf7dc40c4547075020487a897052bd6ca3c83efeb4336", 1, "lcddcal_fx2_v1"),
            ("DP16", "libJit_fx2_dsqprot_apply.so", "57a20604dd39a9839cef9acdcb63d2972837caeb46dbe26f982ef0f99f1e304f", 1, "dsqprot_fx2_v1"),
            ("DP17", "libJit_fx2_dsqprot_putback.so", "e8ebea093b8f9b5bc68d5d68b0612148cb57abb18d5c48a2a8d8de6a2206972a", 1, "dsqprot_fx2_v1"),
        ]
        for step, fn, want_sha, want_needed, design in entries:
            b = (CT6 / "helper_fx2" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.PINS[step], (fn, want_sha))
            self.assertIn(step, R.LEVELS)
            matches = [k for k, v in R.LEVELS.items() if v == R.LEVELS[step]]
            self.assertEqual(matches, [step], f"level collision for {step}: {matches}")
            d = json.loads((ROOT / "windows/tools/modding/designs" / f"{design}.json").read_text())
            self.assertTrue(d["ram_only"])
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])

    def test_dsqprot_overlap_with_s16_documented_and_nr_overlap_honored(self):
        dp = json.loads((ROOT / "windows/tools/modding/designs/dsqprot_fx2_v1.json").read_text())
        self.assertTrue(dp["overlaps_lcd32dsq_fx2_v1"])
        self.assertIn("S16", dp["mutually_exclusive_with"])
        # Confirm video-nr-off intentionally omitted due to existing nrsoff_fx2_v1
        self.assertTrue((ROOT / "windows/tools/modding/designs/nrsoff_fx2_v1.json").is_file())
        self.assertNotIn("video-nr-off", A.STEPS)

    def test_cli_opt_in_dry_run(self):
        for cmd, step in (
            ("histogram-level-overlay", "HL16"),
            ("histogram-level-overlay-putback", "HL17"),
            ("lcd-display-cal", "DC16"),
            ("lcd-display-cal-putback", "DC17"),
            ("desqueeze-photo-protect", "DP16"),
            ("desqueeze-photo-protect-putback", "DP17"),
        ):
            self.assertEqual(A.STEPS[cmd], (step,))
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "fx2_apply.py"), cmd, "--dry-run"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn(step, r.stdout)

    def test_fx2_issue29_replug_app_code_no_keyerror(self):
        # rdD succeeded (no 'ok'/'outcome' keys, only 'header'/'ready'/'verdict')
        ok, detail = A.replug_step_ok("rdD", {
            "header": "fx2read fx2read_v5 rdhevc apply for ILME-FX2 1.01; RAM only",
            "ready": True,
            "verdict": "VERDICT READY (written and read back)",
        })
        self.assertTrue(ok)
        self.assertIn("VERDICT READY", detail)

        # rdD failed without 'outcome' key -> must NOT raise KeyError
        ok, detail = A.replug_step_ok("rdD", {
            "header": "fx2read fx2read_v5 rdhevc apply for ILME-FX2 1.01; RAM only",
            "ready": False,
            "verdict": "VERDICT NOT READY (see above)",
        })
        self.assertFalse(ok)
        self.assertIn("VERDICT NOT READY", detail)

        # Header mismatch refused even if ready=True
        ok, _ = A.replug_step_ok("s25D", {
            "header": "fx2read fx2read_v5 rdhevc apply for ILME-FX2 1.01; RAM only",
            "ready": True,
            "verdict": "VERDICT READY (written and read back)",
        })
        self.assertFalse(ok)

        # Normal write step semantics preserved
        ok, detail = A.replug_step_ok("L13", {"ok": True, "outcome": "DONE"})
        self.assertTrue(ok)
        self.assertEqual(detail, "outcome DONE")
        ok, detail = A.replug_step_ok("L13", {"ok": False, "outcome": "NOT DONE (everything put back)"})
        self.assertFalse(ok)
        self.assertIn("NOT DONE", detail)
        ok, detail = A.replug_step_ok("L13", None)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
