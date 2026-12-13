"""Offline tests for ILME-FX2 1.01 volatile Movie-only HsTypeToIndex & volatile og57cp (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
CONTRIB = ROOT / "contrib" / "fx2_volatile_og57cp"
DESIGNS = ROOT / "windows" / "tools" / "modding" / "designs"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6 / "helper"))
sys.path.insert(0, str(CT6 / "helper_fx2"))
sys.path.insert(0, str(CONTRIB))

import ct1_common as c  # noqa: E402
import fx2_apply  # noqa: E402
import fx2_run  # noqa: E402
import verify_volatile_hstype_fx2 as vvh  # noqa: E402


class VolatileHsTypeFx2Tests(unittest.TestCase):
    def test_libraries_pinned_elf_size_and_unique_levels(self):
        expected_steps = {
            "VH41": ("libJit_fx2_VH41.so", 6041),
            "VH42": ("libJit_fx2_VH42.so", 6042),
            "KV43": ("libJit_fx2_KV43.so", 6143),
            "KV44": ("libJit_fx2_KV44.so", 6144),
        }
        for step, (fname, lvl) in expected_steps.items():
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            self.assertEqual(name, fname)
            self.assertEqual(fx2_run.PINS[step], (name, sha))
            self.assertEqual(fx2_run.LEVELS[step], lvl)

            lib_s3 = fx2_run.S3 / name
            self.assertTrue(lib_s3.is_file(), f"missing {lib_s3}")
            raw = lib_s3.read_bytes()
            self.assertLessEqual(len(raw), 65520)
            self.assertEqual(c.sha256(raw), sha, step)

            with open(lib_s3, "rb") as f:
                ef = ELFFile(f)
                self.assertEqual(ef["e_machine"], "EM_AARCH64")
                self.assertEqual(ef["e_type"], "ET_DYN")
                dyn = ef.get_section_by_name(".dynamic")
                needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn else []
                soname = [t.soname for t in dyn.iter_tags("DT_SONAME")] if dyn else []
                self.assertEqual(needed, ["libsencore.so"], name)
                self.assertEqual(soname, ["libJit.so"], name)

        for step, (_, lvl) in expected_steps.items():
            owners = [k for k, v in fx2_run.LEVELS.items() if v == lvl]
            self.assertEqual(owners, [step])
        names = [v[0].lower() for v in fx2_run.PINS.values()]
        self.assertEqual(len(names), len(set(names)))

    def test_write_result_contract_for_new_steps(self):
        prev = fx2_run.WHICH
        try:
            for step, lvl in (("VH41", "41"), ("VH42", "42"), ("KV43", "43"), ("KV44", "44")):
                fx2_run.WHICH = step
                payload, mode = fx2_run.run_helper(b"")
                self.assertEqual(mode, "canned")
                facts = fx2_run.write_result(payload)
                self.assertTrue(facts["header_ok"], step)
                self.assertTrue(facts["complete"], step)
                self.assertTrue(facts["s3"]["ok"], step)
                self.assertEqual(facts["s3"]["outcome"], "DONE", step)
                self.assertIn(f"readcheck 1 level {lvl}", payload.decode())
        finally:
            fx2_run.WHICH = prev

    def test_forms_launchers_and_kit_options(self):
        self.assertEqual(fx2_apply.STEPS["vol-hstype"], ("VH41",))
        self.assertEqual(fx2_apply.STEPS["vol-hstype-putback"], ("VH42",))
        self.assertEqual(fx2_apply.STEPS["og57-vol"], ("L13", "K5", "KV43", "K19", "S16"))
        self.assertEqual(fx2_apply.STEPS["putback-57-vol"], ("S17", "K20", "KV44", "K6", "L14"))
        self.assertEqual(fx2_apply.STEPS["og57si-vol"], ("L13", "K5", "KV43", "K19", "G19", "S16"))
        self.assertEqual(fx2_apply.STEPS["putback-57si-vol"], ("S17", "G20", "K20", "KV44", "K6", "L14"))

        for stem in (
            "open_gate_5760x3840_volatile",
            "open_gate_putback_5760x3840_volatile",
            "vol_hstype_apply",
            "vol_hstype_putback",
        ):
            mac = ROOT / "macos" / f"{stem}.command"
            win = ROOT / "windows" / f"{stem}.cmd"
            self.assertTrue(mac.is_file() and os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file() and b"\r\n" in win.read_bytes(), win)

        opts = json.loads((ROOT / "desktop" / "kit_options.json").read_text(encoding="utf8"))
        by_name = {entry["name"]: entry for entry in opts["actions"]}
        for label, arg in (
            ("5.7K volatile (zero NVRAM write)", "og57-vol"),
            ("Volatile HsTypeToIndex (.text only)", "vol-hstype"),
        ):
            self.assertEqual(by_name[label]["args"], [arg])
            self.assertIn("OFFLINE-EMULATED ONLY", by_name[label]["text"])
        self.assertEqual(by_name["Put back 5.7K volatile"]["args"], ["putback-57-vol"])
        self.assertEqual(by_name["Put back volatile HsTypeToIndex"]["args"], ["vol-hstype-putback"])

    def test_designs_disjoint_and_zero_nvram_writes(self):
        standalone = json.loads((DESIGNS / "volatile_hstype_fx2_101.json").read_text(encoding="utf8"))
        combined = json.loads((DESIGNS / "og57cp_volatile_fx2_v1.json").read_text(encoding="utf8"))
        vvh.verify_design_metadata(standalone, combined)
        text_spans = [(int(s["cp_address"], 16), 4) for s in standalone["sites"]]
        for jf in sorted(DESIGNS.glob("*.json")):
            if jf.name in ("volatile_hstype_fx2_101.json", "og57cp_volatile_fx2_v1.json"):
                continue
            data = json.loads(jf.read_text(encoding="utf8"))
            sites = data.get("sites", [])
            if isinstance(sites, list):
                for s in sites:
                    if isinstance(s, dict) and "cp_address" in s:
                        a = int(s["cp_address"], 16)
                        self.assertFalse(any(a < span_a + n and span_a < a + 4 for span_a, n in text_spans), f"{jf.name} overlaps {a:#x}")

    def test_run_and_apply_selftests(self):
        for step in ("VH41", "VH42", "KV43", "KV44"):
            subprocess.run(
                [sys.executable, "-B", str(CT6 / "fx2_run.py"), step, "--selftest"],
                capture_output=True,
                text=True,
                check=True,
            )
        for form in ("vol-hstype", "vol-hstype-putback", "og57-vol", "putback-57-vol", "og57si-vol", "putback-57si-vol"):
            for flag in ("--selftest", "--dry-run"):
                subprocess.run(
                    [sys.executable, "-B", str(CT6 / "fx2_apply.py"), form, flag],
                    capture_output=True,
                    text=True,
                    check=True,
                )

    def test_unicorn_emulation_and_repro(self):
        standalone = json.loads((DESIGNS / "volatile_hstype_fx2_101.json").read_text(encoding="utf8"))
        combined = json.loads((DESIGNS / "og57cp_volatile_fx2_v1.json").read_text(encoding="utf8"))
        cp_path = vvh.find_cpapp(None)
        cp_bytes = cp_path.read_bytes() if cp_path is not None else None
        if cp_bytes is not None:
            vvh.verify_firmware_and_designs(cp_bytes, standalone, combined)
            res = vvh.verify_thumb_behavior(cp_bytes, standalone)
            self.assertEqual(res["movie_cases"], 48)
            self.assertEqual(res["hd_still_cases"], 72)
        cases = vvh.verify_arm64_helpers(fx2_run.S3, cp_bytes, standalone, combined)
        self.assertEqual(cases, 14)
        vvh.verify_reproducible_builds(fx2_run.S3)


if __name__ == "__main__":
    unittest.main()
