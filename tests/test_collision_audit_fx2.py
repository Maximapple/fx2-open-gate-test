"""Collision audit for FX2 1.01 Wave 5 steps (LA16..17, NR36..38) across origin/main and fork branches.

Ensures no new Wave 5 step collides in level number or case-insensitive .so filename
with any existing step on origin/main or the sibling fork/feat/* branches.
"""
from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx2_run  # noqa: E402

WAVE5_STEPS = {"LA16", "LA17", "NR36", "NR37", "NR38"}
WAVE5_EXPECTED_LEVELS = {
    "LA16": 3416,
    "LA17": 3417,
    "NR36": 3536,
    "NR37": 3537,
    "NR38": 3538,
}
SIBLING_REFS = (
    "origin/main",
    "fork/feat/cardspeed400-fx2",
    "fork/feat/ddxbase-fx2",
    "fork/feat/ibisroll-fx2",
    "fork/feat/wave1-bundle-fx2",
    "fork/feat/wave2-quickwin-fx2",
    "fork/feat/wave3-video-fx2",
    "fork/feat/xml3x2-fx2",
)


def _extract_branch_steps(ref: str) -> tuple[dict[str, str], dict[str, int]]:
    src = subprocess.check_output(
        ["git", "-C", str(ROOT), "show", f"{ref}:windows/tools/camera_tests/CT6_memory_read_check/fx2_run.py"],
        text=True,
    )
    ns: dict = {}
    exec(
        compile(
            "import re\n"
            + "\n".join([
                src[src.index("PINS = "):src.index("WRITE_STEPS = ")],
                src[src.index("WRITE_STEPS = "):src.index("def write_result")],
            ]),
            f"{ref}:fx2_run.py",
            "exec",
        ),
        ns,
    )
    # Note: legacy code stops before APP_CODE_STEPS? Check if PINS/LEVELS populated
    pins = {k: v[0] for k, v in ns["PINS"].items()}
    levels = dict(ns["LEVELS"])
    return pins, levels


class CollisionAuditFx2Tests(unittest.TestCase):
    def test_wave5_step_levels_and_disjointness_on_head(self):
        self.assertEqual(WAVE5_STEPS - set(fx2_run.WRITE_STEPS), set())
        for step, want_lvl in WAVE5_EXPECTED_LEVELS.items():
            self.assertEqual(fx2_run.LEVELS[step], want_lvl)

        # Every existing non-Wave5 step level & case-insensitive .so filename is disjoint from Wave 5
        other_levels = {k: v for k, v in fx2_run.LEVELS.items() if k not in WAVE5_STEPS}
        other_sos = {v[0].lower(): k for k, v in fx2_run.PINS.items() if k not in WAVE5_STEPS}

        for step in WAVE5_STEPS:
            lvl = fx2_run.LEVELS[step]
            so_low = fx2_run.PINS[step][0].lower()
            collisions_lvl = [k for k, v in other_levels.items() if v == lvl]
            self.assertEqual(collisions_lvl, [], f"Level collision for {step} ({lvl}): {collisions_lvl}")
            self.assertNotIn(so_low, other_sos, f"Filename collision for {step}: {so_low}")

        # Helper .so filenames across the whole repo have unique case-insensitive basenames
        all_sos = [v[0].lower() for v in fx2_run.PINS.values()]
        self.assertEqual(len(all_sos), len(set(all_sos)))

    def test_wave5_disjoint_across_all_fork_branches(self):
        # Verify ref existence first via git for-each-ref
        present = set(
            subprocess.check_output(
                ["git", "-C", str(ROOT), "for-each-ref", "--format=%(refname:short)"],
                text=True,
            ).splitlines()
        )
        # Note: origin/main and fetched fork branches; inspect all present sibling refs
        checked = 0
        for ref in SIBLING_REFS:
            if ref not in present:
                continue
            checked += 1
            src = subprocess.check_output(
                ["git", "-C", str(ROOT), "show", f"{ref}:windows/tools/camera_tests/CT6_memory_read_check/fx2_run.py"],
                text=True,
            )
            # Parse all libJit_fx2_*.so references and step_level/PREFIX_BASES/LEVELS expressions safely
            branch_sos = {m.group(0).lower() for m in re.finditer(r"libJit_fx2_[A-Za-z0-9_]+\.so", src)}
            branch_keys = {m.group(1).lower() for m in re.finditer(r'"([A-Za-z0-9_]+)"\s*:\s*\("libJit_fx2_', src)}
            for step in WAVE5_STEPS:
                so_low = fx2_run.PINS[step][0].lower()
                self.assertNotIn(so_low, branch_sos, f"{step} filename {so_low} collides with {ref}")
                self.assertNotIn(step.lower(), branch_keys, f"{step} key collides with {ref}")

            # Check prefix bases in branch
            m_bases = re.search(r"PREFIX_BASES\s*=\s*\{([^}]+)\}", src)
            if not m_bases:
                m_bases = re.search(r"LEVELS\.update\(\{k:\s*\{([^}]+)\}", src)
            if m_bases:
                bases = {int(v) for v in re.findall(r":\s*(\d+)", m_bases.group(1))}
                self.assertNotIn(3400, bases, f"LA base 3400 already used on {ref}")
                self.assertNotIn(3500, bases, f"NR base 3500 already used on {ref}")

        self.assertGreaterEqual(checked, 1, "At least one reference branch must be present for audit")


if __name__ == "__main__":
    unittest.main()
