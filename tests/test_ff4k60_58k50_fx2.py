"""Tests for ILME-FX2 1.01 Wave 4.1 volatile RAM-only ff4k60_58k50 helpers.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
CT6_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_DIR = CT6_DIR / "helper_fx2"
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
CONTRIB_DIR = REPO / "contrib/fx2/ff4k60_58k50"
MAX_SO_BYTES = 65520

EXPECTED_STEPS = ("FC16", "FC17", "FK16", "FK17", "FM19", "FM20", "FU36", "FU37", "FU38")
FORBIDDEN_PATTERNS = (
    re.compile("/" + "Users/"),
    re.compile(r"\." + "paradev"),
    re.compile("D08D60" + "1F53D9"),
)


def _fx2_cp_path() -> Path | None:
    dev = os.environ.get("FX2_FW_DEV")
    if dev:
        p = Path(dev) / "nflasha8_unpacked/cpapp-b.bin"
        if p.is_file():
            return p
    return None


def test_helpers_present_pinned_and_within_budget():
    sys.path.insert(0, str(CT6_DIR))
    import fx2_run  # noqa: E402

    for step in EXPECTED_STEPS:
        assert step in fx2_run.WRITE_STEPS, f"missing WRITE_STEPS[{step}]"
        name, sha, desc = fx2_run.WRITE_STEPS[step]
        assert fx2_run.PINS[step] == (name, sha)
        assert step in fx2_run.LEVELS
        so = HELPER_DIR / name
        assert so.is_file(), f"missing {so}"
        raw = so.read_bytes()
        assert len(raw) <= MAX_SO_BYTES, f"{name}: {len(raw)} > {MAX_SO_BYTES}"
        assert hashlib.sha256(raw).hexdigest() == sha, f"{name} sha256 mismatch"
        if step in ("FC16", "FK16", "FM19", "FU36", "FU37"):
            assert "OFFLINE-EMULATED ONLY" in desc


def test_fx2_apply_plans_and_kit_options():
    sys.path.insert(0, str(CT6_DIR))
    import fx2_apply  # noqa: E402

    assert fx2_apply.STEPS["ff4k60-58k50"] == ("FC16", "FK16", "FM19", "FU37")
    assert fx2_apply.STEPS["putback-ff4k60-58k50"] == ("FU38", "FM20", "FK17", "FC17")
    assert "ff4k60-58k50" in fx2_apply.TESTS

    opts = json.loads((REPO / "desktop/kit_options.json").read_text("utf-8"))
    action_args = [tuple(a["args"]) for a in opts["actions"]]
    assert ("ff4k60-58k50",) in action_args
    assert ("putback-ff4k60-58k50",) in action_args


def test_designs_and_metadata_well_formed():
    cave = json.loads((DESIGNS_DIR / "ff4k60_58k50_fx2_cave_v1.json").read_text("utf-8"))
    commit = json.loads((DESIGNS_DIR / "ff4k60_58k50_fx2_commit_v1.json").read_text("utf-8"))
    summary = json.loads((CONTRIB_DIR / "summary.json").read_text("utf-8"))

    assert cave["design"] == "ff4k60_58k50_fx2_cave_v1"
    assert cave["kind"] == "ram_spans"
    assert commit["design"] == "ff4k60_58k50_fx2_commit_v1"
    assert commit["kind"] == "ram_words"
    assert commit["summary"]["nvram_writes"] == 0
    assert summary["cave_count"] == 49
    assert summary["arm32_emu_checks"] == "10/10 PASS (0 failures)"
    assert summary["elf_checks"] == "7/7 PASS"
    assert "OFFLINE-EMULATED ONLY" in summary["status"]


def test_no_local_path_or_serial_leaks():
    paths = list(CONTRIB_DIR.rglob("*")) + [
        DESIGNS_DIR / "ff4k60_58k50_fx2_cave_v1.json",
        DESIGNS_DIR / "ff4k60_58k50_fx2_commit_v1.json",
        DESIGNS_DIR / "og35k_mpr_av_fx2_v1.json",
        DESIGNS_DIR / "extfmt_fx2_v1.json",
        REPO / "macos/ff4k60_58k50_apply.command",
        REPO / "macos/ff4k60_58k50_putback.command",
        REPO / "linux/ff4k60_58k50_apply.sh",
        REPO / "linux/ff4k60_58k50_putback.sh",
        REPO / "windows/ff4k60_58k50_apply.cmd",
        REPO / "windows/ff4k60_58k50_putback.cmd",
    ]
    for step in EXPECTED_STEPS:
        paths.append(HELPER_DIR / f"libJit_fx2_{step}.so")

    for p in paths:
        if not p.is_file():
            continue
        blob = p.read_bytes()
        for pat in FORBIDDEN_PATTERNS:
            assert not pat.search(blob.decode("latin-1")), f"leak {pat.pattern} in {p}"


def test_arm32_emu_cp_fx2_passes():
    cp = _fx2_cp_path()
    if cp is None:
        pytest.skip("FX2_FW_DEV not set")
    proc = subprocess.run(
        [sys.executable, str(CONTRIB_DIR / "emu_cp_fx2.py"), str(cp)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "SUMMARY: 10/10 PASS (0 failures)" in proc.stdout
