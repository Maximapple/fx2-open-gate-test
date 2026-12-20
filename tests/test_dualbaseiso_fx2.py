"""Offline tests for FX2 1.01 dualbaseiso_fx2_v1 (800 <-> 4000 toggle).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DESIGN_PATH = ROOT / "windows/tools/modding/designs/dualbaseiso_fx2_v1.json"
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper_fx2"
CONTRIB = ROOT / "contrib/fx2/dualbaseiso"

EXPECTED_SHA = {
    "libJit_fx2_q36.so": (17192, "b63e520ef945378df3ad49df2878e9f22315922e40c9e81b5ace7eb68cceeb2f"),
    "libJit_fx2_q37.so": (18744, "13d83a5cfd1629368de7f089334f2a8f24bc937829f352aa75f0146074449898"),
    "libJit_fx2_q38.so": (18776, "c591f2b2c144c39952df8bf02c4d54f1fddd4e41f0e074d69d128f3dcb63d8de"),
}


def test_design_metadata():
    d = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    assert d["design"] == "dualbaseiso_fx2_v1"
    assert d["build"] == "fx2_101"
    assert d["artifact_sha256"]["appFw.so"] == "b111be7d3cc36bd031e8a67e36d2b870d6833c1c8326a5b26b72e1b38619a17f"
    assert len(d["patches"]) > 0


def test_pinned_helper_libs():
    for name, (sz, sha) in EXPECTED_SHA.items():
        p = HELPER / name
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert len(raw) == sz, f"{name} size mismatch"
        assert hashlib.sha256(raw).hexdigest() == sha, f"{name} sha mismatch"


def test_zero_leaks():
    forbidden = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")
    for p in (
        DESIGN_PATH,
        CONTRIB / "README.md",
        CONTRIB / "build_dualbaseiso.py",
        CONTRIB / "expected_pb_dualbaseiso_fx2_v1.h",
        CONTRIB / "dualbaseiso_fx2_v1.json",
        *(HELPER / n for n in EXPECTED_SHA),
    ):
        raw = p.read_bytes()
        for tok in forbidden:
            assert tok not in raw, f"leak {tok!r} in {p}"


def test_unicorn_roundtrip():
    appfw = os.environ.get("FX2_APPFW")
    if not appfw or not Path(appfw).is_file():
        pytest.skip("set FX2_APPFW to run live Unicorn emulation against appFw.so")
    sys.path.insert(0, str(CONTRIB))
    import build_dualbaseiso as B  # noqa: E402

    z = Path(appfw).read_bytes()
    cave_new, _, hook_specs, _, _, _ = B.build_artifacts(z)
    built = {
        f"q{lv}": (
            HELPER / f"libJit_fx2_q{lv}.so",
            EXPECTED_SHA[f"libJit_fx2_q{lv}.so"][1],
            EXPECTED_SHA[f"libJit_fx2_q{lv}.so"][0],
        )
        for lv in (36, 37, 38)
    }
    log = []
    B.emu_logic(z, cave_new, hook_specs, log)
    B.emu_elf(z, built, cave_new, hook_specs, log)
    assert len(log) == 2 and all(x.startswith("PASS ") for x in log)
