"""Tests for FX2 1.01 RAM-only ARRI LogC4/AWG4 and RED Log3G10/RWG steps.

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

REPO = Path(__file__).resolve().parents[1]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
HELPER_FX2 = CT6 / "helper_fx2"
BUILD_SCRIPT = REPO / "contrib/fx2/arri_red_curves/build_arri_red_curves_fx2.py"
APPLY = CT6 / "fx2_apply.py"
RUNNER = CT6 / "fx2_run.py"

STEPS = ("LC16", "LC17", "AW16", "AW17", "LG16", "LG17", "RW16", "RW17")
DESIGNS = ("logc4_fx2_v1", "awg4_fx2_v1", "log3g10_fx2_v1", "rwg_fx2_v1")
FORMS = (
    "arri-look", "arri-look-putback",
    "red-look", "red-look-putback",
    "logc4", "logc4-putback",
    "awg4", "awg4-putback",
    "log3g10", "log3g10-putback",
    "rwg", "rwg-putback",
)
FORBIDDEN_MARKERS = (b"/" + b"Users/", b"." + b"paradev", b"D08D60" + b"1F53D9")


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_curve_libraries_elf_and_pins():
    runner = _load_mod(RUNNER, "fx2_run_test")
    builder = _load_mod(BUILD_SCRIPT, "build_arri_red_fx2_test")
    for step in STEPS:
        assert step in runner.WRITE_STEPS
        assert step in runner.PINS
        fname, pin_sha = runner.PINS[step]
        p = HELPER_FX2 / fname
        assert p.is_file(), f"missing {p}"
        data = p.read_bytes()
        assert len(data) <= 65520, f"{fname}: {len(data)} > 65520"
        assert hashlib.sha256(data).hexdigest() == pin_sha
        builder.audit_elf(p)
        with p.open("rb") as f:
            elf = ELFFile(f)
            dyn = elf.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")]
            assert needed == ["libsencore.so"], f"{fname}: {needed}"


def test_level_bases_no_collision():
    runner = _load_mod(RUNNER, "fx2_run_levels_test")
    assert len(runner.PREFIX_BASES.values()) == len(set(runner.PREFIX_BASES.values()))
    assert runner.PREFIX_BASES["LC"] == 5600
    assert runner.PREFIX_BASES["AW"] == 5700
    assert runner.PREFIX_BASES["LG"] == 5800
    assert runner.PREFIX_BASES["RW"] == 5900
    new_levels = {s: runner.LEVELS[s] for s in STEPS}
    assert len(new_levels.values()) == len(STEPS)
    other_levels = {v for k, v in runner.LEVELS.items() if k not in STEPS}
    assert not (set(new_levels.values()) & other_levels)
    for step in STEPS:
        assert runner.step_level(step) in ("16", "17")


def test_unicorn_emulation_all_steps():
    builder = _load_mod(BUILD_SCRIPT, "build_arri_red_fx2_emu")
    summary = builder.verify_all_in_unicorn()
    assert summary["passed_checks"] == 32


def test_selftest_and_dry_run():
    for step in STEPS:
        r = subprocess.run(
            [sys.executable, str(RUNNER), step, "--selftest"],
            capture_output=True, text=True, check=True,
        )
        assert "all checks passed" in r.stdout
    for form in FORMS:
        r_dry = subprocess.run(
            [sys.executable, str(APPLY), form, "--dry-run"],
            capture_output=True, text=True, check=True,
        )
        assert "OFFLINE-EMULATED ONLY" in r_dry.stdout
        r_st = subprocess.run(
            [sys.executable, str(APPLY), form, "--selftest"],
            capture_output=True, text=True, check=True,
        )
        assert "passed" in r_st.stdout.lower()


def test_desktop_and_launchers():
    opts = json.loads((REPO / "desktop/kit_options.json").read_text(encoding="utf8"))
    args_list = [tuple(a["args"]) for a in opts["actions"]]
    for form in ("arri-look", "arri-look-putback", "red-look", "red-look-putback"):
        assert (form,) in args_list
    for fn in ("arri_look_apply", "arri_look_putback", "red_look_apply", "red_look_putback"):
        mac = REPO / f"macos/{fn}.command"
        win = REPO / f"windows/{fn}.cmd"
        assert mac.is_file() and win.is_file()
        assert (mac.stat().st_mode & 0o111) != 0


def test_real_fx2_firmware_bytes():
    fw_dev = os.environ.get("FX2_FW_DEV")
    if not fw_dev:
        return
    cpapp_path = Path(fw_dev) / "nflasha8_unpacked/cpapp-b.bin"
    assert cpapp_path.is_file(), f"missing {cpapp_path}"
    cpapp = cpapp_path.read_bytes()
    builder = _load_mod(BUILD_SCRIPT, "build_arri_red_fx2_fw")
    assert hashlib.sha256(cpapp).hexdigest() == builder.FX2_CPAPP_SHA256
    cp_base = builder.CP_BASE

    bid, bramp, bsize = struct.unpack_from("<III", cpapp, builder.FX2_BK_DESC_ADDR - cp_base)
    assert (bid, bramp, bsize) == (0x02A4000D, 0x163952C, 0x7000)

    for name in ("logc4_fx2_v1", "log3g10_fx2_v1"):
        d = json.loads((DESIGNS_DIR / f"{name}.json").read_text(encoding="utf8"))
        assert len(d["sites"]) == 903
        assert len(d["guards"]) == 36
        for s in d["sites"]:
            off = int(s["ram_address"], 16) - cp_base
            assert cpapp[off : off + 4].hex() == s["old"]
        for g in d["guards"]:
            off = int(g["ram_address"], 16) - cp_base
            gb = bytes.fromhex(g["bytes"])
            assert cpapp[off : off + len(gb)] == gb


def test_zero_local_leaks():
    paths = [
        BUILD_SCRIPT,
        REPO / "contrib/fx2/arri_red_curves/README.md",
        REPO / "tests/test_arri_red_curves_fx2.py",
        REPO / "desktop/kit_options.json",
        REPO / "README.md",
        RUNNER,
        APPLY,
    ]
    paths += [DESIGNS_DIR / f"{name}.json" for name in DESIGNS]
    paths += [HELPER / f"expected_words_{name}.h" for name in DESIGNS]
    paths += [HELPER_FX2 / f"libJit_fx2_{step}.so" for step in STEPS]
    paths += [REPO / f"macos/{fn}.command" for fn in ("arri_look_apply", "arri_look_putback", "red_look_apply", "red_look_putback")]
    paths += [REPO / f"windows/{fn}.cmd" for fn in ("arri_look_apply", "arri_look_putback", "red_look_apply", "red_look_putback")]
    for p in paths:
        data = p.read_bytes()
        for marker in FORBIDDEN_MARKERS:
            assert marker not in data, f"leak {marker!r} found in {p}"
