"""Binary proof tests that AWB Priority, PAL 25p HEVC 4:2:2, XAVC S-I HEVC 2560p,
and Cinema Line UI features (BIG6, Cine EI, Shutter Angle, Camera ID) are already
stock native or upstream in ILME-FX2 1.01.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import unittest
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx2_apply  # noqa: E402
import fx2_run  # noqa: E402

CPAPP_SHA256 = "eba723db657117a36d9593dacf640840aca893c0d6ee5d728de9d1996b8c5e29"
APPFW_SHA256 = "b111be7d3cc36bd031e8a67e36d2b870d6833c1c8326a5b26b72e1b38619a17f"
CP_BASE = 0x108000


def _find_fw_file(env_key: str, rels: tuple[str, ...]) -> Path:
    if os.environ.get(env_key):
        p = Path(os.environ[env_key])
        if p.is_file():
            return p
    if os.environ.get("FX2_FW"):
        fw = Path(os.environ["FX2_FW"])
        for rel in rels:
            cand = fw / rel
            if cand.is_file():
                return cand
    for base in (ROOT / "work/extracted/fx2_101/0700_part_image/dev", ROOT / "windows/work/extracted/fx2_101/0700_part_image/dev"):
        for rel in rels:
            cand = base / rel
            if cand.is_file():
                return cand
    raise AssertionError(f"Set FX2_FW or {env_key} to FX2 1.01 firmware directory")


class NativeUpstreamFx2Tests(unittest.TestCase):
    def test_awb_priority_is_stock_native_in_cpapp(self):
        cpapp = _find_fw_file("FX2_CPAPP_B", ("nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin", "cpapp-b.bin")).read_bytes()
        self.assertEqual(hashlib.sha256(cpapp).hexdigest(), CPAPP_SHA256)

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        ins_call = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(cpapp[0x240DC6 - CP_BASE:0x240DE0 - CP_BASE], 0x240DC6)]
        self.assertEqual(ins_call[0][1:], ("bl", "#0x47888c"))
        self.assertEqual(ins_call[1][1:], ("cmp", "r0, #4"))

        ins_get = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(cpapp[0x4788AC - CP_BASE:0x4788BC - CP_BASE], 0x4788AC)]
        self.assertEqual(ins_get[0][1:], ("bl", "#0x272524"))
        self.assertEqual(ins_get[1][1:], ("cmp", "r0, #3"))

        # 0x272524 decodes stored setting into AWB priority classes 0..4 via 5-word jump/value table at 0x272544
        tbl = struct.unpack_from("<5I", cpapp, 0x272544 - CP_BASE)
        self.assertEqual(tbl, (0, 1, 2, 4, 3))

    def test_pal25_hevc_422_and_ogfilesih2560_already_upstream(self):
        self.assertIn("rdD", fx2_run.APP_CODE_STEPS)
        self.assertIn("s25D", fx2_run.APP_CODE_STEPS)
        self.assertIn("O19", fx2_run.WRITE_STEPS)
        self.assertIn("O20", fx2_run.WRITE_STEPS)
        self.assertEqual(fx2_apply.HEVC_STEPS, ("rdD", "s25D"))
        self.assertEqual(fx2_apply.SI_HEVC["I19"], "O19")

        for step in ("rdD", "rdE", "s25D", "s25E", "O19", "O20"):
            fn, sha = fx2_run.PINS[step]
            p = CT6 / "helper_fx2" / fn
            self.assertTrue(p.is_file(), fn)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), sha)

        appfw = _find_fw_file("FX2_APPFW", ("nflasha15_unpacked/lib/appFw.so", "nflasha15/lib/appFw.so", "usr/lib/appFw.so", "appFw.so")).read_bytes()
        self.assertEqual(hashlib.sha256(appfw).hexdigest(), APPFW_SHA256)
        # Stock VPC=2 instructions patched by rdD (0x390fa3c) and s25D (0x390890c): both hold mov w0, #2 (0x52800040)
        self.assertEqual(struct.unpack_from("<I", appfw, 0x390FA3C)[0], 0x52800040)
        self.assertEqual(struct.unpack_from("<I", appfw, 0x390890C)[0], 0x52800040)

    def test_cinema_line_items_are_stock_native_in_appfw(self):
        appfw = _find_fw_file("FX2_APPFW", ("nflasha15_unpacked/lib/appFw.so", "nflasha15/lib/appFw.so", "usr/lib/appFw.so", "appFw.so")).read_bytes()
        self.assertEqual(hashlib.sha256(appfw).hexdigest(), APPFW_SHA256)

        import io
        ef = ELFFile(io.BytesIO(appfw))
        ro = ef.get_section_by_name(".rodata")
        ro_b = appfw[ro["sh_offset"]:ro["sh_offset"] + ro["sh_size"]]

        expected_markers = {
            "big6": (b"GUIDE_BIG6_FRAME_RATE", b"GUIDE_BIG6_FPS_SELECT"),
            "cineei": (b"No56_CineEIBaseISO", b"VAL_is_valid_support_setting_still_log_shooting_", b"extern_BKID_APP_EXTERN_BASE_ISO"),
            "shutterangle3": (b"No1577_BackgroundOfShutterAngleForMovieModeIcon", b"VAL_setting_mode_shutter_MODE_SHUTTER_ANGLE", b"VAL_setting_shutter_angle_SHUTTER_ANGLE_64F"),
            "camid": (b"BKID_APP_SETTING_XAVC_S_FILE_NAME_CAMID_CAMERA_ID", b"INFRA_NOTIFY_MOVIE_REC_REEL_NO_UPDATE", b"VAL_update_required_xavcs_file_name_reel_number_"),
        }
        for feat, markers in expected_markers.items():
            for m in markers:
                self.assertIn(m, ro_b, f"Missing native FX2 marker {m!r} for {feat}")


if __name__ == "__main__":
    unittest.main()
