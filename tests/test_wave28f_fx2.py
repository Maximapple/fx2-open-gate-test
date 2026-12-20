import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx2_run as R
import fx2_apply as A

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    n = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    n += 1
    return n


class Wave28FFx2Tests(unittest.TestCase):
    def test_hfr_fallback_pinned_clean_and_wired(self):
        entries = [
            ("HF16", "libJit_fx2_hfr_cp_apply.so", "00193b82e5d0b939cd1194dfda25909cd1eda6fa02d78e81808c5eab7762bc62", 1),
            ("HF17", "libJit_fx2_hfr_cp_putback.so", "11a74d0d733630ee4bb4633d96b8db62bca913fb42a9bd76e2102bcd9f73784e", 1),
            ("HM16", "libJit_fx2_hfr_mpr_apply.so", "14d3a578de1e6e7d277839ea8c7305e71898b4d0ced987c49135f3b200b5808d", 0),
            ("HM17", "libJit_fx2_hfr_mpr_putback.so", "29f9c8a9c1591498f74327c2ffe659e099bf456fbf71d04bf9b47cddce6c3332", 0),
        ]
        for step, fn, want_sha, want_needed in entries:
            b = (CT6 / "helper_fx2" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.WRITE_STEPS[step][:2], (fn, want_sha))
            self.assertEqual(R.PINS[step], (fn, want_sha))
        for step, want_lvl in (("HF16", 8716), ("HF17", 8717), ("HM16", 8726), ("HM17", 8727)):
            self.assertEqual(R.LEVELS[step], want_lvl)
            self.assertEqual([k for k, v in R.LEVELS.items() if v == want_lvl], [step])
            self.assertEqual(R.STEP_LEVEL_NUM[step], str(want_lvl))
        self.assertEqual(A.STEPS["hfr-fallback"], ("HF16", "HM16"))
        self.assertEqual(A.STEPS["hfr-fallback-putback"], ("HM17", "HF17"))


if __name__ == "__main__":
    unittest.main()
