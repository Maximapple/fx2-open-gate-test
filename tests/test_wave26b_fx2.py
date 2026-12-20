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


class Wave26BFx2Tests(unittest.TestCase):
    def test_rt300_and_ibisroll_pinned_clean_and_wired(self):
        entries = [
            ("RT16", "libJit_fx2_rt300_apply.so", "408e71fb643ac4f4c9f5c1d9650d2ca4a2e5664c099ce7a57a1aad72d5f7ad07", 0),
            ("RT17", "libJit_fx2_rt300_putback.so", "37c6cca7d09efb7bec1db0eccb0ae318f03a99dadca2652a781b5d257b490b56", 0),
            ("IR16", "libJit_fx2_ibisroll_apply.so", "c4a8e00db9438f63d6e83b0f427466bdc51d2fc5d6233a2dbdd68f4974ea8f1a", 1),
            ("IR17", "libJit_fx2_ibisroll_putback.so", "7b2281a1a50f4a43470b4ac5808fb80d324646c1cfdc16e26291b76a4d33a69f", 1),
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
        self.assertEqual(A.STEPS["og-remaintime-300m"], ("RT16",))
        self.assertEqual(A.STEPS["og-remaintime-300m-putback"], ("RT17",))
        self.assertEqual(A.STEPS["ibis-roll-lock"], ("IR16",))
        self.assertEqual(A.STEPS["ibis-roll-lock-putback"], ("IR17",))


if __name__ == "__main__":
    unittest.main()
