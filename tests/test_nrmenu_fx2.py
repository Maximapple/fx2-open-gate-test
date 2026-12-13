"""Offline AArch64 Unicorn + real FX2 1.01 appFw.so / libObj.so emulation tests for nrmenu_fx2_v1 (NR36/NR37/NR38).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X21,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HFX = CT6 / "helper_fx2"
DES = ROOT / "windows/tools/modding/designs"
DESIGN = DES / "nrmenu_fx2_v1.json"
HEADER = CT6 / "helper_pp/expected_pb_nrmenu_fx2_v1.h"

sys.path.insert(0, str(CT6))
import fx2_apply  # noqa: E402
import fx2_run  # noqa: E402
sys.path.insert(0, str(CT6 / "helper"))
import ct1_common as c  # noqa: E402

MAX_LIB_BYTES = 65520
EXPECTED_APPFW_SHA256 = "b111be7d3cc36bd031e8a67e36d2b870d6833c1c8326a5b26b72e1b38619a17f"
EXPECTED_LIBOBJ_SHA256 = "2ef6ae63d2c9eae79be828fe7c1a86547524899017d12ffbc180adb966c73cbe"

LINE_NRV = 0x018F6380
LINE_NRS = 0x01F43380
APPFW_DLSYM = 0x1991230
APPFW_SYSMODE = 0x2BE6B60
LIBOBJ_INST = 0x174F7C
LIBOBJ_MKTEXT = 0x1245A0
LIBOBJ_IMPL = 0x2EC9A8

SEG1_BASE = 0x5950000
SEG1_LEN = 0x160000


def _align_up(x: int, page: int = 0x1000) -> int:
    return (x + page - 1) & ~(page - 1)


def _find_fw_lib(env_var: str, name: str) -> Path:
    if os.environ.get(env_var):
        p = Path(os.environ[env_var])
        if p.is_file():
            return p
    if os.environ.get("FX2_FW"):
        fw = Path(os.environ["FX2_FW"])
        for rel in (f"nflasha15_unpacked/lib/{name}", f"nflasha15/lib/{name}", f"usr/lib/{name}", f"lib/{name}", name):
            if (fw / rel).is_file():
                return fw / rel
    for base in (ROOT / "work/extracted/fx2_101/0700_part_image/dev", ROOT / "windows/work/extracted/fx2_101/0700_part_image/dev"):
        for rel in (f"nflasha15_unpacked/lib/{name}", f"nflasha15/lib/{name}", name):
            if (base / rel).is_file():
                return base / rel
    raise AssertionError(f"Set FX2_FW or {env_var} to FX2 1.01 firmware directory")


def _build_sparse_appfw(design: dict) -> tuple[bytearray, bytearray, dict[int, int]]:
    seg0 = bytearray(0x4060000)
    seg0[0:16] = bytes.fromhex(design["s0_guards"][0]["bytes"])
    for g in design["s0_guards"]:
        if int(g["va"], 16) != 0:
            off = int(g["va"], 16)
            b = bytes.fromhex(g["bytes"])
            seg0[off:off + len(b)] = b
    for p in design["s0_patches"]:
        off = int(p["va"], 16)
        b = bytes.fromhex(p["old"])
        seg0[off:off + len(b)] = b

    seg1 = bytearray(SEG1_LEN)
    for g in design["ds_guards"]:
        off = int(g["va"], 16) - SEG1_BASE
        b = bytes.fromhex(g["bytes"])
        seg1[off:off + len(b)] = b
    for p in design["ds_patches"]:
        off = int(p["va"], 16) - SEG1_BASE
        b = bytes.fromhex(p["old"])
        seg1[off:off + len(b)] = b
    for lb in design["label_slots"]:
        off = int(lb["va"], 16) - SEG1_BASE
        b = bytes.fromhex(lb["old"])
        seg1[off:off + len(b)] = b

    ptrs = {int(ptr["va"], 16): int(ptr["old_target"], 16) for ptr in design["pointers"]}
    return seg0, seg1, ptrs


def _run_pb_elf(
    lib_path: Path,
    seg0: bytearray,
    seg1: bytearray,
    ptr_targets: dict[int, int],
    tree_vals: dict[int, int],
    *,
    include_maps: bool = True,
    fail_pwrite_nth: int | None = None,
    extra_maps: dict[int, bytearray] | None = None,
) -> tuple[str, int]:
    raw = lib_path.read_bytes()
    ef = ELFFile(io.BytesIO(raw))

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

    lib_base = 0x40000000
    app_base = 0x10000000
    seg1_va = app_base + SEG1_BASE

    max_v = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    uc.mem_map(lib_base, _align_up(max_v + 0x10000))
    for s in ef.iter_segments():
        if s["p_type"] == "PT_LOAD":
            uc.mem_write(lib_base + s["p_vaddr"], s.data())

    rela = ef.get_section_by_name(".rela.dyn")
    if rela is not None:
        for rel in rela.iter_relocations():
            if rel["r_info_type"] == 1027:
                uc.mem_write(lib_base + rel["r_offset"], struct.pack("<Q", lib_base + rel["r_addend"]))

    uc.mem_map(app_base, _align_up(len(seg0)))
    uc.mem_write(app_base, bytes(seg0))
    uc.mem_map(seg1_va, _align_up(len(seg1)))
    uc.mem_write(seg1_va, bytes(seg1))
    for va, tgt in ptr_targets.items():
        val = (app_base + tgt) if tgt < 0x10000000 else tgt
        uc.mem_write(app_base + va, struct.pack("<Q", val))

    tree_base = 0x60000000
    uc.mem_map(app_base + 0x7CB7000, 0x2000)
    uc.mem_map(tree_base, 0x2000)
    node_addrs = {0x021600D5: tree_base + 0x100, 0x021600D6: tree_base + 0x200}
    uc.mem_write(app_base + 0x7CB7870 + 0x10, struct.pack("<Q", node_addrs[0x021600D5]))
    uc.mem_write(node_addrs[0x021600D5] + 0x10, struct.pack("<QQII", 0, node_addrs[0x021600D6], 0x021600D5, tree_vals[0x021600D5]))
    uc.mem_write(node_addrs[0x021600D6] + 0x10, struct.pack("<QQII", 0, 0, 0x021600D6, tree_vals[0x021600D6]))

    # Persist anonymous mmap pages (code block + data page) across NR37 -> NR36 -> NR38 runs without overlap
    mapped_regions: list[tuple[int, int]] = []
    if extra_maps:
        for addr, blob in sorted(extra_maps.items()):
            sz = _align_up(len(blob))
            assert not any(addr < ea + esz and ea < addr + sz for ea, esz in mapped_regions)
            uc.mem_map(addr, sz)
            uc.mem_write(addr, bytes(blob))
            mapped_regions.append((addr, sz))
    mmap_next = [max([0x70000000] + [ea + esz + 0x1000 for ea, esz in mapped_regions])]

    if include_maps:
        maps_text = (
            f"{app_base:x}-{app_base + 0x4F5B000:x} r-xp 00000000 00:00 0 /usr/lib/appFw.so\n"
            f"{seg1_va:x}-{seg1_va + len(seg1):x} rw-p {SEG1_BASE - 0x10000:08x} 00:00 0 /usr/lib/appFw.so\n"
        ).encode("ascii")
    else:
        maps_text = b"7f000000-7f010000 r-xp 00000000 00:00 0 /usr/lib/libsencore.so\n"

    fds: dict[int, dict] = {}
    next_fd = [10]
    pwrite_count = [0]
    out_chunks: list[bytes] = []
    halt_addr = 0x50000000
    uc.mem_map(halt_addr, 0x1000)
    stack_base = 0x51000000
    uc.mem_map(stack_base, 0x20000)
    uc.reg_write(UC_ARM64_REG_SP, stack_base + 0x1F000)

    def _hook_intr(uc_, intno, _):
        if intno != 2:
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        x0 = uc_.reg_read(UC_ARM64_REG_X0)
        x1 = uc_.reg_read(UC_ARM64_REG_X1)
        x2 = uc_.reg_read(UC_ARM64_REG_X2)
        x3 = uc_.reg_read(UC_ARM64_REG_X3)

        if nr == 56:
            raw_p = bytearray()
            while True:
                b = bytes(uc_.mem_read(x1 + len(raw_p), 1))
                if b == b"\x00" or len(raw_p) > 256:
                    break
                raw_p.extend(b)
            path = raw_p.decode("latin1")
            if path in ("/proc/self/maps", "/proc/self/mem") or path.endswith("readcheck_result.txt"):
                fd = next_fd[0]
                next_fd[0] += 1
                fds[fd] = {"path": path, "pos": 0, "flags": x2}
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:
            fds.pop(x0, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 63:
            info = fds.get(x0)
            if info and info["path"] == "/proc/self/maps":
                pos = info["pos"]
                chunk = maps_text[pos:pos + x2]
                uc_.mem_write(x1, chunk)
                info["pos"] += len(chunk)
                uc_.reg_write(UC_ARM64_REG_X0, len(chunk))
            else:
                uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            if x0 in (1, 2) or (x0 in fds and fds[x0]["path"].endswith("readcheck_result.txt")):
                out_chunks.append(bytes(uc_.mem_read(x1, x2)))
            uc_.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 67:
            if x0 in fds and fds[x0]["path"] == "/proc/self/mem":
                try:
                    data = bytes(uc_.mem_read(x3, x2))
                    uc_.mem_write(x1, data)
                    uc_.reg_write(UC_ARM64_REG_X0, len(data))
                except Exception:
                    uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 68:
            if x0 in fds and fds[x0]["path"] == "/proc/self/mem" and (fds[x0]["flags"] & 3) != 0:
                pwrite_count[0] += 1
                if fail_pwrite_nth is not None and pwrite_count[0] == fail_pwrite_nth:
                    uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
                else:
                    try:
                        data = bytes(uc_.mem_read(x1, x2))
                        uc_.mem_write(x3, data)
                        uc_.reg_write(UC_ARM64_REG_X0, len(data))
                    except Exception:
                        uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 222:
            sz = _align_up(x1)
            addr = mmap_next[0]
            assert not any(addr < ea + esz and ea < addr + sz for ea, esz in mapped_regions)
            mmap_next[0] += sz + 0x1000
            uc_.mem_map(addr, sz)
            mapped_regions.append((addr, sz))
            uc_.reg_write(UC_ARM64_REG_X0, addr)
        elif nr in (175, 215, 226):
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"Unexpected syscall {nr}")

    uc.hook_add(UC_HOOK_INTR, _hook_intr)
    init = ef.get_section_by_name(".init_array")
    for idx in range(init["sh_size"] // 8):
        fn = struct.unpack_from("<Q", uc.mem_read(lib_base + init["sh_addr"] + 8 * idx, 8))[0]
        if fn:
            uc.reg_write(UC_ARM64_REG_LR, halt_addr)
            uc.emu_start(fn, halt_addr, count=20_000_000)

    seg0[:] = uc.mem_read(app_base, len(seg0))
    seg1[:] = uc.mem_read(seg1_va, len(seg1))
    for va in ptr_targets:
        val = struct.unpack("<Q", uc.mem_read(app_base + va, 8))[0]
        ptr_targets[va] = (val - app_base) if app_base <= val < app_base + 0x10000000 else val
    tree_vals[0x021600D5] = struct.unpack("<I", uc.mem_read(node_addrs[0x021600D5] + 0x24, 4))[0]
    tree_vals[0x021600D6] = struct.unpack("<I", uc.mem_read(node_addrs[0x021600D6] + 0x24, 4))[0]
    if extra_maps is not None:
        for a, sz in mapped_regions:
            extra_maps[a] = bytearray(uc.mem_read(a, sz))
    return b"".join(out_chunks).decode("utf8", "replace"), pwrite_count[0]


class NrMenuFx2Tests(unittest.TestCase):
    def tearDown(self):
        fx2_run.use("check")

    def test_pins_levels_header_and_no_forbidden_refs(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        hdr = HEADER.read_text(encoding="utf8")
        self.assertEqual(design["design"], "nrmenu_fx2_v1")
        self.assertFalse(design["persistent_writes"])
        self.assertIn("OFFLINE-EMULATED ONLY", design["status"])
        self.assertIn('#define PB_DESIGN "nrmenu_fx2_v1"', hdr)

        for step in ("NR36", "NR37", "NR38"):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            p = HFX / name
            blob = p.read_bytes()
            self.assertLessEqual(len(blob), MAX_LIB_BYTES)
            self.assertEqual(c.sha256(blob), sha, step)
            for marker in (b"/" + b"Users/", b"." + b"paradev", b"camera_" + b"private", b"D08D601" + b"F53D9", b"/" + b"tmp/"):
                self.assertNotIn(marker, blob)
        self.assertEqual(fx2_run.LEVELS["NR36"], 3536)
        self.assertEqual(fx2_run.LEVELS["NR37"], 3537)
        self.assertEqual(fx2_run.LEVELS["NR38"], 3538)

        blk = bytes.fromhex(design["block"]["image"])
        for u in (0x01EBA1DC, 0x01F3E344, 0x01F655CC):
            self.assertNotIn(struct.pack("<I", u), blk)
        for bad_s in (b"/dev/pcidma", b"/setting/mode", b"ld.so.preload"):
            self.assertNotIn(bad_s, blk)

        ours = (
            [(int(p["file_off"], 16), len(bytes.fromhex(p["old"]))) for p in design["s0_patches"]]
            + [(int(p["file_off"], 16), len(bytes.fromhex(p["old"]))) for p in design["ds_patches"]]
            + [(int(lb["file_off"], 16), 4) for lb in design["label_slots"]]
            + [(int(pt["file_off"], 16), 8) for pt in design["pointers"]]
        )
        for g in design["s0_guards"]:
            go, gl = int(g["file_off"], 16), g["len"]
            self.assertEqual(go % 16, 0)
            self.assertLessEqual(gl, 16)
            for po, pl in ours:
                self.assertFalse(go < po + pl and po < go + gl)
        for jf in sorted(DES.glob("*.json")):
            if jf == DESIGN:
                continue
            other = json.loads(jf.read_text(encoding="utf8"))
            if other.get("target_library") != "appFw.so":
                continue
            for key in ("patches", "s0_patches", "ds_patches", "label_slots", "pointers"):
                for it in other.get(key, []):
                    oo = int(it["file_off"], 16)
                    ol = len(bytes.fromhex(it["old"])) if isinstance(it.get("old"), str) else (8 if key == "pointers" else int(it.get("length", 4)))
                    for po, pl in ours:
                        self.assertFalse(oo < po + pl and po < oo + ol, f"{jf.name} overlaps {po:#x}")

    def test_cli_launchers_and_kit_options(self):
        self.assertEqual(fx2_apply.STEPS["nrmenu-check"], ("NR36",))
        self.assertEqual(fx2_apply.STEPS["nrmenu"], ("NR36", "NR37"))
        self.assertEqual(fx2_apply.STEPS["nrmenu-putback"], ("NR38",))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["nrmenu"], True), ("check", "NR36", "NR37"))
        self.assertEqual(fx2_apply.plan_for(fx2_apply.STEPS["nrmenu-check"], False), ("NR36",))

        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        self.assertIn(["--nr-menu"], [b["args"] for b in ui["boxes"]])
        for act in (("nrmenu-check",), ("nrmenu",), ("nrmenu-putback",)):
            self.assertIn(act, [tuple(a["args"]) for a in ui["actions"]])
        for rel in ("macos/nrmenu_check.command", "macos/nrmenu_apply.command", "macos/nrmenu_putback.command",
                    "windows/nrmenu_check.cmd", "windows/nrmenu_apply.cmd", "windows/nrmenu_putback.cmd"):
            p = ROOT / rel
            self.assertTrue(p.is_file(), rel)
            if rel.endswith(".command"):
                self.assertTrue(os.access(p, os.X_OK), rel)

        for cmd in (["nrmenu", "--selftest"], ["nrmenu-putback", "--selftest"], ["nrmenu-check", "--selftest"],
                    ["nrmenu-check", "--dry-run"], ["nrmenu", "--dry-run"],
                    ["og2560", "--nr-menu", "--dry-run"], ["putback-2560", "--nr-menu", "--dry-run"]):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx2_apply.py"), *cmd],
                               capture_output=True, text=True, check=True)
            self.assertEqual(r.returncode, 0, cmd)

    def test_pb_block_async_nr_get_dma_commit_and_label_make(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        blob = bytearray(bytes.fromhex(design["block"]["image"]))
        entries = {k: int(v, 16) for k, v in design["block"]["entries"].items()}

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

        APP, LIBOBJ = 0x10000000, 0x20000000
        BLOCK, DATA_PG = 0x30000000, 0x31000000
        HEAP, DMM_PHYS = 0x32000000, 0x410000000
        STACK, HALT = 0x50000000, 0x60000000
        STUBS = 0x2F000000
        for a, sz in ((APP, 0x6000000), (LIBOBJ, 0x400000), (BLOCK, 0x4000),
                      (DATA_PG, 0x1000), (HEAP, 0x10000), (STACK, 0x20000), (HALT, 0x1000), (STUBS, 0x1000)):
            uc.mem_map(a, sz)

        struct.pack_into("<QQ", blob, 8, APP, DATA_PG)
        uc.mem_write(BLOCK, bytes(blob))
        for lb in design["label_slots"]:
            uc.mem_write(APP + int(lb["va"], 16), bytes.fromhex(lb["old"]))

        g_inst = struct.pack("<7I", 0x90000BC0, 0xF944D400, 0xF100001F, 0x90000BC0, 0x9126C000, 0x9A9F1000, 0xD65F03C0)
        g_mktext = struct.pack("<8I", 0xA9BB7BFD, 0x910003FD, 0xA90153F3, 0xAA0003F4, 0xAA0103E0, 0xA9025BF5, 0xAA0103F5, 0xAA0203F6)
        uc.mem_write(LIBOBJ + LIBOBJ_INST, g_inst)
        uc.mem_write(LIBOBJ + LIBOBJ_MKTEXT, g_mktext)
        uc.mem_write(LIBOBJ + LIBOBJ_IMPL, struct.pack("<Q", LIBOBJ + 0x300000))
        uc.mem_write(LIBOBJ + 0x300020, struct.pack("<Q", HEAP + 0x1000))

        sysmode_ptr = APP + 0x5E00000
        uc.mem_write(sysmode_ptr, struct.pack("<I", 3))
        uc.mem_write(APP + APPFW_SYSMODE, struct.pack("<III", 0x58000040, 0xD65F03C0, 0))
        uc.mem_write(APP + APPFW_SYSMODE + 8, struct.pack("<Q", sysmode_ptr))
        uc.mem_write(APP + APPFW_DLSYM, struct.pack("<I", 0xD65F03C0))
        for off in (0x00, 0x20, 0x40):
            uc.mem_write(STUBS + off, struct.pack("<I", 0xD65F03C0))
        uc.mem_write(LIBOBJ + LIBOBJ_MKTEXT + 0x20, struct.pack("<4I", 0xA94153F3, 0xA9425BF5, 0xA8C57BFD, 0xD65F03C0))

        cp_lines = {LINE_NRV: bytearray(64), LINE_NRS: bytearray(64)}
        stats = {"dma": 0, "alloc": 0, "open_devmem": 0, "labels": [], "mktext_calls": 0}
        next_label_id = [0x01001000]
        next_fd = [20]
        pm_fds: set[int] = set()

        def hook_code(u, addr, _sz, _):
            if addr == APP + APPFW_DLSYM:
                p_name = u.reg_read(UC_ARM64_REG_X1)
                raw_s = bytearray()
                while len(raw_s) < 96:
                    ch = u.mem_read(p_name + len(raw_s), 1)[0]
                    if ch == 0:
                        break
                    raw_s.append(ch)
                s = raw_s.decode("ascii")
                u.reg_write(UC_ARM64_REG_X0, {
                    "_Z9dmm_allocjPj": STUBS + 0x00,
                    "_Z8dmm_freej": STUBS + 0x20,
                    "sen_dma_transfer": STUBS + 0x40,
                    "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv": LIBOBJ + LIBOBJ_INST,
                }.get(s, 0))
            elif addr == STUBS + 0x00:
                stats["alloc"] += 1
                u.mem_write(u.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 77))
                u.reg_write(UC_ARM64_REG_X0, DMM_PHYS)
            elif addr == STUBS + 0x20:
                stats["alloc"] -= 1
                u.reg_write(UC_ARM64_REG_X0, 0)
            elif addr == STUBS + 0x40:
                stats["dma"] += 1
                d, src, dst, sz = (u.reg_read(UC_ARM64_REG_X0 + i) for i in range(4))
                assert sz == 64
                if d == 0:
                    assert dst == DMM_PHYS and src in cp_lines
                    u.mem_write(HEAP, bytes(cp_lines[src]))
                elif d == 1:
                    assert src == DMM_PHYS and dst in cp_lines
                    cp_lines[dst][:] = bytes(u.mem_read(HEAP, 64))
                else:
                    raise AssertionError(f"bad dma dir {d}")
                u.reg_write(UC_ARM64_REG_X0, 0)
            elif addr == LIBOBJ + LIBOBJ_MKTEXT + 0x20:
                stats["mktext_calls"] += 1
                txt_ptr = u.reg_read(UC_ARM64_REG_X21)
                raw_s = bytearray()
                while len(raw_s) < 32:
                    ch = u.mem_read(txt_ptr + len(raw_s), 1)[0]
                    if ch == 0:
                        break
                    raw_s.append(ch)
                stats["labels"].append(raw_s.decode("ascii"))
                lid = next_label_id[0]
                next_label_id[0] += 1
                u.reg_write(UC_ARM64_REG_X0, lid)

        def hook_intr(u, _intno, _):
            nr = u.reg_read(UC_ARM64_REG_X8)
            x0, x1, x2, x3, x5 = (u.reg_read(UC_ARM64_REG_X0 + i) for i in (0, 1, 2, 3, 5))
            if nr == 56:
                raw_p = bytearray()
                while len(raw_p) < 128:
                    ch = u.mem_read(x1 + len(raw_p), 1)[0]
                    if ch == 0:
                        break
                    raw_p.append(ch)
                p = raw_p.decode("ascii")
                if p == "/dev/mem":
                    stats["open_devmem"] += 1
                    u.reg_write(UC_ARM64_REG_X0, 8)
                elif p == "/proc/self/mem":
                    fd = next_fd[0]
                    next_fd[0] += 1
                    pm_fds.add(fd)
                    u.reg_write(UC_ARM64_REG_X0, fd)
                else:
                    u.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
            elif nr == 57:
                pm_fds.discard(x0)
                u.reg_write(UC_ARM64_REG_X0, 0)
            elif nr == 68:
                assert x0 in pm_fds
                u.mem_write(x3, bytes(u.mem_read(x1, x2)))
                u.reg_write(UC_ARM64_REG_X0, x2)
            elif nr == 222:
                assert x5 == DMM_PHYS
                u.reg_write(UC_ARM64_REG_X0, HEAP)
            elif nr == 215:
                u.reg_write(UC_ARM64_REG_X0, 0)
            else:
                raise AssertionError(f"unexpected syscall {nr}")

        uc.hook_add(UC_HOOK_CODE, hook_code, begin=APP + APPFW_DLSYM, end=APP + APPFW_DLSYM)
        uc.hook_add(UC_HOOK_CODE, hook_code, begin=STUBS, end=STUBS + 0x44)
        uc.hook_add(UC_HOOK_CODE, hook_code, begin=LIBOBJ + LIBOBJ_MKTEXT + 0x20, end=LIBOBJ + LIBOBJ_MKTEXT + 0x20)
        uc.hook_add(UC_HOOK_INTR, hook_intr)

        def call(sym: str, *args: int) -> int:
            for idx, arg in enumerate(args):
                uc.reg_write(UC_ARM64_REG_X0 + idx, arg & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_SP, STACK + 0x10000)
            uc.reg_write(UC_ARM64_REG_LR, HALT)
            uc.emu_start(BLOCK + entries[sym], HALT, count=2_000_000)
            return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

        self.assertEqual(call("nr_cond"), 1)
        self.assertEqual(call("nr_avail"), 0)
        self.assertEqual(stats["labels"], ["Stock NR", "NR Off", "NR+LIM Off", "3DNR Off", "Spatial Off"])
        self.assertEqual(call("nr_get"), 0)
        self.assertEqual(stats["dma"], 0)
        self.assertEqual(stats["open_devmem"], 0)
        self.assertEqual(stats["alloc"], 0)

        expected = [
            (1729, 0x00000000, 0x00000000),
            (1730, 0x00000100, 0x00000100),
            (1731, 0x00000100, 0x01000100),
            (1732, 0x00000100, 0x00000000),
            (1733, 0x00000000, 0x00000100),
        ]
        for idx, (alias, nrv, nrs) in enumerate(expected):
            call("nr_set", idx)
            self.assertEqual(call("nr_get"), idx)
            dma_before = stats["dma"]
            self.assertEqual(call("nr_commit", alias), 1)
            self.assertGreater(stats["dma"], dma_before)
            self.assertEqual(stats["alloc"], 0)
            self.assertEqual(struct.unpack_from("<I", cp_lines[LINE_NRV], 1 * 4)[0], nrv)
            self.assertEqual(struct.unpack_from("<I", cp_lines[LINE_NRS], 0 * 4)[0], nrs)
            dma_after = stats["dma"]
            self.assertEqual(call("nr_get"), idx)
            self.assertEqual(stats["dma"], dma_after)

        # Adjacent BSS guard checks refuse DMA write cleanly
        for line, word_idx in ((LINE_NRV, 0), (LINE_NRV, 2), (LINE_NRS, 1)):
            cp_lines[line][word_idx * 4:(word_idx + 1) * 4] = struct.pack("<I", 1)
            self.assertEqual(call("nr_commit", 1729), 0)
            cp_lines[line][word_idx * 4:(word_idx + 1) * 4] = struct.pack("<I", 0)

        # STILL shooting mode (sysmode=2) is also available
        uc.mem_write(sysmode_ptr, struct.pack("<I", 2))
        self.assertEqual(call("nr_avail"), 0)

        # Playback / null sysmode inhibits & refuses commit
        uc.mem_write(sysmode_ptr, struct.pack("<I", 0))
        self.assertEqual(call("nr_avail"), 1)
        self.assertEqual(call("nr_commit", 1729), 0)
        uc.mem_write(APP + APPFW_SYSMODE, struct.pack("<II", 0xD2800000, 0xD65F03C0))
        self.assertEqual(call("nr_avail"), 1)
        self.assertEqual(call("nr_commit", 1729), 0)

    def test_pb_elf_lifecycle_refusals_and_rollback(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        nr36, nr37, nr38 = (HFX / fx2_run.PINS[k][0] for k in ("NR36", "NR37", "NR38"))
        seg0, seg1, ptrs = _build_sparse_appfw(design)
        snap0, snap1, snap_ptrs = bytearray(seg0), bytearray(seg1), dict(ptrs)
        tvals = {0x021600D5: 121, 0x021600D6: 121}

        out, _ = _run_pb_elf(nr36, seg0, seg1, ptrs, tvals)
        fx2_run.use("NR36")
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "READY")

        mapped_blocks: dict[int, bytearray] = {}
        out, _ = _run_pb_elf(nr37, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx2_run.use("NR37")
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "DONE")
        self.assertEqual(tvals, {0x021600D5: 427, 0x021600D6: 427})
        self.assertEqual(len(mapped_blocks), 2)

        for idx, lb in enumerate(design["label_slots"]):
            off = int(lb["va"], 16) - SEG1_BASE
            seg1[off:off + 4] = struct.pack("<I", 0x01001234 + idx)
        out, _ = _run_pb_elf(nr36, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx2_run.use("NR36")
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "APPLIED")
        out, _ = _run_pb_elf(nr37, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx2_run.use("NR37")
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

        out, _ = _run_pb_elf(nr38, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx2_run.use("NR38")
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "DONE")
        self.assertEqual(seg0, snap0)
        ptr_offs = {int(ptr["va"], 16) - SEG1_BASE for ptr in design["pointers"]}
        for off in range(len(snap1)):
            if any(po <= off < po + 8 for po in ptr_offs):
                continue
            self.assertEqual(seg1[off], snap1[off], f"seg1 mismatch at off {off:#x}")
        self.assertEqual(ptrs, snap_ptrs)
        self.assertEqual(tvals, {0x021600D5: 121, 0x021600D6: 121})

        out, _ = _run_pb_elf(nr38, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

        out, _ = _run_pb_elf(nr37, bytearray(snap0), bytearray(snap1), dict(snap_ptrs), {0x021600D5: 121, 0x021600D6: 121}, include_maps=False)
        fx2_run.use("NR37")
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING WRITTEN")

        bad0 = bytearray(snap0)
        g0 = int(design["s0_guards"][1]["va"], 16)
        bad0[g0] ^= 0xFF
        bad_tv = {0x021600D5: 121, 0x021600D6: 121}
        out, _ = _run_pb_elf(nr37, bad0, bytearray(snap1), dict(snap_ptrs), bad_tv)
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING WRITTEN")

        rb0, rb1, rb_p = bytearray(snap0), bytearray(snap1), dict(snap_ptrs)
        rb_tv = {0x021600D5: 121, 0x021600D6: 121}
        out, _ = _run_pb_elf(nr37, rb0, rb1, rb_p, rb_tv, fail_pwrite_nth=6)
        self.assertEqual(fx2_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOT DONE (everything put back)")
        self.assertEqual(rb0, snap0)
        for off in range(len(snap1)):
            if any(po <= off < po + 8 for po in ptr_offs):
                continue
            self.assertEqual(rb1[off], snap1[off], f"rb1 mismatch at off {off:#x}")
        self.assertEqual(rb_p, snap_ptrs)
        self.assertEqual(rb_tv, {0x021600D5: 121, 0x021600D6: 121})

    def test_real_fx2_appfw_menu_engine_and_playback_classifier(self):
        appfw = _find_fw_lib("FX2_APPFW", "appFw.so").read_bytes()
        libobj = _find_fw_lib("FX2_LIBOBJ", "libObj.so").read_bytes()
        self.assertEqual(hashlib.sha256(appfw).hexdigest(), EXPECTED_APPFW_SHA256)
        self.assertEqual(hashlib.sha256(libobj).hexdigest(), EXPECTED_LIBOBJ_SHA256)

        design = json.loads(DESIGN.read_text(encoding="utf8"))

        ef = ELFFile(io.BytesIO(appfw))
        segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"], s["p_memsz"]) for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
        plt = ef.get_section_by_name(".plt")
        rela_plt = ef.get_section_by_name(".rela.plt")
        dynsym = ef.get_section(rela_plt["sh_link"])
        plt_names = {plt["sh_addr"] + 0x20 + 0x10 * idx: dynsym.get_symbol(r["r_info_sym"]).name for idx, r in enumerate(rela_plt.iter_relocations())}

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        top = max(va + msz for va, _, _, msz in segs)
        uc.mem_map(0, _align_up(top, 0x10000))
        for va, off, fsz, _ in segs:
            uc.mem_write(va, appfw[off:off + fsz])
        rela_dyn = ef.get_section_by_name(".rela.dyn")
        for off, info, add in struct.iter_unpack("<QQq", appfw[rela_dyn["sh_offset"]:rela_dyn["sh_offset"] + rela_dyn["sh_size"]]):
            if (info & 0xFFFFFFFF) == 1027:
                uc.mem_write(off, struct.pack("<Q", add & 0xFFFFFFFFFFFFFFFF))

        HEAP, STACK, RET = 0x10000000, 0x19080000, 0x190F0000
        BLOCK, DATA_PAGE = 0x40000000, 0x40100000
        uc.mem_map(HEAP, 0x4000000)
        uc.mem_map(STACK - 0x80000, 0x100000)
        uc.mem_map(BLOCK, 0x4000)
        uc.mem_map(DATA_PAGE, 0x1000)
        brk = [HEAP + 0x1000]

        r64 = lambda a: struct.unpack("<Q", uc.mem_read(a, 8))[0]
        r32 = lambda a: struct.unpack("<I", uc.mem_read(a, 4))[0]
        w64 = lambda a, v: uc.mem_write(a, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))
        w32 = lambda a, v: uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

        def ret(val: int | None = None) -> None:
            if val is not None:
                uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: u.emu_stop(), begin=RET, end=RET)
        uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: (_ for _ in ()).throw(AssertionError(f"call 0 lr={u.reg_read(UC_ARM64_REG_LR):#x}")), begin=0, end=3)

        def _plt_hook(u, addr, size, _):
            if (addr - plt["sh_addr"]) % 0x10 or addr < plt["sh_addr"] + 0x20:
                return
            name = plt_names.get(addr, "")
            if addr == APPFW_DLSYM or name == "dlsym":
                return ret(0)
            if name in ("_Znwm", "_Znam"):
                p = brk[0]
                brk[0] += (u.reg_read(UC_ARM64_REG_X0) + 0x1F) & ~0xF
                return ret(p)
            if name in ("__cxa_atexit", "_ZdlPv", "_ZdaPv", "_ZdlPvm", "_ZNSt18condition_variableC1Ev",
                        "_ZNSt18condition_variableD1Ev", "_ZNSt18condition_variable10notify_allEv",
                        "pthread_mutex_lock", "pthread_mutex_unlock", "__cxa_guard_acquire", "__cxa_guard_release",
                        "pthread_once"):
                return ret(1 if name == "__cxa_guard_acquire" else 0)
            if name == "_ZNKSt8__detail20_Prime_rehash_policy14_M_need_rehashEmmm":
                u.reg_write(UC_ARM64_REG_X1, 0)
                return ret(0)
            if name in ("memcpy", "memmove"):
                sz = u.reg_read(UC_ARM64_REG_X2)
                if sz:
                    u.mem_write(u.reg_read(UC_ARM64_REG_X0), bytes(u.mem_read(u.reg_read(UC_ARM64_REG_X1), sz)))
                return ret(u.reg_read(UC_ARM64_REG_X0))
            if name == "memset":
                sz = u.reg_read(UC_ARM64_REG_X2)
                u.mem_write(u.reg_read(UC_ARM64_REG_X0), bytes([u.reg_read(UC_ARM64_REG_X1) & 0xFF]) * sz)
                return ret(u.reg_read(UC_ARM64_REG_X0))
            if name == "_ZSt11_Hash_bytesPKvmm":
                ptr, n, seed = u.reg_read(UC_ARM64_REG_X0), u.reg_read(UC_ARM64_REG_X1), u.reg_read(UC_ARM64_REG_X2)
                raw = bytes(u.mem_read(ptr, n)) if n else b""
                m, mask = 0xC6A4A7935BD1E995, 0xFFFFFFFFFFFFFFFF
                h = (seed ^ ((n * m) & mask)) & mask
                end = (n // 8) * 8
                for off in range(0, end, 8):
                    k = int.from_bytes(raw[off:off + 8], "little")
                    k = (k * m) & mask
                    k ^= k >> 47
                    k = (k * m) & mask
                    h = ((h ^ k) * m) & mask
                for i in range(n - end - 1, -1, -1):
                    h ^= raw[end + i] << (8 * i)
                if n > end:
                    h = (h * m) & mask
                h ^= h >> 47
                h = (h * m) & mask
                h ^= h >> 47
                return ret(h & mask)
            if name == "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_":
                left, n, p, h = u.reg_read(UC_ARM64_REG_X0) & 1, u.reg_read(UC_ARM64_REG_X1), u.reg_read(UC_ARM64_REG_X2), u.reg_read(UC_ARM64_REG_X3)
                w32(n, 1)
                w64(n + 8, p); w64(n + 0x10, 0); w64(n + 0x18, 0)
                if left:
                    w64(p + 0x10, n)
                    if p == h:
                        w64(h + 8, n); w64(h + 0x18, n)
                    elif p == r64(h + 0x10):
                        w64(h + 0x10, n)
                else:
                    w64(p + 0x18, n)
                    if p == r64(h + 0x18):
                        w64(h + 0x18, n)
                return ret()
            if name in ("_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base", "_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base"):
                n = u.reg_read(UC_ARM64_REG_X0)
                if r64(n + 0x18):
                    n = r64(n + 0x18)
                    while r64(n + 0x10):
                        n = r64(n + 0x10)
                else:
                    y = r64(n + 8)
                    while n == r64(y + 0x18):
                        n, y = y, r64(y + 8)
                    if r64(n + 0x18) != y:
                        n = y
                return ret(n)
            if name in ("_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base", "_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base"):
                n = u.reg_read(UC_ARM64_REG_X0)
                if r32(n) == 0 and r64(r64(n + 8) + 8) == n:
                    n = r64(n + 0x18)
                elif r64(n + 0x10):
                    y = r64(n + 0x10)
                    while r64(y + 0x18):
                        y = r64(y + 0x18)
                    n = y
                else:
                    y = r64(n + 8)
                    while n == r64(y + 0x10):
                        n, y = y, r64(y + 8)
                    n = y
                return ret(n)
            if name in ("_ZN3osa9SemaphoreC1Ev", "_ZN3osa9SemaphoreD1Ev", "_ZN3osa9Semaphore4postEv", "_ZN3osa9Semaphore4waitEv",
                        "_ZN3osa5MutexC1Ev", "_ZN3osa5MutexD1Ev", "_ZN3osa5Mutex4lockEv", "_ZN3osa5Mutex6unlockEv"):
                return ret(0)
            raise AssertionError(f"Unhandled PLT call: {name} at {addr:#x}")

        uc.hook_add(UC_HOOK_CODE, _plt_hook, begin=plt["sh_addr"], end=plt["sh_addr"] + plt["sh_size"])

        def call(fn: int, *args: int) -> int:
            for idx, arg in enumerate(args):
                uc.reg_write(UC_ARM64_REG_X0 + idx, arg & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_SP, STACK)
            uc.reg_write(UC_ARM64_REG_LR, RET)
            uc.emu_start(fn, RET, count=200_000_000)
            return uc.reg_read(UC_ARM64_REG_X0)

        cls_obj = brk[0]
        brk[0] += 0x1000
        def call_cls(w: int, h: int) -> int:
            w32(cls_obj + 0xB84, w)
            w32(cls_obj + 0xB88, h)
            return call(0x30E2928, cls_obj) & 0xFFFFFFFF

        # Stock 2560p classifiers reject 2560p before patching
        self.assertEqual(call(0x27DE3C8, 2160) & 0xFFFFFFFF, 1)
        self.assertEqual(call(0x27DE3C8, 2560) & 0xFFFFFFFF, 0)
        self.assertEqual(call(0x27DE3D4, 2560) & 0xFFFFFFFF, 1)
        self.assertEqual(call_cls(3840, 2160), 2)
        self.assertEqual(call_cls(3840, 2560), 3)

        # Init FX2 MenuUtility maps/trees (0x19adac0 + globals already relocated by .rela.dyn)
        call(0x19ADAC0)

        # Apply nrmenu_fx2_v1 into live relocated FX2 appFw.so memory & flush Unicorn JIT cache
        for p in design["s0_patches"] + design["ds_patches"]:
            uc.mem_write(int(p["va"], 16), bytes.fromhex(p["new"]))
        uc.ctl_remove_cache(0x27DE000, 0x27DF000)
        uc.ctl_remove_cache(0x30E2000, 0x30E3000)
        for tv in design["trees"]:
            root, stack, matches = r64(int(tv["container"], 16) + 0x10), [], []
            n = root
            while stack or n:
                while n:
                    stack.append(n)
                    n = r64(n + 0x10)
                n = stack.pop()
                if struct.unpack("<i", uc.mem_read(n + 0x20, 4))[0] == tv["key"]:
                    matches.append(n)
                n = r64(n + 0x18)
            self.assertEqual(len(matches), 1)
            self.assertEqual(r32(matches[0] + 0x24), tv["old"])
            w32(matches[0] + 0x24, tv["new"])

        blk = bytearray(bytes.fromhex(design["block"]["image"]))
        struct.pack_into("<QQ", blk, 8, 0, DATA_PAGE)
        uc.mem_write(BLOCK, bytes(blk))
        uc.mem_write(DATA_PAGE, bytes(0x200))
        entries = {k: int(v, 16) for k, v in design["block"]["entries"].items()}
        for ptr in design["pointers"]:
            va = int(ptr["va"], 16)
            self.assertEqual(r64(va), int(ptr["old_target"], 16))
            w64(va, BLOCK + entries[ptr["sym"]])

        # Verify patched 2560p playback classifiers accept 2160 and 2560 as 4K and reject >2560 as >4K
        for h, want_4k, want_gt4k, want_cls in (
            (2159, 0, 0, 1),
            (2160, 1, 0, 2),
            (2560, 1, 0, 2),
            (2561, 0, 1, 3),
            (2816, 0, 1, 3),
        ):
            self.assertEqual(call(0x27DE3C8, h) & 0xFFFFFFFF, want_4k, f"h={h}")
            self.assertEqual(call(0x27DE3D4, h) & 0xFFFFFFFF, want_gt4k, f"h={h}")
            self.assertEqual(call_cls(3840, h), want_cls, f"h={h}")

        # Construct FX2 MenuUtility object (VTABLE=0x594c7b8), PRODUCT_INDEX=0 (FX2 -> col_idx=0)
        obj = brk[0]
        brk[0] += 0x400
        VTABLE = 0x594C7B8
        w64(obj, VTABLE)
        w32(0x5B926B0, 0)
        vt = lambda slot: r64(VTABLE + 8 * slot)

        # sysmode = 0x86523a0 -> set to 3 (MOVIE shooting)
        sysmode_addr = 0x86523A0
        w32(sysmode_addr, 3)

        bkt_ptr = brk[0]
        brk[0] += 0x200
        for off in range(0, 0x200, 8):
            w64(bkt_ptr + off, 0)
        um = 0x8FF6C40
        w64(um + 0x00, bkt_ptr)
        w64(um + 0x08, 61)
        w64(um + 0x10, 0)
        w64(um + 0x18, 0)
        w32(um + 0x20, 0x3F800000)
        w64(um + 0x28, 61)

        # Verify vt(2), vt(59), vt(92), vt(53), vt(224), vt(74), vt(34), vt(354), vt(140), vt(8), vt(12), vt(256)
        self.assertEqual(call(vt(2), obj, 427), 0x5991F00)
        self.assertEqual(call(vt(59), obj, 427) & 0xFF, 1)

        out = brk[0]
        brk[0] += 0x200
        n_rows = call(vt(92), obj, 427, out, 0x4B) & 0xFFFFFFFF
        self.assertEqual(n_rows, 5)
        self.assertEqual(list(struct.unpack(f"<{n_rows}i", uc.mem_read(out, 4 * n_rows))), [1729, 1730, 1731, 1732, 1733])

        for opt in (1729, 1730, 1731, 1732, 1733):
            self.assertEqual(call(vt(53), obj, opt) & 0xFF, 1, f"vt(53) opt={opt}")
            self.assertEqual(call(vt(224), obj, opt) & 0xFF, 1, f"vt(224) opt={opt}")
            self.assertEqual(call(vt(74), obj, opt) & 0xFF, 0, f"vt(74) opt={opt} movie")

        self.assertEqual(call(vt(34), obj, 427) & 0xFFFFFFFF, 0xD4)
        self.assertEqual(call(vt(354), obj, 427) & 0xFF, 0)
        self.assertEqual(call(vt(140), obj, 0x021600D5) & 0xFFFFFFFF, 427)
        self.assertEqual(call(vt(140), obj, 0x021600D6) & 0xFFFFFFFF, 427)

        # Custom Key visibility via vt(256, kt, slot_ptr): [leaf + 0x70] -> nr_cond() == 1!
        slot_ptr = 0x404E608
        for kt in (8, 9, 0xD, 0xE, 0xF, 0x13):
            self.assertEqual(call(vt(256), obj, kt, slot_ptr) & 0xFF, 1, f"vt(256) kt={kt:#x}")
        self.assertEqual(call(vt(256), obj, 0x14, slot_ptr) & 0xFF, 0)

        # Playback mode (sysmode=0) inhibits via vt(74) and vt(354)
        w32(sysmode_addr, 0)
        self.assertEqual(call(vt(354), obj, 427) & 0xFF, 1)
        self.assertEqual(call(vt(74), obj, 1729) & 0xFF, 1)

        # Shooting mode again -> vt(8) set + vt(12) commit!
        w32(sysmode_addr, 3)
        call(vt(8), obj, 1731)
        self.assertEqual(call(BLOCK + entries["nr_get"]) & 0xFFFFFFFF, 2)
        self.assertEqual(call(vt(12), obj, 1731) & 0xFFFFFFFF, 0)  # dlsym=0 inside bare appFw.so test (DMA tested in test_pb_block)
        self.assertEqual(r32(DATA_PAGE + 8), 1)  # commits incremented by real vt(12) -> nr_commit(1731)!


if __name__ == "__main__":
    unittest.main()
