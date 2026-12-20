"""Offline Unicorn test of libJit_fx2_SD61.so (GitHub issue #16: read-only check outside im.elf).

Verifies that SD61 finds im.elf via /proc/<pid>/comm, reads im.elf's /proc/<pid>/maps and
/proc/<pid>/mem (pread64), reports libmpr.so sites as STOCK/TARGET, and cleanly reports
missing or duplicate im.elf processes. Zero writes outside /tmp_wbshd/readcheck_result.txt.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import os
import re
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)

HERE = Path(__file__).resolve().parent
SD = HERE.parent
KIT = SD.parent
HELPER = KIT.parent / "helper"

CODE, STACK, STUBS, RET = 0x10000000, 0x70000000, 0x30000000, 0x60000000
LM_BASE = 0x7F00000000
RES = "/tmp_wbshd/readcheck_result.txt"


def parse_lm_sites():
    txt = (KIT / "fx2_expected.h").read_text(encoding="utf8")
    arrs = {}
    for nm, body in re.findall(r"static const (?:unsigned char|u8) (\w+)\[\]\s*=\s*\{([^}]+)\};", txt):
        arrs[nm] = bytes(int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", body))
    m = re.search(r"lm_sites\[\]\s*=\s*\{(.*?)\};", txt, re.S)
    assert m, "lm_sites not found in fx2_expected.h"
    out = []
    for off_s, len_s, st_nm, tg_nm in re.findall(
        r"\{\s*(0x[0-9a-fA-F]+|\d+)UL?\s*,\s*(\d+)\s*,\s*(\w+)\s*,\s*(\w+)\s*\}",
        m.group(1),
    ):
        out.append((int(off_s, 0), int(len_s), arrs[st_nm], arrs[tg_nm]))
    assert out
    return out


def make_lm_blob(sites, applied=False):
    hi = max(o + ln for o, ln, _, _ in sites)
    size = ((hi + 0x10000) + 0xFFF) & ~0xFFF
    buf = bytearray(size)
    for o, ln, st, tg in sites:
        buf[o : o + ln] = (tg if applied else st)[:ln]
    return bytes(buf)


def run_case(lib_path: Path, lm_blob: bytes, procs: dict, own_maps: bytes):
    elf = lib_path.read_bytes()
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    uc.mem_map(CODE, 0x200000)
    uc.mem_map(STACK - 0x200000, 0x200000)
    uc.mem_map(STUBS, 0x10000)
    uc.mem_map(RET, 0x1000)

    e_phoff, = struct.unpack_from("<Q", elf, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyns = [], {}
    init_array = (0, 0)
    for i in range(e_phnum):
        pt, _pf, poff, pva, _pa, pfsz, pmsz, _al = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + i * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, poff))
            uc.mem_write(CODE + pva, elf[poff : poff + pfsz])
        elif pt == 2:
            for k in range(0, pfsz, 16):
                t, v = struct.unpack_from("<qQ", elf, poff + k)
                if t == 0:
                    break
                dyns.setdefault(t, v)
    init_array = (dyns.get(25, 0), dyns.get(27, 0))
    rd = lambda va, n: bytes(uc.mem_read(CODE + va, n))
    stubs, names = {}, {}

    def sym(idx):
        no, _inf, _oth, sh, val, _sz = struct.unpack("<IBBHQQ", rd(dyns[6] + 24 * idx, 24))
        return rd(dyns[5] + no, 96).split(b"\0")[0].decode(), sh, val

    def target(idx):
        nm, sh, val = sym(idx)
        if sh != 0:
            return CODE + val
        if nm not in stubs:
            a = STUBS + 16 * len(stubs)
            stubs[nm] = a
            names[a] = nm
            uc.mem_write(a, struct.pack("<I", 0xD65F03C0))
        return stubs[nm]

    for tbl, sz in ((dyns.get(7), dyns.get(8, 0)), (dyns.get(23), dyns.get(2, 0))):
        if not tbl:
            continue
        for i in range(sz // 24):
            roff, rinfo, radd = struct.unpack("<QQq", rd(tbl + 24 * i, 24))
            kind = rinfo & 0xFFFFFFFF
            if kind == 1027:
                uc.mem_write(CODE + roff, struct.pack("<Q", CODE + radd))
            elif kind in (1025, 1026, 257):
                uc.mem_write(CODE + roff, struct.pack("<Q", (target(rinfo >> 32) + (radd if kind == 257 else 0)) & 0xFFFFFFFFFFFFFFFF))

    def on_stub(u, addr, _sz, _):
        # All three libsencore stubs report failure so coprocessor reads are skipped cleanly
        u.reg_write(UC_ARM64_REG_X0, 0 if "dmm_alloc" in names.get(addr, "") else 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_CODE, on_stub, begin=STUBS, end=STUBS + 0xFFFF)

    fake_lib = b"fake-libmpr-" + b"A" * 100
    files = {
        "/proc/version": b"Linux version 4.9 emu\n",
        "/proc/cmdline": b"console=ttyS0 memrsv=0x01000000@0x401000000:ex\n",
        "/proc/iomem": b"",
        "/proc/mounts": b"",
        "/proc/modules": b"",
        "/proc/meminfo": b"",
        "/proc/self/status": b"Uid:\t0\t0\t0\t0\n",
        "/proc/self/maps": own_maps,
        "/usr/lib/libmpr.so": fake_lib,
    }
    mem_blobs = {}
    for pid, comm in procs.items():
        files[f"/proc/{pid}/comm"] = (comm + "\n").encode()
        if comm == "im.elf":
            files[f"/proc/{pid}/maps"] = f"{LM_BASE:x}-{LM_BASE + len(lm_blob):x} r-xp 00000000 00:00 1 /usr/lib/libmpr.so\n".encode()
            mem_blobs[f"/proc/{pid}/mem"] = (LM_BASE, lm_blob)

    fds = {}
    next_fd = [10]
    writes = {}
    bad_writes = []

    def read_cstr(va):
        out = bytearray()
        while len(out) < 512:
            b = bytes(uc.mem_read(va + len(out), 1))
            if b == b"\0":
                break
            out.extend(b)
        return out.decode("utf8", "replace")

    def on_intr(u, _intno, _):
        nr = u.reg_read(UC_ARM64_REG_X8)
        x0 = u.reg_read(UC_ARM64_REG_X0)
        x1 = u.reg_read(UC_ARM64_REG_X1)
        x2 = u.reg_read(UC_ARM64_REG_X2)
        x3 = u.reg_read(UC_ARM64_REG_X3)
        ret = -38
        if nr == 56:  # openat
            p = read_cstr(x1)
            flags = x2
            if p == RES:
                if RES in writes:
                    ret = -17
                else:
                    writes[RES] = bytearray()
                    fd = next_fd[0]; next_fd[0] += 1
                    fds[fd] = ("write", RES, 0)
                    ret = fd
            elif flags & 3:
                bad_writes.append(p)
                ret = -13
            elif p == "/proc":
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = ("dir", list(procs.keys()), 0)
                ret = fd
            elif p in mem_blobs:
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = ("mem", p, 0)
                ret = fd
            elif p in files:
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = ("file", files[p], 0)
                ret = fd
            else:
                ret = -2
        elif nr == 57:  # close
            fds.pop(x0, None)
            ret = 0
        elif nr == 61:  # getdents64
            st = fds.get(x0)
            if not st or st[0] != "dir":
                ret = -9
            else:
                _, lst, pos = st
                buf = bytearray()
                while pos < len(lst) and len(buf) + 64 <= x2:
                    nm = str(lst[pos]).encode() + b"\0"
                    reclen = (19 + len(nm) + 7) & ~7
                    ent = bytearray(reclen)
                    struct.pack_into("<QQHB", ent, 0, pos + 1, pos + 1, reclen, 4)
                    ent[19 : 19 + len(nm)] = nm
                    buf.extend(ent)
                    pos += 1
                fds[x0] = ("dir", lst, pos)
                if buf:
                    u.mem_write(x1, bytes(buf))
                ret = len(buf)
        elif nr == 63:  # read
            st = fds.get(x0)
            if not st or st[0] != "file":
                ret = -9
            else:
                _, data, pos = st
                chunk = data[pos : pos + x2]
                if chunk:
                    u.mem_write(x1, chunk)
                fds[x0] = ("file", data, pos + len(chunk))
                ret = len(chunk)
        elif nr == 64:  # write
            st = fds.get(x0)
            if not st or st[0] != "write":
                ret = -9
            else:
                data = bytes(u.mem_read(x1, x2))
                writes[st[1]].extend(data)
                ret = len(data)
        elif nr == 67:  # pread64
            st = fds.get(x0)
            if not st or st[0] != "mem":
                ret = -9
            else:
                base, blob = mem_blobs[st[1]]
                off = x3 - base
                if 0 <= off and off + x2 <= len(blob):
                    u.mem_write(x1, blob[off : off + x2])
                    ret = x2
                else:
                    ret = -5
        elif nr == 222:  # mmap
            ret = -1
        elif nr == 215:  # munmap
            ret = 0
        u.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, on_intr)
    ctor, = struct.unpack("<Q", rd(init_array[0], 8))
    uc.reg_write(UC_ARM64_REG_SP, STACK - 0x1000)
    uc.reg_write(UC_ARM64_REG_LR, RET)
    uc.emu_start(ctor, RET, count=20_000_000)
    assert not bad_writes, f"unexpected write opens: {bad_writes}"
    return writes.get(RES, b"").decode("utf8", "replace")


def main():
    sites = parse_lm_sites()
    lm_stock = make_lm_blob(sites, applied=False)
    lm_applied = make_lm_blob(sites, applied=True)
    sd61 = SD / "libJit_fx2_SD61.so"
    kit_check = KIT / "libJit_fx2_check.so"
    fails = 0

    def check(name, cond, detail):
        nonlocal fails
        print(f"{'PASS' if cond else 'FAIL'}  {name}: {detail}")
        if not cond:
            fails += 1

    # 1. Legacy kit check run from outside (no libmpr in self maps) reproduces fx2#16 bug
    t_bug = run_case(kit_check, lm_stock, {543: "im.elf"}, b"")
    check("kit-check-self", "NOT MAPPED" in t_bug and "VERDICT NOT READY" in t_bug, "reproduces fx2#16 NOT MAPPED from outside im.elf")

    # 2. SD61 stock -> all lm sites STOCK
    t_stock = run_case(sd61, lm_stock, {100: "init", 543: "im.elf"}, b"")
    lm_lines = [ln for ln in t_stock.splitlines() if ln.startswith("lm ")]
    check("sd61-app-stock", len(lm_lines) == len(sites) and all("STOCK" in ln for ln in lm_lines) and "process 543" in t_stock,
          f"{len(lm_lines)}/{len(sites)} lm sites read STOCK from im.elf pid 543")

    # 3. SD61 applied -> all lm sites TARGET
    t_app = run_case(sd61, lm_applied, {543: "im.elf"}, b"")
    lm_lines = [ln for ln in t_app.splitlines() if ln.startswith("lm ")]
    check("sd61-app-applied", len(lm_lines) == len(sites) and all("TARGET" in ln for ln in lm_lines),
          f"{len(lm_lines)}/{len(sites)} lm sites read TARGET from im.elf pid 543")

    # 4. SD61 no im.elf
    t_none = run_case(sd61, lm_stock, {100: "init"}, b"")
    check("sd61-noapp", "was not found" in t_none and "VERDICT NOT READY" in t_none, "clear error when im.elf is absent")

    # 5. SD61 two im.elf
    t_two = run_case(sd61, lm_stock, {543: "im.elf", 544: "im.elf"}, b"")
    check("sd61-twoapp", "more than one process is named im.elf" in t_two and "VERDICT NOT READY" in t_two, "clear error when two im.elf exist")

    print("ALL PASS" if not fails else f"FAILED: {fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
