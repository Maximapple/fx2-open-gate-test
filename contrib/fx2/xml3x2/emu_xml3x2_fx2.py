"""Unicorn AArch64 ELF emulation for xml3x2_fx2_v1 (libJit_fx2_xml19.so apply, libJit_fx2_xml20.so put back).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import json
import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X8,
)

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(CT6) not in sys.path:
    sys.path.insert(0, str(CT6))

PAGE = 0x1000
LIB_BASE, STACK_TOP, STOP = 0x40000000, 0x7FF00000, 0x7FFF0000
LOAD_BASE = 0x7F90000000
RESULT = "/tmp_wbshd/readcheck_result.txt"
O_NEW, O_RDWR = 1 | 0x40 | 0x80, 2
NAMES = {56: "openat", 57: "close", 61: "getdents64", 63: "read", 64: "write", 67: "pread64", 68: "pwrite64", 175: "geteuid"}
READCHECK_PROBES = {
    "/proc/version": b"Linux (FX2 sim)\n",
    "/proc/cmdline": b"quiet\n",
    "/proc/mounts": b"",
    "/proc/iomem": b"",
    "/proc/modules": b"",
    "/proc/self/status": b"Uid:\t0\t0\t0\t0\n",
    "/sys/module/liro/parameters": b"",
    "/proc/driver/pcie": b"",
}
EIO, EEXIST, ENOENT, EBADF = -5, -17, -2, -9

DEFAULT_MAPS = "\n".join([
    "00400000-00410000 r-xp 00000000 00:01 1 /usr/bin/im.elf",
    f"{LOAD_BASE:x}-{LOAD_BASE + 0x2e5000:x} r-xp 00000000 b3:0f 42 /usr/lib/libmpr.so",
    f"{LOAD_BASE + 0x2f5000:x}-{LOAD_BASE + 0x45a000:x} rw-p 002e5000 b3:0f 42 /usr/lib/libmpr.so",
]) + "\n"


def seg_info(z):
    phoff = struct.unpack_from("<Q", z, 0x20)[0]
    es, n = struct.unpack_from("<HH", z, 0x36)
    return [struct.unpack_from("<IIQQQQQQ", z, phoff + i * es) for i in range(n)]


def sparse_libmpr_from_design(design):
    img = bytearray(0x2E5000)
    # Minimal 64-byte ELF header (optional) + guards + sites from header are populated from actual ranges
    # Tests passing real FX2 libmpr.so use real bytes; sparse image matches pb_s0 ranges
    for p in design["patches"]:
        va = int(p["va"], 16)
        old = bytes.fromhex(p["old"])
        img[va:va + len(old)] = old
    return img


class Seg0Process:
    def __init__(self, mpr_bytes, maps_text=DEFAULT_MAPS):
        self.mem = bytearray(mpr_bytes[:0x2E5000])
        self.maps_text = maps_text
        self.base = LOAD_BASE

    def clone(self):
        return Seg0Process(self.mem, self.maps_text)


class Run:
    def __init__(self, lib, proc, maps_override=None, result_exists=False, fail_write=None, fail_mem_open=False):
        self.fds, self.next_fd = {}, 3
        self.result, self.bad, self.writes, self.nwrite = bytearray(), [], [], 0
        self.proc = proc
        self.maps = (maps_override if maps_override is not None else proc.maps_text).encode()
        self.fail_write, self.result_exists, self.fail_mem_open = fail_write, result_exists, fail_mem_open
        self.opened_mem_flags = None

        data = Path(lib).read_bytes()
        segs = [s for s in seg_info(data) if s[0] == 1]
        hi = max(s[3] + s[6] for s in segs)
        total_sz = (hi + 0x10000) & ~(PAGE - 1)
        self.mu = mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        mu.mem_map(LIB_BASE, total_sz)
        for s in segs:
            mu.mem_write(LIB_BASE + s[3], data[s[2]:s[2] + s[5]])

        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        es, n, si = struct.unpack_from("<HHH", data, 0x3A)
        secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * es) for i in range(n)]
        nm = lambda s: data[secs[si][4] + s:data.index(b"\0", secs[si][4] + s)].decode()
        by = {nm(s[0]): s for s in secs}
        if ".rela.dyn" in by:
            for o in range(by[".rela.dyn"][4], by[".rela.dyn"][4] + by[".rela.dyn"][5], 24):
                off, info, add = struct.unpack_from("<QQq", data, o)
                assert info & 0xFFFFFFFF == 1027
                mu.mem_write(LIB_BASE + off, struct.pack("<Q", LIB_BASE + add))
        ia = by[".init_array"]
        self.inits = [struct.unpack_from("<Q", bytes(mu.mem_read(LIB_BASE + ia[3], ia[5])), k)[0] for k in range(0, ia[5], 8)]

        page_perms = {}
        for s in segs:
            p_flags, p_va, p_memsz = s[1], s[3], s[6]
            prot = 0
            if p_flags & 4:
                prot |= UC_PROT_READ
            if p_flags & 2:
                prot |= UC_PROT_WRITE
            if p_flags & 1:
                prot |= UC_PROT_EXEC
            lo = p_va & ~(PAGE - 1)
            hi_p = (p_va + p_memsz + PAGE - 1) & ~(PAGE - 1)
            for pa in range(lo, hi_p, PAGE):
                page_perms[pa] = page_perms.get(pa, 0) | prot
        for pa, prot in page_perms.items():
            mu.mem_protect(LIB_BASE + pa, PAGE, prot)

        mu.mem_map(STACK_TOP - 0x100000, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(STOP, PAGE, UC_PROT_READ | UC_PROT_EXEC)
        mu.mem_write(STOP, b"\xc0\x03\x5f\xd6")
        mu.hook_add(UC_HOOK_INTR, self.on_svc)

    def cstr(self, addr):
        out = bytearray()
        while True:
            b = self.mu.mem_read(addr + len(out), 1)[0]
            if not b:
                return out.decode()
            out.append(b)

    def ret(self, v):
        self.mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)

    def on_svc(self, mu, intno, _):
        r = lambda k: mu.reg_read(k)
        nr = r(UC_ARM64_REG_X8)
        a0, a1, a2, a3 = (r(k) for k in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        s64 = lambda v: v - (1 << 64) if v >> 63 else v
        name = NAMES.get(nr, "syscall_%d" % nr)
        if name == "geteuid":
            return self.ret(0)
        if name == "getdents64":
            return self.ret(0)
        if name not in ("openat", "close", "read", "write", "pread64", "pwrite64"):
            self.bad.append("forbidden syscall %s (%d)" % (name, nr))
            return self.ret(-38)
        if name == "openat":
            path, flags = self.cstr(a1), a2
            fd = self.next_fd
            if path == RESULT:
                if flags != O_NEW:
                    self.bad.append("result opened with flags %#x" % flags)
                if self.result_exists:
                    return self.ret(EEXIST)
                self.next_fd += 1
                self.fds[fd] = ("result",)
                return self.ret(fd)
            if path == "/proc/self/maps":
                self.next_fd += 1
                self.fds[fd] = ("maps", 0)
                return self.ret(fd)
            if path == "/proc/self/mem":
                self.opened_mem_flags = flags
                if self.fail_mem_open:
                    return self.ret(-13)
                self.next_fd += 1
                self.fds[fd] = ("procmem",)
                return self.ret(fd)
            if path in READCHECK_PROBES:
                if flags & 3 != 0:
                    self.bad.append("probe opened writable: %s" % path)
                self.next_fd += 1
                self.fds[fd] = ("probe", READCHECK_PROBES[path], 0)
                return self.ret(fd)
            self.bad.append("unexpected path: %s" % path)
            return self.ret(ENOENT)
        if name == "close":
            self.fds.pop(a0, None)
            return self.ret(0)
        if name == "read":
            f = self.fds.get(a0)
            if not f or f[0] not in ("maps", "probe"):
                return self.ret(EBADF)
            if f[0] == "maps":
                pos = f[1]
                chunk = self.maps[pos:pos + a2]
                mu.mem_write(a1, chunk)
                self.fds[a0] = ("maps", pos + len(chunk))
                return self.ret(len(chunk))
            data, pos = f[1], f[2]
            chunk = data[pos:pos + a2]
            mu.mem_write(a1, chunk)
            self.fds[a0] = ("probe", data, pos + len(chunk))
            return self.ret(len(chunk))
        if name == "write":
            f = self.fds.get(a0)
            if not f or f[0] != "result":
                self.bad.append("write to non-result fd")
                return self.ret(EBADF)
            self.result += bytes(mu.mem_read(a1, a2))
            return self.ret(a2)
        if name == "pread64":
            addr = s64(a3)
            if addr < self.proc.base or addr + a2 > self.proc.base + len(self.proc.mem):
                return self.ret(EIO)
            off = addr - self.proc.base
            mu.mem_write(a1, bytes(self.proc.mem[off:off + a2]))
            return self.ret(a2)
        if name == "pwrite64":
            addr, n = s64(a3), a2
            if self.opened_mem_flags != O_RDWR:
                self.bad.append("pwrite64 read-only")
            self.nwrite += 1
            data = bytes(mu.mem_read(a1, n))
            self.writes.append((addr - self.proc.base, n, data))
            if self.fail_write == self.nwrite:
                return self.ret(EIO)
            if addr < self.proc.base or addr + n > self.proc.base + len(self.proc.mem):
                return self.ret(EIO)
            off = addr - self.proc.base
            self.proc.mem[off:off + n] = data
            return self.ret(n)

    def go(self):
        self.fault = None
        for init in self.inits:
            self.mu.reg_write(UC_ARM64_REG_SP, STACK_TOP)
            self.mu.reg_write(UC_ARM64_REG_LR, STOP)
            try:
                self.mu.emu_start(init, STOP, count=400_000_000)
            except UcError as e:
                self.fault = str(e)
                self.bad.append("fault: %s" % e)
        return self

    @property
    def text(self):
        return self.result.decode(errors="replace")


def run_elf_suite(design, lib19, lib20, mpr_bytes):
    import fx2_run
    import build_xml3x2_fx2 as B
    from elftools.elf.elffile import ELFFile

    stock_seg0 = bytes(mpr_bytes[:0x2E5000])
    fails, n = [], [0]

    def check(cond, msg):
        n[0] += 1
        if not cond:
            print("FAIL ", msg)
            fails.append(msg)

    def runner_outcome(step_key, res_bytes):
        prev = fx2_run.WHICH
        try:
            fx2_run.WHICH = step_key
            return fx2_run.write_result(res_bytes)
        finally:
            fx2_run.WHICH = prev

    # 1. x19 apply -> writes cave FIRST, AVC level, HOOK_NRT LAST!
    p = Seg0Process(stock_seg0)
    r19 = Run(lib19, p).go()
    f19 = runner_outcome("x19", r19.result)
    check(r19.fault is None and not r19.bad and "DONE: every site holds the target bytes" in r19.text
          and f19["header_ok"] and f19["complete"] and f19["s3"]["ok"],
          "x19 apply succeeds and fx2_run validates header_ok & DONE")
    check(len(r19.writes) == len(design["patches"]) and r19.writes[-1][0] == B.HOOK_NRT and r19.writes[-2][0] == B.SITE_LVL_AVC,
          "x19 writes cave chunks first, SITE_LVL_AVC second-to-last, HOOK_NRT LAST")

    # 2. Idempotent x19
    r19_idem = Run(lib19, p).go()
    check("NOTHING TO DO" in r19_idem.text and len(r19_idem.writes) == 0, "x19 re-apply is idempotent (0 writes)")

    # 3. Execute live libmpr.so behavior directly on x19-applied seg0 pages!
    applied_full = bytearray(mpr_bytes)
    applied_full[:0x2E5000] = p.mem
    elf = ELFFile(Path(sys.modules["build_xml3x2_fx2"].__file__).open("rb")) if False else None
    import io
    elf = ELFFile(io.BytesIO(mpr_bytes))
    mu_a, img_a = B.load_libmpr_into_unicorn(bytes(applied_full), elf, B.build_cave(), patched=False)
    check(B.eval_nrt_hook(mu_a, img_a, 1920, 1080, 3840, 2560) == (1920, 1080, 1), "applied x19: 1080p stays 1920x1080 aspect=1")
    check(B.eval_nrt_hook(mu_a, img_a, 3840, 2160, 3840, 2560) == (3840, 2560, 0), "applied x19: open-gate 3840x2560 overrides w/h & clears aspect=0")
    check(B.eval_nrt_hook(mu_a, img_a, 3840, 2160, 5760, 3840) == (5760, 3840, 0), "applied x19: open-gate 5760x3840 overrides w/h & clears aspect=0")
    check(B.eval_calc_level(mu_a, img_a, 2560, 0x180000) == 51, "applied x19: CalcCodecLevel(2560, 24p) == 51 (L5.1)")

    # 4. x20 putback -> restores HOOK_NRT FIRST, then AVC level and cave -> exact stock!
    applied_snap = bytes(p.mem)
    r20 = Run(lib20, p).go()
    f20 = runner_outcome("x20", r20.result)
    check(r20.fault is None and not r20.bad and "DONE: every site holds the target bytes" in r20.text
          and f20["header_ok"] and f20["complete"] and f20["s3"]["ok"]
          and r20.writes[0][0] == B.HOOK_NRT and r20.writes[1][0] == B.SITE_LVL_AVC
          and bytes(p.mem) == stock_seg0,
          "x20 putback restores HOOK_NRT FIRST and returns seg0 to bit-exact stock")

    # 5. Idempotent x20
    r20_idem = Run(lib20, p).go()
    check("NOTHING TO DO" in r20_idem.text and len(r20_idem.writes) == 0, "x20 re-putback is idempotent (0 writes)")

    # 6. Guard & site mismatch refusals (0 writes!)
    ref_ok = True
    for lib_p, base_mem in ((lib19, stock_seg0), (lib20, applied_snap)):
        for off in (0, 0x69DC4, 0x69E30, 0x21EF90, 0x24F798, B.HOOK_NRT):
            bad_p = Seg0Process(base_mem)
            bad_p.mem[off] ^= 0x55
            rb = Run(lib_p, bad_p).go()
            if rb.writes or bytes(rb.proc.mem[0:len(base_mem)]) != bytearray(base_mem)[:0] + bytearray([base_mem[i] ^ (0x55 if i == off else 0) for i in range(len(base_mem))]):
                ref_ok = False
    check(ref_ok, "guard & corrupted-site mismatches on x19/x20 refuse with 0 writes")

    # 7. Write-failure rollbacks on x19 & x20 for every write index 1..8
    rb_ok = True
    for lib_p, base_mem in ((lib19, stock_seg0), (lib20, applied_snap)):
        for k in range(1, len(design["patches"]) + 1):
            p_rb = Seg0Process(base_mem)
            r_rb = Run(lib_p, p_rb, fail_write=k).go()
            if bytes(p_rb.mem) != base_mem or "NOT DONE: a step failed" not in r_rb.text:
                rb_ok = False
    check(rb_ok, "write-failure rollbacks across all 8 write indices on x19 & x20 restore exact memory")

    # 8. Environment refusals
    r_o = Run(lib19, Seg0Process(stock_seg0), result_exists=True).go()
    check(not r_o.writes and not r_o.text, "O_EXCL refuses if result already exists")
    r_m = Run(lib19, Seg0Process(stock_seg0), fail_mem_open=True).go()
    check(not r_m.writes and "nothing is written" in r_m.text, "/proc/self/mem failure writes nothing")

    return n[0], fails
