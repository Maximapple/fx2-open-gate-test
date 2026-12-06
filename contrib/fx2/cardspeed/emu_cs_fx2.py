"""Run the three card-speed helper libraries of ILME-FX2 1.01 (levels 18 check, 19 apply, 20 put back; design cardspeed_off_fx2_v1)
in Unicorn against a simulated AArch64 camera process, then run the resulting in-memory libmpr.so code segment end-to-end
through all six card-class compare chains + the missing-from-tables 0x400 path + mutual-refusal check against Wave 1 cardspeed400_fx2_v1.
OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01).

  python -B emu_cs_fx2.py DESIGN_JSON LIB18 LIB19 LIB20 LIBMPR.so
"""
import json
import struct
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR, UC_HOOK_CODE, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5,
    UC_ARM64_REG_X8, UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X29,
    UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_CPACR_EL1,
)

sys.dont_write_bytecode = True
PAGE = 0x1000
LIB_BASE, STACK_TOP, STOP = 0x40000000, 0x7ff00000, 0x7fff0000
MPR_BASE = 0x7F90000000
RESULT = "/tmp_wbshd/readcheck_result.txt"
O_NEW, O_RDWR = 1 | 0x40 | 0x80, 2
NAMES = {56: "openat", 57: "close", 63: "read", 64: "write", 67: "pread64", 68: "pwrite64", 175: "geteuid"}
EIO, EEXIST, ENOENT, EBADF = -5, -17, -2, -9


def seg_info(z):
    phoff = struct.unpack_from("<Q", z, 0x20)[0]
    es, n = struct.unpack_from("<HH", z, 0x36)
    return [struct.unpack_from("<IIQQQQQQ", z, phoff + i * es) for i in range(n)]


def build_maps_text(libmpr_bytes, base=MPR_BASE):
    lines = ["00400000-00410000 r-xp 00000000 00:01 1 /usr/bin/im.elf"]
    for s in seg_info(libmpr_bytes):
        if s[0] != 1:
            continue
        p_flags, p_off, p_va, p_memsz = s[1], s[2], s[3], s[6]
        lo = (base + p_va) & ~(PAGE - 1)
        hi = (base + p_va + p_memsz + PAGE - 1) & ~(PAGE - 1)
        fo = p_off & ~(PAGE - 1)
        perms = ("r" if p_flags & 4 else "-") + ("w" if p_flags & 2 else "-") + ("x" if p_flags & 1 else "-") + "p"
        lines.append("%010x-%010x %s %08x b3:0f 12345 /usr/lib/libmpr.so" % (lo, hi, perms, fo))
    return "\n".join(lines) + "\n"


class MprProcess:
    def __init__(self, libmpr, maps_text):
        self.z, self.maps_text = libmpr, maps_text
        self.regions = []
        for line in maps_text.splitlines():
            if not line.strip():
                continue
            p = line.split(None, 5)
            lo, hi = (int(x, 16) for x in p[0].split("-"))
            self.regions.append([lo, hi, p[1], int(p[2], 16), p[5].strip() if len(p) > 5 else ""])
        base = [r for r in self.regions if r[4].endswith("/libmpr.so") and r[3] == 0]
        assert len(base) == 1
        self.base = base[0][0]
        self.pages, self.written = {}, set()

    def clone(self):
        c = object.__new__(MprProcess)
        c.__dict__.update(self.__dict__)
        c.pages = {pa: bytearray(d) for pa, d in self.pages.items()}
        c.written = set()
        return c

    def region_of(self, addr):
        for r in self.regions:
            if r[0] <= addr < r[1] and r[2] != "---p":
                return r
        return None

    def page(self, pa):
        if pa not in self.pages:
            r = self.region_of(pa)
            data = bytearray(PAGE)
            if r and r[4].endswith("/libmpr.so"):
                fo = r[3] + (pa - r[0])
                chunk = self.z[fo:fo + PAGE]
                data[:len(chunk)] = chunk
            self.pages[pa] = data
        return self.pages[pa]

    def read(self, addr, n):
        if n <= 0 or self.region_of(addr) is None or self.region_of(addr + n - 1) is None:
            return None
        out = bytearray()
        a = addr
        while a < addr + n:
            pa = a & ~(PAGE - 1)
            if self.region_of(pa) is None:
                return None
            out += self.page(pa)[a - pa:min(addr + n, pa + PAGE) - pa]
            a = pa + PAGE
        return bytes(out)

    def write(self, addr, data):
        n = len(data)
        for probe in (addr, addr + n - 1):
            if self.region_of(probe) is None:
                return False
        a, i = addr, 0
        while i < n:
            pa = a & ~(PAGE - 1)
            self.page(pa)
            k = min(n - i, pa + PAGE - a)
            self.pages[pa][a - pa:a - pa + k] = data[i:i + k]
            self.written.add(pa)
            a, i = pa + PAGE, i + k
        return True

    def materialized_image(self):
        img = bytearray(self.z)
        r0 = [r for r in self.regions if r[4].endswith("/libmpr.so") and r[3] == 0][0]
        for pa in self.written:
            if r0[0] <= pa < r0[1]:
                fo = r0[3] + (pa - r0[0])
                end = min(len(img), fo + PAGE)
                img[fo:end] = self.pages[pa][:end - fo]
        return bytes(img)


class Run:
    def __init__(self, lib, proc, maps_override=None, result_exists=False, fail_write=None, unseen_write=None, fail_mem_open=False, short_write=None):
        self.log, self.fds, self.next_fd = [], {}, 3
        self.result, self.bad, self.writes, self.nwrite = bytearray(), [], [], 0
        self.proc = proc
        self.maps = (maps_override if maps_override is not None else proc.maps_text).encode()
        self.fail_write, self.unseen_write, self.result_exists = fail_write, unseen_write, result_exists
        self.fail_mem_open, self.short_write = fail_mem_open, short_write
        self.opened_mem_flags = None
        data = Path(lib).read_bytes()
        segs = [s for s in seg_info(data) if s[0] == 1]
        hi = max(s[3] + s[6] for s in segs)
        self.mu = mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        mu.mem_map(LIB_BASE, (hi + 0x10000) & ~(PAGE - 1))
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
                assert info & 0xFFFFFFFF == 1027, "unexpected relocation type"
                mu.mem_write(LIB_BASE + off, struct.pack("<Q", LIB_BASE + add))
        ia = by[".init_array"]
        self.inits = [struct.unpack_from("<Q", bytes(mu.mem_read(LIB_BASE + ia[3], ia[5])), k)[0] for k in range(0, ia[5], 8)]
        mu.mem_map(STACK_TOP - 0x100000, 0x100000)
        mu.mem_map(STOP, PAGE)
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
        self.log.append((name, a0, a1, a2, a3))
        if name == "geteuid":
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
                self.next_fd += 1; self.fds[fd] = ("result",)
                return self.ret(fd)
            if path == "/proc/self/maps":
                if flags != 0:
                    self.bad.append("maps opened with flags %#x" % flags)
                self.next_fd += 1; self.fds[fd] = ("maps", 0)
                return self.ret(fd)
            if path == "/proc/self/mem":
                self.opened_mem_flags = flags
                if self.fail_mem_open:
                    return self.ret(-13)
                self.next_fd += 1; self.fds[fd] = ("procmem",)
                return self.ret(fd)
            self.bad.append("unexpected path: %s" % path)
            return self.ret(ENOENT)
        if name == "close":
            self.fds.pop(a0, None)
            return self.ret(0)
        if name == "read":
            f = self.fds.get(a0)
            if not f or f[0] != "maps":
                return self.ret(EBADF)
            pos = f[1]
            chunk = self.maps[pos:pos + a2]
            mu.mem_write(a1, chunk)
            self.fds[a0] = ("maps", pos + len(chunk))
            return self.ret(len(chunk))
        if name == "write":
            f = self.fds.get(a0)
            if not f or f[0] != "result":
                self.bad.append("write to non-result fd")
                return self.ret(EBADF)
            self.result += bytes(mu.mem_read(a1, a2))
            return self.ret(a2)
        if name == "pread64":
            f = self.fds.get(a0)
            if not f or f[0] != "procmem":
                self.bad.append("pread64 on non-procmem fd")
                return self.ret(EBADF)
            blob = self.proc.read(s64(a3), a2)
            if blob is None:
                return self.ret(EIO)
            mu.mem_write(a1, blob)
            return self.ret(a2)
        if name == "pwrite64":
            f = self.fds.get(a0)
            addr, n = s64(a3), a2
            if not f or f[0] != "procmem":
                self.bad.append("pwrite64 on non-procmem fd")
                return self.ret(EBADF)
            if self.opened_mem_flags != O_RDWR:
                self.bad.append("pwrite64 with /proc/self/mem read-only")
            self.nwrite += 1
            data = bytes(mu.mem_read(a1, n))
            self.writes.append((addr, n, data))
            if self.fail_write == self.nwrite:
                return self.ret(EIO)
            if self.unseen_write == self.nwrite:
                return self.ret(n)
            if self.short_write == self.nwrite:
                if n > 1:
                    self.proc.write(addr, data[:n // 2])
                return self.ret(n // 2)
            if not self.proc.write(addr, data):
                return self.ret(EIO)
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


def outcome(text):
    for key, tag in (
        ("UNDO INCOMPLETE", "undo incomplete"),
        ("NOT DONE: a step failed", "rolled back"),
        ("NOTHING TO DO", "nothing to do"),
        ("DONE: every site holds", "done"),
        ("verdict: READY", "ready"),
        ("verdict: APPLIED", "applied"),
        ("verdict: NOT READY", "not ready"),
    ):
        if key in text:
            return tag
    if "nothing is written" in text:
        return "nothing written"
    return "?"


def semantic_check(img, fn_va, expect_patched):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ins = {i.address: i for i in md.disasm(img[fn_va:fn_va + 604], fn_va)}
    rate_off = int(ins[fn_va + 0x124].op_str.split("#")[1].rstrip("]"), 16)
    fmt_off = int(ins[fn_va + 0x1c8].op_str.split("#")[1].rstrip("]"), 16)
    IMG = 0x10000000

    def run_chain(entry, rate, tail):
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        mu.mem_map(IMG, (len(img) + 0xFFFFF) & ~0xFFFFF)
        mu.mem_write(IMG, img)
        mu.mem_map(0x20000000, 0x100000)
        fp = 0x20080000
        mu.mem_write(fp + rate_off, struct.pack("<I", rate))
        mu.mem_write(fp + fmt_off, struct.pack("<H", 4 if tail else 0))
        inh, flag = 0x20090000, 0x20090100
        mu.mem_write(inh, struct.pack("<I", 0))
        mu.mem_write(flag, b"\0")
        mu.reg_write(UC_ARM64_REG_X29, fp)
        mu.reg_write(UC_ARM64_REG_SP, fp - 0x400)
        mu.reg_write(UC_ARM64_REG_X19, inh)
        mu.reg_write(UC_ARM64_REG_X22, flag)
        mu.reg_write(UC_ARM64_REG_X20, 0)
        mu.reg_write(UC_ARM64_REG_X21, 0)
        mu.reg_write(UC_ARM64_REG_LR, 0x30000000)
        mu.mem_map(0x30000000, 0x1000)

        def hk(u, addr, s, _):
            if addr in (IMG + fn_va + 0x14c, IMG + fn_va + 0x1e4):
                u.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hk)
        mu.emu_start(IMG + entry, 0, count=2000)
        return struct.unpack("<I", bytes(mu.mem_read(inh, 4)))[0]

    chains = [
        (fn_va + 0x124, 0x50,  0x800,  0),
        (fn_va + 0x198, 0x78,  0x1000, 0),
        (fn_va + 0x1b8, 0x190, 0x2000, 1),
        (fn_va + 0x1ec, 0x258, 0x4000, 1),
        (fn_va + 0x218, 0x546, 0x8000, 0),
        (fn_va + 0x238, 0xa8c, 0x8000, 0),
    ]
    for entry, thr, bit, tail in chains:
        low = run_chain(entry, 1, tail)
        high = run_chain(entry, 0xFFFF, tail)
        if expect_patched:
            if low != 0 or high != 0:
                return False
            if tail and run_chain(entry, 0xFFFF, 0) != 0:
                return False
        else:
            if low != bit or high != 0:
                return False
            if tail and run_chain(entry, 0xFFFF, 0) != bit:
                return False
    return run_chain(fn_va + 0x248, 0xFFFF, 1) == 0x400


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    design = json.loads(Path(args[0]).read_text(encoding="utf8"))
    libs = {18: args[1], 19: args[2], 20: args[3]}
    mpr = Path(args[4]).read_bytes()
    maps_text = build_maps_text(mpr)
    fails, n = [], [0]

    def check(cond, text):
        n[0] += 1
        print(("PASS  " if cond else "FAIL  ") + text)
        if not cond:
            fails.append(text)

    template = MprProcess(mpr, maps_text)
    BASE = template.base
    fn_va = int(design["function"]["va"], 16)
    sites = [(int(s["va"], 16), bytes.fromhex(s["stock"]), bytes.fromhex(s["new"])) for s in design["sites"]]
    g_va, g_len = int(design["guard"]["va"], 16), design["guard"]["len"]
    guard = bytes.fromhex(design["guard"]["stock"])
    assert mpr[g_va:g_va + g_len] == guard

    def fresh():
        return template.clone()

    def run(level, proc, **kw):
        return Run(libs[level], proc, **kw).go()

    def memory_is(proc, applied_sites):
        want = {}
        for pa in proc.written:
            want[pa] = bytearray(fresh().page(pa))
        for va, old, new in sites:
            if va in applied_sites:
                a = BASE + va
                pa = a & ~(PAGE - 1)
                want.setdefault(pa, bytearray(fresh().page(pa)))[a - pa:a - pa + 4] = new
        for pa in set(proc.written) | set(want):
            ref = want.get(pa, bytearray(fresh().page(pa)))
            if bytes(proc.page(pa)) != bytes(ref):
                return False
        return True

    SV = {va for va, o, nw in sites}
    # 1. check on stock
    p = fresh()
    r = run(18, p)
    check(r.fault is None and not r.bad and outcome(r.text) == "ready" and not r.writes and not p.written,
          "check (18) on stock: READY, no write, only whitelisted syscalls")
    check(r.opened_mem_flags == 0, "check opens /proc/self/mem read-only")
    # 2. apply
    p = fresh()
    r = run(19, p)
    check(r.fault is None and not r.bad and outcome(r.text) == "done", "apply (19) on stock: DONE")
    check(r.opened_mem_flags == O_RDWR, "apply opens /proc/self/mem read-write")
    check(len(r.writes) == len(sites) and all(w[0] - BASE == s[0] and w[2] == s[2] and w[1] == 4 for w, s in zip(r.writes, sites)),
          "apply makes exactly %d writes of 4 bytes, to the design's sites, in order, with NOP" % len(sites))
    check(memory_is(p, SV), "after apply every written page equals the file with exactly the two sites NOPed")
    check(semantic_check(p.materialized_image(), fn_va, True),
          "end-to-end semantic check on post-apply memory: all 6 chains never inhibit, 0x400 preserved")
    r = run(18, p)
    check(outcome(r.text) == "applied" and not r.writes, "check on the applied state: APPLIED")
    r = run(19, p)
    check(outcome(r.text) == "nothing to do" and not r.writes, "apply again: NOTHING TO DO")
    r = run(20, p)
    check(r.fault is None and not r.bad and outcome(r.text) == "done" and len(r.writes) == len(sites) and
          [w[0] - BASE for w in r.writes] == [s[0] for s in reversed(sites)], "put back (20): DONE, the sites in reverse order")
    check(memory_is(p, set()), "after put back every written page equals the file")
    check(semantic_check(p.materialized_image(), fn_va, False),
          "end-to-end semantic check on post-putback memory: stock behavior restored")
    r = run(20, p)
    check(outcome(r.text) == "nothing to do" and not r.writes, "put back again: NOTHING TO DO")
    # Mutual refusal with Wave 1 cardspeed400_fx2_v1 (touches 0x105884 and 0x105894 inside guard range)
    p = fresh()
    p.write(BASE + fn_va + 0x1c0, bytes.fromhex("e0318052"))  # altered instruction at 0x105884 (Wave 1 cardspeed400 site)
    r18, r19, r20 = run(18, p), run(19, p), run(20, p)
    check(outcome(r18.text) == "not ready" and not r19.writes and not r20.writes and "nothing is written" in r19.text,
          "mutual refusal against Wave 1 cardspeed400 (0x105884 altered): F18 NOT READY, F19/F20 write nothing")
    # 3. refusal: every byte of guard range and ELF header mutated one at a time
    site_bytes = {va + k for va, o, nw in sites for k in range(4)}
    bad_list = []
    count = 0
    for what, base_off, ln in (("guard", g_va, g_len), ("ELF header", 0, 64)):
        for k in range(ln):
            off = base_off + k
            if off in site_bytes:
                continue
            p = fresh()
            a = BASE + off
            cur = p.read(a, 1)
            p.write(a, bytes([cur[0] ^ 0x10]))
            before = {pa: bytes(p.page(pa)) for pa in p.written}
            for lvl in (19, 20):
                r = run(lvl, p)
                count += 1
                if not (r.fault is None and not r.bad and not r.writes and "nothing is written" in r.text and
                        before == {pa: bytes(p.page(pa)) for pa in p.written}):
                    bad_list.append((what, hex(off), lvl))
    check(not bad_list, "apply and put back refuse when any ONE byte of the %d-byte guard range or 64-byte ELF header differs (%d runs): nothing written %s" % (g_len, count, bad_list[:3]))
    for k, (va, old, new) in enumerate(sites):
        p = fresh()
        p.write(BASE + va, bytes.fromhex("deadbeef"))
        r = run(19, p)
        r2 = run(20, p)
        check(not r.writes and not r2.writes and "holds neither instruction" in r.text,
              "site %d (%#x) holding another instruction: apply and put back write nothing" % (k, va))
    # 4. write failures: fail_write, unseen_write, short_write
    ok = True
    for mode in ("fail_write", "unseen_write", "short_write"):
        for k in range(1, len(sites) + 1):
            p = fresh()
            r = run(19, p, **{mode: k})
            if not (r.fault is None and not r.bad and outcome(r.text) == "rolled back" and memory_is(p, set())):
                ok = False
                print("   apply %s at write %d -> %s" % (mode, k, outcome(r.text)))
            p = fresh()
            run(19, p)
            r = run(20, p, **{mode: k})
            if not (r.fault is None and not r.bad and outcome(r.text) == "rolled back" and memory_is(p, SV)):
                ok = False
                print("   put back %s at write %d -> %s" % (mode, k, outcome(r.text)))
    check(ok, "write failure / cut short / unseen write (each write, 3 ways, apply and put back) ends NOT DONE with rollback")
    # 5. partial states
    for k, (va, old, new) in enumerate(sites):
        p = fresh()
        p.write(BASE + va, new)
        r = run(18, p)
        check(outcome(r.text) == "not ready" and not r.writes, "check with only site %d applied: NOT READY (mixed), no write" % k)
        r = run(19, p)
        check(outcome(r.text) == "done" and memory_is(p, SV), "apply completes a state with only site %d applied" % k)
        p = fresh()
        p.write(BASE + va, new)
        r = run(20, p)
        check(outcome(r.text) == "done" and memory_is(p, set()), "put back returns a state with only site %d applied" % k)
    # 6. environment
    p = fresh()
    r = run(19, p, fail_mem_open=True)
    check(not r.writes and not r.bad, "/proc/self/mem cannot be opened: nothing written")
    no_lib = "\n".join(l for l in maps_text.splitlines() if "libmpr.so" not in l) + "\n"
    r = run(19, fresh(), maps_override=no_lib)
    check(not r.writes and "not mapped" in r.text, "libmpr.so not in /proc/self/maps: nothing written")
    no_exec = "\n".join(l.replace(" r-xp ", " r--p ", 1) if "libmpr.so" in l and " r-xp " in l else l for l in maps_text.splitlines()) + "\n"
    r = run(19, fresh(), maps_override=no_exec)
    check(not r.writes, "libmpr.so text in non-executable mapping: nothing written")
    moved = "\n".join(l.replace(" 00000000 ", " 00001000 ", 1) if "libmpr.so" in l and " r-xp " in l else l for l in maps_text.splitlines()) + "\n"
    r = run(19, fresh(), maps_override=moved)
    check(not r.writes, "libmpr.so text mapped from another file offset: nothing written")
    r = run(19, fresh(), result_exists=True)
    check(not r.writes and not r.text, "result file already exists: library does nothing at all")
    print("%s: %d checks, %d failed" % (design["design"], n[0], len(fails)))
    if fails:
        raise SystemExit(1)
    print("%s: all %d checks passed" % (design["design"], n[0]))


if __name__ == "__main__":
    main()
