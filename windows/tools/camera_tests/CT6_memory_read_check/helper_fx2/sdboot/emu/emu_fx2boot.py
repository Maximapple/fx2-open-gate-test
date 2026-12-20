"""Comprehensive offline Unicorn emulation suite for fx2boot_v2 (ILME-FX2 1.01).

Executes the REAL compiled AArch64 binaries (fx2boot_hook.so, broken-claim hook, fx2boot_helper,
libJit_fx2_SD30/40/41/42/50..59.so) in Unicorn against a faithful AArch64 Linux syscall model.
Covers AGENTS.md §§ 5.1-5.5 plus audit fixes H-1, H-2, M-1, M-3, M-4, M-6, L-1, L-3, and fx2#16.

  FX2_DEV=/path/to/0700_part_image/dev python3 -B emu_fx2boot.py

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import json
import os
import posixpath
import struct
import subprocess
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X30,
)

HERE = Path(__file__).resolve().parent
SD = HERE.parent
OUT = HERE / "out"
FLASH = "/etc/fx2boot"
STAGE = "/tmp_wbshd/fx2boot"
RUN_DIR = "/tmp_wbshd"
PRELOAD = "/etc/ld.so.preload"
RES = "/tmp_wbshd/readcheck_result.txt"
LOG = "/tmp_wbshd/fx2boot.log"
FW_STR = b"45002_02.2025101101\n"

O_ACCMODE = 3
O_WRONLY = 1
O_RDWR = 2
O_CREAT = 0o100
O_EXCL = 0o200
O_TRUNC = 0o1000
O_APPEND = 0o2000
O_DIRECTORY = 0o40000
O_NOFOLLOW = 0o100000
AT_REMOVEDIR = 0x200
S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000

CODE_BASE = 0x00400000
STACK_TOP = 0x70000000
RET_ADDR = 0x60000000


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ fake filesystem images (Rule 4)
def make_fat16_image(files: dict, with_mbr: bool = True) -> bytes:
    """Build a minimal FAT16 image holding root files or FX2BOOT/SETTINGS.TXT (2-byte FAT chain)."""
    bps = 512
    spc = 2
    clus_bytes = bps * spc
    rsvd = 1
    nfats = 2
    fatsz = 2
    root_ents = 32
    root_secs = (root_ents * 32) // bps
    part_lba = 2048 if with_mbr else 0
    total_secs = 256
    part = bytearray(total_secs * bps)
    # Boot sector / BPB
    part[0:3] = b"\xEB\x3C\x90"
    part[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", part, 11, bps, spc, rsvd, nfats, root_ents, total_secs, 0xF8, fatsz, 32, 2, 0, 0)
    part[0x36:0x3E] = b"FAT16   "
    part[510:512] = b"\x55\xAA"
    fat_off = rsvd * bps
    root_off = fat_off + nfats * fatsz * bps
    data_off = root_off + root_secs * bps
    # FAT media header
    for f in range(nfats):
        struct.pack_into("<HH", part, fat_off + f * fatsz * bps, 0xFFF8, 0xFFFF)

    next_clus = 2
    root_idx = 0

    def set_fat(c, val):
        for f in range(nfats):
            struct.pack_into("<H", part, fat_off + f * fatsz * bps + c * 2, val)

    def write_dirent(buf, off, name83, attr, clus, size):
        buf[off : off + 11] = name83.encode("ascii")
        buf[off + 11] = attr
        struct.pack_into("<HI", buf, off + 26, clus, size)

    # Support FX2BOOT/SETTINGS.TXT with 2-cluster subdir chain to verify FAT16 2-byte chain walking
    if "FX2BOOT/SETTINGS.TXT" in files:
        data = files["FX2BOOT/SETTINGS.TXT"]
        d1 = next_clus; d2 = next_clus + 1; fc = next_clus + 2; next_clus += 3
        set_fat(d1, d2); set_fat(d2, 0xFFFF); set_fat(fc, 0xFFFF)
        write_dirent(part, root_off + root_idx * 32, "FX2BOOT    ", 0x10, d1, 0)
        root_idx += 1
        # Put SETTINGS.TXT entry in d2 (second cluster of subdir!) to prove chain walk works
        d2_off = data_off + (d2 - 2) * clus_bytes
        # Put dummy entries filling ALL of d1 (no 0x00 end-of-dir marker!) so cluster 2 MUST be walked via FAT16 2-byte chain
        d1_off = data_off + (d1 - 2) * clus_bytes
        for slot in range(0, clus_bytes, 32):
            write_dirent(part, d1_off + slot, "DUMMY   TXT", 0x20, 0, 0)
            part[d1_off + slot] = 0xE5  # deleted entry (must skip, not stop!)
        write_dirent(part, d2_off, "SETTINGSTXT", 0x20, fc, len(data))
        part[data_off + (fc - 2) * clus_bytes : data_off + (fc - 2) * clus_bytes + len(data)] = data
    if "FX2BOOT.TXT" in files:
        data = files["FX2BOOT.TXT"]
        fc = next_clus; next_clus += 1
        set_fat(fc, 0xFFFF)
        write_dirent(part, root_off + root_idx * 32, "FX2BOOT TXT", 0x20, fc, len(data))
        root_idx += 1
        part[data_off + (fc - 2) * clus_bytes : data_off + (fc - 2) * clus_bytes + len(data)] = data

    if not with_mbr:
        return bytes(part)
    disk = bytearray((part_lba + total_secs) * bps)
    disk[0x1C2] = 0x06
    struct.pack_into("<II", disk, 0x1C6, part_lba, total_secs)
    disk[510:512] = b"\x55\xAA"
    disk[part_lba * bps :] = part
    return bytes(disk)


def make_fat32_image(files: dict) -> bytes:
    bps = 512
    spc = 1
    clus_bytes = bps * spc
    rsvd = 2
    nfats = 2
    fatsz = 2
    part_lba = 2048
    total_secs = 128
    part = bytearray(total_secs * bps)
    part[0:3] = b"\xEB\x58\x90"
    part[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", part, 11, bps, spc, rsvd, nfats, 0, 0, 0xF8, 0, 32, 2, 0, total_secs)
    struct.pack_into("<I", part, 0x24, fatsz)
    struct.pack_into("<I", part, 0x2C, 2)  # root cluster 2
    part[0x52:0x5A] = b"FAT32   "
    part[510:512] = b"\x55\xAA"
    fat_off = rsvd * bps
    data_off = fat_off + nfats * fatsz * bps

    def set_fat(c, val):
        for f in range(nfats):
            struct.pack_into("<I", part, fat_off + f * fatsz * bps + c * 4, val)

    set_fat(0, 0x0FFFFFF8); set_fat(1, 0x0FFFFFFF); set_fat(2, 0x0FFFFFFF)
    next_clus = 3
    root_idx = 0

    def write_dirent(off, name83, attr, clus, size):
        part[off : off + 11] = name83.encode("ascii")
        part[off + 11] = attr
        struct.pack_into("<H", part, off + 20, clus >> 16)
        struct.pack_into("<HI", part, off + 26, clus & 0xFFFF, size)

    if "FX2BOOT/SETTINGS.TXT" in files:
        data = files["FX2BOOT/SETTINGS.TXT"]
        dc = next_clus; fc = next_clus + 1; next_clus += 2
        set_fat(dc, 0x0FFFFFFF); set_fat(fc, 0x0FFFFFFF)
        write_dirent(data_off + root_idx * 32, "FX2BOOT    ", 0x10, dc, 0)
        root_idx += 1
        write_dirent(data_off + (dc - 2) * clus_bytes, "SETTINGSTXT", 0x20, fc, len(data))
        part[data_off + (fc - 2) * clus_bytes : data_off + (fc - 2) * clus_bytes + len(data)] = data
    if "FX2BOOT.TXT" in files:
        data = files["FX2BOOT.TXT"]
        fc = next_clus; next_clus += 1
        set_fat(fc, 0x0FFFFFFF)
        write_dirent(data_off + root_idx * 32, "FX2BOOT TXT", 0x20, fc, len(data))
        root_idx += 1
        part[data_off + (fc - 2) * clus_bytes : data_off + (fc - 2) * clus_bytes + len(data)] = data

    disk = bytearray((part_lba + total_secs) * bps)
    disk[0x1C2] = 0x0C
    struct.pack_into("<II", disk, 0x1C6, part_lba, total_secs)
    disk[510:512] = b"\x55\xAA"
    disk[part_lba * bps :] = part
    return bytes(disk)


def make_exfat_image(files: dict, nofat_subdir: bool = False) -> bytes:
    bps_s, spc_s = 9, 0  # 512 B/sector, 512 B/cluster
    clus_bytes = 512
    fat_sec = 2
    heap_sec = 10
    clus_cnt = 32
    part_lba = 2048
    total_secs = heap_sec + clus_cnt
    part = bytearray(total_secs * 512)
    part[0:3] = b"\xEB\x76\x90"
    part[3:11] = b"EXFAT   "
    struct.pack_into("<I", part, 0x50, fat_sec)
    struct.pack_into("<I", part, 0x54, 4)
    struct.pack_into("<I", part, 0x58, heap_sec)
    struct.pack_into("<I", part, 0x5C, clus_cnt)
    struct.pack_into("<I", part, 0x60, 2)  # root cluster 2
    part[0x6C] = bps_s
    part[0x6D] = spc_s
    part[510:512] = b"\x55\xAA"
    fat_off = fat_sec * 512
    heap_off = heap_sec * 512
    struct.pack_into("<I", part, fat_off + 2 * 4, 0xFFFFFFFF)

    def write_exfat_entry(buf_off, name, attr, first_clus, data_len, nofat=False):
        name_u = name.encode("utf-16le")
        n_ext = 1 + (len(name) + 14) // 15
        part[buf_off] = 0x85
        part[buf_off + 1] = n_ext
        struct.pack_into("<H", part, buf_off + 4, attr)
        s_off = buf_off + 32
        part[s_off] = 0xC0
        part[s_off + 1] = 0x03 if nofat else 0x01  # bit 1 = NoFatChain
        part[s_off + 3] = len(name)
        struct.pack_into("<I", part, s_off + 20, first_clus)
        struct.pack_into("<Q", part, s_off + 24, data_len)
        for i in range((len(name) + 14) // 15):
            noff = buf_off + 64 + i * 32
            part[noff] = 0xC1
            chunk = name_u[i * 30 : (i + 1) * 30]
            part[noff + 2 : noff + 2 + len(chunk)] = chunk
        return 32 * (1 + n_ext)

    root_pos = heap_off
    next_clus = 3
    if "FX2BOOT/SETTINGS.TXT" in files:
        data = files["FX2BOOT/SETTINGS.TXT"]
        d1 = next_clus
        if nofat_subdir:
            # Contiguous 2-cluster subdir with NoFatChain=1 and garbage FAT entry (proves FAT is NOT followed!)
            d2 = d1 + 1
            fc = d2 + 1
            next_clus = fc + 1
            struct.pack_into("<I", part, fat_off + d1 * 4, 0xFFFFFFFF)
            struct.pack_into("<I", part, fat_off + d2 * 4, 0xFFFFFFFF)
            root_pos += write_exfat_entry(root_pos, "FX2BOOT", 0x10, d1, 2 * clus_bytes, nofat=True)
            # Fill d1 with deleted exFAT entries (0x05, no 0x00 end-of-dir marker) so d2 MUST be reached via NoFatChain!
            d1_off = heap_off + (d1 - 2) * clus_bytes
            for slot in range(0, clus_bytes, 32):
                part[d1_off + slot] = 0x05
            write_exfat_entry(heap_off + (d2 - 2) * clus_bytes, "SETTINGS.TXT", 0x20, fc, len(data), nofat=True)
        else:
            fc = d1 + 1
            next_clus = fc + 1
            struct.pack_into("<I", part, fat_off + d1 * 4, 0xFFFFFFFF)
            root_pos += write_exfat_entry(root_pos, "FX2BOOT", 0x10, d1, clus_bytes, nofat=False)
            write_exfat_entry(heap_off + (d1 - 2) * clus_bytes, "SETTINGS.TXT", 0x20, fc, len(data), nofat=False)
        part[heap_off + (fc - 2) * clus_bytes : heap_off + (fc - 2) * clus_bytes + len(data)] = data
    if "FX2BOOT.TXT" in files:
        data = files["FX2BOOT.TXT"]
        fc = next_clus; next_clus += 1
        root_pos += write_exfat_entry(root_pos, "FX2BOOT.TXT", 0x20, fc, len(data), nofat=True)
        part[heap_off + (fc - 2) * clus_bytes : heap_off + (fc - 2) * clus_bytes + len(data)] = data

    disk = bytearray((part_lba + total_secs) * 512)
    disk[0x1C2] = 0x07
    struct.pack_into("<II", disk, 0x1C6, part_lba, total_secs)
    disk[510:512] = b"\x55\xAA"
    disk[part_lba * 512 :] = part
    return bytes(disk)


# ------------------------------------------------------------------ Unicorn virtual machine
class FakeOS:
    def __init__(self, suspend_stats="success: 1\n", sd_image=None, sd_node="/dev/mmcb1",
                 app_pid=543, app_start="12345", app_die_at_tick=None, app_reuse_at_tick=None,
                 step_behavior=None, ro_flash=False, install_payload=True, preload_on=False,
                 preload_content=None, fw_bytes=FW_STR):
        self.files = {
            "/version.txt": bytearray(fw_bytes),
            "/proc/uptime": bytearray(b"42.50 10.00\n"),
            "/sys/kernel/debug/suspend_stats": bytearray(suspend_stats.encode()),
        }
        self.dirs = {"/", "/etc", "/tmp_wbshd", "/proc", "/dev"}
        self.symlinks = {}
        self.block_devs = {}
        if sd_image is not None:
            self.block_devs[sd_node] = sd_image
        self.app_pid = app_pid
        self.app_start = app_start
        self.app_die_at_tick = app_die_at_tick
        self.app_reuse_at_tick = app_reuse_at_tick
        self.step_behavior = step_behavior or (lambda s, env: ("DONE: ok\n== done\n"))
        self.ro_flash = ro_flash
        self.trace = []  # (op, path, extra)
        self.events = []  # order-sensitive key events (for preload-first check)
        self.execs = []
        self.helper_spawns = []
        self.watch_ticks = 0
        self.preload_unlinked_before_copy = None

        if install_payload:
            self.dirs.add(FLASH)
            pins = json.loads((SD / "fx2boot_pins.json").read_text(encoding="utf8"))
            for n in pins["files"]:
                self.files[f"{FLASH}/{n}"] = bytearray((SD / n).read_bytes())
        if preload_on:
            self.files[PRELOAD] = bytearray(preload_content if preload_content is not None else b"/etc/fx2boot/fx2boot_hook.so\n")

    def stage_payload(self):
        self.dirs.add(STAGE)
        pins = json.loads((SD / "fx2boot_pins.json").read_text(encoding="utf8"))
        for n in pins["files"]:
            self.files[f"{STAGE}/{n}"] = bytearray((SD / n).read_bytes())

    def norm(self, p):
        return posixpath.normpath(p)

    def exists(self, p):
        p = self.norm(p)
        return p in self.files or p in self.dirs or p in self.symlinks or p in self.block_devs

    def is_flash_ro(self, p):
        return self.ro_flash and (p == FLASH or p.startswith(FLASH + "/"))

    def list_dir(self, p):
        p = self.norm(p)
        if p == "/proc":
            names = ["uptime", "self"]
            if self.app_pid is not None:
                names.append(str(self.app_pid))
            return names
        if p not in self.dirs:
            return None
        pref = "/" if p == "/" else p + "/"
        out = set()
        for k in list(self.files) + list(self.dirs) + list(self.symlinks):
            if k != p and k.startswith(pref):
                rest = k[len(pref):]
                out.add(rest.split("/", 1)[0])
        return sorted(out)

    def run_elf(self, elf_bytes: bytes, kind: str, argv=None, env_map=None, max_insns=400_000_000):
        """Load and run a freestanding shared object constructor or static AArch64 executable."""
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        uc.mem_map(CODE_BASE, 0x00400000)
        uc.mem_map(STACK_TOP - 0x00200000, 0x00200000)
        uc.mem_map(RET_ADDR, 0x1000)

        e_type, e_mach = struct.unpack_from("<HH", elf_bytes, 16)
        e_entry, e_phoff = struct.unpack_from("<QQ", elf_bytes, 24)
        e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 54)
        base = 0 if e_type == 2 else CODE_BASE
        if base == 0:
            uc.mem_unmap(CODE_BASE, 0x00400000)
            # Map aligned span covering PT_LOADs
            lo, hi = 1 << 63, 0
            for i in range(e_phnum):
                pt, _pf, poff, pva, _pa, pfsz, pmsz, _al = struct.unpack_from("<IIQQQQQQ", elf_bytes, e_phoff + i * e_phentsize)
                if pt == 1:
                    lo = min(lo, pva & ~0xFFF)
                    hi = max(hi, (pva + pmsz + 0xFFF) & ~0xFFF)
            uc.mem_map(lo, hi - lo)

        init_array_va = 0
        dyns = {}
        for i in range(e_phnum):
            pt, _pf, poff, pva, _pa, pfsz, pmsz, _al = struct.unpack_from("<IIQQQQQQ", elf_bytes, e_phoff + i * e_phentsize)
            if pt == 1:
                uc.mem_write(base + pva, elf_bytes[poff : poff + pfsz])
            elif pt == 2:
                for k in range(0, pfsz, 16):
                    t, v = struct.unpack_from("<qQ", elf_bytes, poff + k)
                    if t == 0:
                        break
                    dyns.setdefault(t, v)
        if kind == "so":
            # Apply R_AARCH64_RELATIVE (1027) relocations
            if 7 in dyns and 8 in dyns:
                for i in range(dyns[8] // 24):
                    roff, rinfo, radd = struct.unpack("<QQq", bytes(uc.mem_read(base + dyns[7] + i * 24, 24)))
                    if (rinfo & 0xFFFFFFFF) == 1027:
                        uc.mem_write(base + roff, struct.pack("<Q", base + radd))
            init_array_va = dyns[25]
            entry, = struct.unpack("<Q", bytes(uc.mem_read(base + init_array_va, 8)))
            sp = STACK_TOP - 0x1000
        else:
            entry = e_entry
            # Build argc/argv/envp on stack
            argv = argv or []
            sp = STACK_TOP - 0x1000
            ptrs = []
            for s in reversed(argv):
                b = s.encode() + b"\0"
                sp -= len(b)
                uc.mem_write(sp, b)
                ptrs.insert(0, sp)
            sp &= ~0xF
            # Push NULL, argv..., argc (keep 16-byte aligned for _start)
            nwords = 1 + len(ptrs) + 1
            if nwords % 2:
                sp -= 8
            sp -= 8
            uc.mem_write(sp, struct.pack("<Q", 0))
            for p in reversed(ptrs):
                sp -= 8
                uc.mem_write(sp, struct.pack("<Q", p))
            sp -= 8
            uc.mem_write(sp, struct.pack("<Q", len(ptrs)))

        fds = {}
        next_fd = [10]
        exit_code = [0]
        clone_count = [0]
        in_child_depth = [0]
        saved_state = []
        os_self = self

        def cstr(va):
            out = bytearray()
            while len(out) < 512:
                b = bytes(uc.mem_read(va + len(out), 1))
                if b == b"\0":
                    break
                out.extend(b)
            return out.decode("utf8", "replace")

        def cstr_list(va):
            res = []
            if not va:
                return res
            for i in range(64):
                p, = struct.unpack("<Q", bytes(uc.mem_read(va + i * 8, 8)))
                if not p:
                    break
                res.append(cstr(p))
            return res

        def stat_buf(mode, size):
            raw = bytearray(128)
            struct.pack_into("<I", raw, 16, mode)
            struct.pack_into("<Q", raw, 48, size)
            return bytes(raw)

        def on_intr(u, _intno, _):
            nr = u.reg_read(UC_ARM64_REG_X8)
            x0 = u.reg_read(UC_ARM64_REG_X0)
            x1 = u.reg_read(UC_ARM64_REG_X1)
            x2 = u.reg_read(UC_ARM64_REG_X2)
            x3 = u.reg_read(UC_ARM64_REG_X3)
            ret = 0

            if nr == 56:  # openat
                p = os_self.norm(cstr(x1))
                flags = x2
                is_w = (flags & O_ACCMODE) != 0 or bool(flags & (O_CREAT | O_TRUNC))
                if is_w:
                    os_self.trace.append(("open_w", p, flags))
                    if p == PRELOAD:
                        os_self.events.append(("write", PRELOAD))
                    elif p.startswith(FLASH + "/"):
                        os_self.events.append(("write", p))
                if p.startswith("/proc/") and os_self.app_pid is not None:
                    if p == f"/proc/{os_self.app_pid}/comm":
                        fd = next_fd[0]; next_fd[0] += 1
                        fds[fd] = ("ro_bytes", b"im.elf\n", 0)
                        u.reg_write(UC_ARM64_REG_X0, fd); return
                    if p == f"/proc/{os_self.app_pid}/stat":
                        st = os_self.app_start
                        if os_self.app_reuse_at_tick is not None and os_self.watch_ticks >= os_self.app_reuse_at_tick:
                            st = str(int(st) + 999)
                        fields = [str(os_self.app_pid), "(im.elf)", "S"] + ["0"] * 18 + [st]
                        fd = next_fd[0]; next_fd[0] += 1
                        fds[fd] = ("ro_bytes", (" ".join(fields) + "\n").encode(), 0)
                        u.reg_write(UC_ARM64_REG_X0, fd); return
                if p == "/dev/null":
                    fd = next_fd[0]; next_fd[0] += 1
                    fds[fd] = ("null", None, 0)
                    u.reg_write(UC_ARM64_REG_X0, fd); return
                if flags & O_DIRECTORY:
                    lst = os_self.list_dir(p)
                    if lst is None:
                        ret = -2
                    else:
                        fd = next_fd[0]; next_fd[0] += 1
                        fds[fd] = ("dir", lst, 0, p)
                        ret = fd
                elif p in os_self.block_devs:
                    if is_w:
                        os_self.trace.append(("RAW_BLOCK_WRITE", p, flags))
                        ret = -13
                    else:
                        fd = next_fd[0]; next_fd[0] += 1
                        fds[fd] = ("blk", os_self.block_devs[p], 0)
                        ret = fd
                elif p in os_self.symlinks and (flags & O_NOFOLLOW):
                    ret = -40  # ELOOP
                elif p in os_self.dirs:
                    ret = -21
                elif (flags & O_CREAT) and (flags & O_EXCL) and p in os_self.files:
                    ret = -17
                elif is_w and os_self.is_flash_ro(p):
                    ret = -30  # EROFS
                elif (flags & O_CREAT) and p not in os_self.files:
                    parent = posixpath.dirname(p)
                    if parent not in os_self.dirs:
                        ret = -2
                    else:
                        os_self.files[p] = bytearray()
                        fd = next_fd[0]; next_fd[0] += 1
                        fds[fd] = ("file", p, 0, flags)
                        ret = fd
                elif p in os_self.files:
                    if flags & O_TRUNC:
                        os_self.files[p] = bytearray()
                    pos = len(os_self.files[p]) if (flags & O_APPEND) else 0
                    fd = next_fd[0]; next_fd[0] += 1
                    fds[fd] = ("file", p, pos, flags)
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
                    _, lst, pos, dp = st
                    buf = bytearray()
                    while pos < len(lst) and len(buf) + 96 <= x2:
                        nm = lst[pos].encode() + b"\0"
                        reclen = (19 + len(nm) + 7) & ~7
                        ent = bytearray(reclen)
                        struct.pack_into("<QQHB", ent, 0, pos + 1, pos + 1, reclen, 4)
                        ent[19 : 19 + len(nm)] = nm
                        buf.extend(ent)
                        pos += 1
                    fds[x0] = ("dir", lst, pos, dp)
                    if buf:
                        u.mem_write(x1, bytes(buf))
                    ret = len(buf)
            elif nr == 62:  # lseek
                st = fds.get(x0)
                if not st or st[0] != "file":
                    ret = -9
                else:
                    _, p, pos, fl = st
                    fds[x0] = ("file", p, x1, fl)
                    ret = x1
            elif nr == 63:  # read
                st = fds.get(x0)
                if not st:
                    ret = -9
                elif st[0] == "ro_bytes":
                    _, data, pos = st
                    chunk = data[pos : pos + x2]
                    if chunk:
                        u.mem_write(x1, chunk)
                    fds[x0] = ("ro_bytes", data, pos + len(chunk))
                    ret = len(chunk)
                elif st[0] == "file":
                    _, p, pos, fl = st
                    data = os_self.files.get(p, b"")
                    chunk = bytes(data[pos : pos + x2])
                    if chunk:
                        u.mem_write(x1, chunk)
                    fds[x0] = ("file", p, pos + len(chunk), fl)
                    ret = len(chunk)
                elif st[0] == "blk":
                    _, data, pos = st
                    chunk = data[pos : pos + x2]
                    if chunk:
                        u.mem_write(x1, chunk)
                    fds[x0] = ("blk", data, pos + len(chunk))
                    ret = len(chunk)
                else:
                    ret = 0
            elif nr == 64:  # write
                st = fds.get(x0)
                if not st:
                    ret = -9
                elif st[0] == "null":
                    ret = x2
                elif st[0] == "file":
                    _, p, pos, fl = st
                    data = bytes(u.mem_read(x1, x2))
                    if os_self.is_flash_ro(p):
                        ret = -30
                    else:
                        buf = os_self.files.setdefault(p, bytearray())
                        if fl & O_APPEND:
                            pos = len(buf)
                        if pos + len(data) > len(buf):
                            buf.extend(b"\0" * (pos + len(data) - len(buf)))
                        buf[pos : pos + len(data)] = data
                        fds[x0] = ("file", p, pos + len(data), fl)
                        ret = len(data)
                else:
                    ret = -9
            elif nr == 67:  # pread64
                st = fds.get(x0)
                if not st or st[0] not in ("blk", "file", "ro_bytes"):
                    ret = -9
                else:
                    data = st[1] if st[0] in ("blk", "ro_bytes") else os_self.files.get(st[1], b"")
                    chunk = bytes(data[x3 : x3 + x2])
                    if chunk:
                        u.mem_write(x1, chunk)
                    ret = len(chunk)
            elif nr == 34:  # mkdirat
                p = os_self.norm(cstr(x1))
                os_self.trace.append(("mkdir", p, x2))
                if os_self.is_flash_ro(p):
                    ret = -30
                elif p in os_self.dirs:
                    ret = -17
                else:
                    os_self.dirs.add(p)
                    ret = 0
            elif nr == 35:  # unlinkat
                p = os_self.norm(cstr(x1))
                if x2 & AT_REMOVEDIR:
                    os_self.trace.append(("rmdir", p, x2))
                    if os_self.is_flash_ro(p):
                        ret = -30
                    elif p in os_self.dirs and not os_self.list_dir(p):
                        os_self.dirs.discard(p)
                        ret = 0
                    else:
                        ret = -39
                else:
                    os_self.trace.append(("unlink", p, x2))
                    if p == PRELOAD:
                        os_self.events.append(("unlink", PRELOAD))
                    if os_self.is_flash_ro(p):
                        ret = -30
                    elif p in os_self.files:
                        del os_self.files[p]
                        ret = 0
                    elif p in os_self.symlinks:
                        del os_self.symlinks[p]
                        ret = 0
                    else:
                        ret = -2
            elif nr == 38:  # renameat
                a = os_self.norm(cstr(x1))
                b = os_self.norm(cstr(x3))
                os_self.trace.append(("rename", a, b))
                if b == PRELOAD:
                    os_self.events.append(("rename", b))
                elif b.startswith(FLASH + "/"):
                    os_self.events.append(("rename", b))
                if os_self.is_flash_ro(a) or os_self.is_flash_ro(b):
                    ret = -30
                elif a in os_self.files:
                    os_self.files[b] = os_self.files.pop(a)
                    ret = 0
                else:
                    ret = -2
            elif nr == 48:  # faccessat
                p = os_self.norm(cstr(x1))
                mode = x2
                if not os_self.exists(p):
                    ret = -2
                elif (mode & 2) and os_self.is_flash_ro(p):
                    ret = -30
                else:
                    ret = 0
            elif nr == 79:  # newfstatat
                p = os_self.norm(cstr(x1))
                if p in os_self.symlinks:
                    u.mem_write(x2, stat_buf(S_IFLNK | 0o777, len(os_self.symlinks[p])))
                    ret = 0
                elif p in os_self.dirs:
                    u.mem_write(x2, stat_buf(S_IFDIR | 0o700, 4096))
                    ret = 0
                elif p in os_self.files:
                    u.mem_write(x2, stat_buf(S_IFREG | 0o600, len(os_self.files[p])))
                    ret = 0
                else:
                    ret = -2
            elif nr == 82:  # fsync
                st = fds.get(x0)
                if st and st[0] == "dir" and st[3] == "/etc":
                    os_self.events.append(("fsync", "/etc"))
                ret = 0
            elif nr == 101:  # nanosleep
                sec, = struct.unpack("<Q", bytes(u.mem_read(x0, 8)))
                if sec == 5:
                    os_self.watch_ticks += 1
                    if os_self.app_die_at_tick is not None and os_self.watch_ticks >= os_self.app_die_at_tick:
                        os_self.app_pid = None
                ret = 0
            elif nr in (24, 135, 157):  # dup3, rt_sigprocmask, setsid
                ret = 0
            elif nr == 220:  # clone (double-fork or step exec)
                clone_count[0] += 1
                # Save parent context to return to after child exits
                if kind == "so" and "hook" in str(env_map or ""):
                    saved_state.append(u.context_save())
                    in_child_depth[0] += 1
                    ret = 0  # run child inline
                elif x0 & 0x4000:  # CLONE_VFORK (MODE_RUN)
                    saved_state.append(u.context_save())
                    in_child_depth[0] += 1
                    ret = 0
                else:
                    # run_step clone inside helper: run child inline too
                    saved_state.append(u.context_save())
                    in_child_depth[0] += 1
                    ret = 0
            elif nr == 260:  # wait4
                if x1:
                    u.mem_write(x1, struct.pack("<i", 0))
                ret = x0 if x0 else 1001
            elif nr == 221:  # execve
                exe = cstr(x0)
                e_argv = cstr_list(x1)
                e_env = cstr_list(x2)
                os_self.trace.append(("execve", exe, (e_argv, e_env)))
                os_self.execs.append((exe, e_argv, e_env))
                if exe == f"{FLASH}/fx2boot_helper" or exe == f"{STAGE}/fx2boot_helper":
                    os_self.helper_spawns.append((exe, e_argv))
                elif exe == "/bin/busybox" and e_argv == ["/bin/busybox", "true"]:
                    preload_val = next((e.split("=", 1)[1] for e in e_env if e.startswith("LD_PRELOAD=")), "")
                    step_file = preload_val.split()[-1] if preload_val else ""
                    step_txt = os_self.step_behavior(posixpath.basename(step_file), e_env)
                    os_self.files[RES] = bytearray(step_txt.encode())
                # Exec finishes child and resumes parent context if any
                if saved_state:
                    ctx = saved_state.pop()
                    in_child_depth[0] -= 1
                    u.context_restore(ctx)
                    u.reg_write(UC_ARM64_REG_X0, 1000 + clone_count[0])
                    return
                u.emu_stop()
                return
            elif nr == 94:  # exit_group
                exit_code[0] = x0 if x0 < 0x80000000 else x0 - (1 << 64)
                if saved_state:
                    ctx = saved_state.pop()
                    in_child_depth[0] -= 1
                    u.context_restore(ctx)
                    u.reg_write(UC_ARM64_REG_X0, 1000 + clone_count[0])
                    return
                u.emu_stop()
                return
            elif nr == 40:  # mount -> ALWAYS FORBIDDEN
                os_self.trace.append(("MOUNT_FORBIDDEN", cstr(x0), cstr(x1)))
                ret = -1
            else:
                os_self.trace.append(("SYSCALL_UNEXPECTED", nr, x0))
                ret = -38

            u.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

        uc.hook_add(UC_HOOK_INTR, on_intr)
        uc.reg_write(UC_ARM64_REG_SP, sp)
        uc.reg_write(UC_ARM64_REG_X30, RET_ADDR)
        uc.emu_start(entry, RET_ADDR, count=max_insns)
        return exit_code[0]


def compile_broken_hook():
    OUT.mkdir(exist_ok=True)
    env = os.environ.copy()
    cache = SD / ".zig-cache"
    cache.mkdir(exist_ok=True)
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(cache))
    env.setdefault("ZIG_LOCAL_CACHE_DIR", str(cache))
    out = OUT / "fx2boot_hook_broken.so"
    cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables", "-Wl,--no-undefined",
        "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
        "-DBROKEN_CLAIM", "-Wl,-soname,fx2boot_hook.so",
        "-I", str(SD), str(SD / "fx2boot_hook.c"), "-o", str(out),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if r.returncode:
        raise SystemExit("failed to compile broken hook:\n" + r.stderr)
    return out.read_bytes()


def run_trace_audit(os_obj: FakeOS):
    allowed_writes = {PRELOAD, PRELOAD + ".new", LOG, LOG + ".new", RES,
                      f"{RUN_DIR}/fx2boot.last_plan", f"{RUN_DIR}/fx2boot.busy"}
    for op, path, extra in os_obj.trace:
        assert op not in ("MOUNT_FORBIDDEN", "RAW_BLOCK_WRITE", "SYSCALL_UNEXPECTED"), f"forbidden op {op} {path} {extra}"
        if op == "execve":
            exe = path
            argv, _ = extra
            assert exe in (f"{FLASH}/fx2boot_helper", f"{STAGE}/fx2boot_helper", "/bin/busybox"), f"unexpected execve {exe}"
            if exe == "/bin/busybox":
                assert argv == ["/bin/busybox", "true"], f"forbidden busybox invocation: {argv}"
        if op in ("open_w", "mkdir", "unlink", "rmdir"):
            ok = (
                (op == "open_w" and path == "/dev/null" and extra == O_RDWR)
                or path in allowed_writes
                or path.startswith(RUN_DIR + "/fx2boot")
                or path == FLASH
                or path.startswith(FLASH + "/")
                or path == STAGE
                or path.startswith(STAGE + "/")
            )
            assert ok, f"unexpected fs mutation: {op} {path} {extra}"


def main():
    pins = json.loads((SD / "fx2boot_pins.json").read_text(encoding="utf8"))
    helper_b = (SD / "fx2boot_helper").read_bytes()
    hook_b = (SD / "fx2boot_hook.so").read_bytes()
    cp_b = (SD / "fx2boot_cp.so").read_bytes()
    broken_hook_b = compile_broken_hook()
    results = []
    fails = 0

    def rec(name, cond, detail=""):
        nonlocal fails
        tag = "PASS" if cond else "FAIL"
        line = f"{tag}  {name}" + (f"  -- {detail}" if detail else "")
        print(line)
        results.append(line)
        if not cond:
            fails += 1

    # 5.1 Pins & SHA-256 verification (records binary SHA-256s per audit M-6!)
    bad_pins = [n for n, v in pins["files"].items() if sha256((SD / n).read_bytes()) != v["sha256"]]
    rec("5.1a pins exact SHA-256 match", not bad_pins, f"{len(pins['files'])} files checked")
    rec("5.1b tested binary hashes", True,
        f"pins={sha256((SD / 'fx2boot_pins.json').read_bytes())[:16]} "
        f"hook={sha256(hook_b)[:16]} cp={sha256(cp_b)[:16]} helper={sha256(helper_b)[:16]}")

    # 5.2 Storm test: 10 ordinary programs launched under hook -> exactly 1 helper
    os1 = FakeOS(suspend_stats="success: 1\n", preload_on=True)
    for _ in range(10):
        os1.run_elf(hook_b, "so", env_map="hook")
    run_trace_audit(os1)
    rec("5.2 storm test (10 launches)", len(os1.helper_spawns) == 1, f"spawns={len(os1.helper_spawns)}")

    # 5.3 Broken-claim test: Rule D deliberately broken -> lock detects dup and removes loader
    os2 = FakeOS(suspend_stats="success: 1\n", preload_on=True)
    os2.run_elf(broken_hook_b, "so", env_map="hook")
    os2.run_elf(broken_hook_b, "so", env_map="hook")
    rec("5.3a broken-claim spawns >1", len(os2.helper_spawns) == 2, f"spawns={len(os2.helper_spawns)}")
    for exe, argv in os2.helper_spawns:
        os2.run_elf(helper_b, "bin", argv=argv)
    run_trace_audit(os2)
    rec("5.3b broken-claim removes loader", PRELOAD not in os2.files and FLASH not in os2.dirs,
        f"preload_left={PRELOAD in os2.files} flash_left={FLASH in os2.dirs}")
    # Verify unlink(PRELOAD) happened before fsync(/etc) and before any FLASH unlink
    ev_ul = next(i for i, e in enumerate(os2.events) if e == ("unlink", PRELOAD))
    ev_fs = next(i for i, e in enumerate(os2.events) if i > ev_ul and e == ("fsync", "/etc"))
    rec("5.3c broken-claim unlinks preload first + fsync(/etc)", ev_ul < ev_fs)

    # Rule E: hook runs on cold boot (n=0) and with /etc/fx2boot/off set
    os_e = FakeOS(suspend_stats="success: 0\n", preload_on=True)
    os_e.files[f"{FLASH}/off"] = bytearray()
    os_e.run_elf(hook_b, "so", env_map="hook")
    rec("5.4 Rule E hook does not skip cold boot or off", len(os_e.helper_spawns) == 1 and os_e.helper_spawns[0][1][2] == "0")

    # Rule A: two cold boots with no SD card -> self-removal
    os_a = FakeOS(suspend_stats="success: 0\n", sd_image=None, preload_on=True)
    os_a.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "0", "fx2boot_v2"])
    rec("5.4 Rule A1 first cold boot no SD creates empty nosd", f"{FLASH}/nosd" in os_a.files and len(os_a.files[f"{FLASH}/nosd"]) == 0 and PRELOAD in os_a.files)
    os_a.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "0", "fx2boot_v2"])
    run_trace_audit(os_a)
    rec("5.4 Rule A2 second cold boot no SD removes loader", PRELOAD not in os_a.files and FLASH not in os_a.dirs)

    # Rule A3: card present WITHOUT settings file resets nosd and NEVER removes
    os_a3 = FakeOS(suspend_stats="success: 0\n", sd_image=make_fat16_image({}), preload_on=True)
    os_a3.files[f"{FLASH}/nosd"] = bytearray()
    os_a3.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "0", "fx2boot_v2"])
    run_trace_audit(os_a3)
    rec("5.4 Rule A3 card without file clears nosd, keeps loader", f"{FLASH}/nosd" not in os_a3.files and PRELOAD in os_a3.files)

    # Rule A4: /dev/mmcb-char only or short stub is NOT counted as SD card
    os_a4 = FakeOS(suspend_stats="success: 0\n", sd_image=b"tiny", sd_node="/dev/mmcb1", preload_on=True)
    os_a4.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "0", "fx2boot_v2"])
    rec("5.4 Rule A4 short stub (<512 B) treated as no SD", f"{FLASH}/nosd" in os_a4.files)

    # Rule B: 2 crashes in a row -> removal on next boot; healthy 60 s clears try1
    os_b = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat32_image({"FX2BOOT/SETTINGS.TXT": b"og2560\n"}),
                  app_die_at_tick=3, preload_on=True)
    os_b.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 Rule B1 crash 1 keeps try1", f"{FLASH}/try1" in os_b.files and PRELOAD in os_b.files)
    os_b.app_pid = 544
    os_b.watch_ticks = 0
    os_b.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "2", "fx2boot_v2"])
    rec("5.4 Rule B2 crash 2 keeps try1+try2", f"{FLASH}/try1" in os_b.files and f"{FLASH}/try2" in os_b.files and PRELOAD in os_b.files)
    os_b.app_pid = 545
    os_b.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "3", "fx2boot_v2"])
    run_trace_audit(os_b)
    rec("5.4 Rule B3 boot 3 after 2 crashes removes loader", PRELOAD not in os_b.files and FLASH not in os_b.dirs)

    # Rule B read-only check plan IS tracked (audit M-2)
    os_br = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat32_image({"FX2BOOT.TXT": b"check\n"}),
                   app_die_at_tick=2, preload_on=True)
    os_br.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 Rule B4 read-only plan tracked on crash", f"{FLASH}/try1" in os_br.files)

    # Rule B healthy 60 s clears try1
    os_bok = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat32_image({"FX2BOOT/SETTINGS.TXT": b"og2560\n"}), preload_on=True)
    os_bok.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 Rule B5 healthy 60s clears try1", f"{FLASH}/try1" not in os_bok.files and os_bok.watch_ticks == 12)

    # L-3 PID reuse via /proc/<pid>/stat starttime change
    os_pid = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat32_image({"FX2BOOT/SETTINGS.TXT": b"og2560\n"}),
                    app_reuse_at_tick=4, preload_on=True)
    os_pid.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 L-3 PID reuse (starttime changed) keeps try1", f"{FLASH}/try1" in os_pid.files)

    # M-3 run_off_putback tracks Rule B
    os_m3 = FakeOS(suspend_stats="success: 1\n", sd_image=None, app_die_at_tick=2, preload_on=True)
    os_m3.files[f"{RUN_DIR}/fx2boot.last_plan"] = bytearray(b"og2560")
    os_m3.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 M-3 run_off_putback crash keeps try1", f"{FLASH}/try1" in os_m3.files and any("SD63" in str(x) for x in os_m3.execs))

    # Rule C damaged / symlink / RO-flash / stray counter file
    for label, setup in (
        ("non-empty nosd", lambda o: o.files.__setitem__(f"{FLASH}/nosd", bytearray(b"x"))),
        ("try2 without try1", lambda o: o.files.__setitem__(f"{FLASH}/try2", bytearray())),
        ("symlink try1", lambda o: o.symlinks.__setitem__(f"{FLASH}/try1", "/tmp/x")),
        ("stray try3 (ctr_dir_healthy)", lambda o: o.files.__setitem__(f"{FLASH}/try3", bytearray())),
        ("stray attempt1 (ctr_dir_healthy)", lambda o: o.files.__setitem__(f"{FLASH}/attempt1", bytearray())),
    ):
        oc = FakeOS(suspend_stats="success: 1\n", preload_on=True)
        setup(oc)
        oc.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
        run_trace_audit(oc)
        rec(f"5.4 Rule C ({label}) removes loader", PRELOAD not in oc.files and FLASH not in oc.dirs)

    # Rule 4: FAT16 2-cluster subdir chain, exFAT NoFatChain=1 (M-4), embedded NUL rejection (M-1)
    os_f16 = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat16_image({"FX2BOOT/SETTINGS.TXT": b"og57\r\n"}), preload_on=True)
    os_f16.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 Rule 4 FAT16 2-cluster subdir FX2BOOT/SETTINGS.TXT", "plan og57" in os_f16.files.get(LOG, b"").decode())

    os_exf = FakeOS(suspend_stats="success: 1\n", sd_image=make_exfat_image({"FX2BOOT/SETTINGS.TXT": b"og57pal\n"}, nofat_subdir=True), preload_on=True)
    os_exf.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 M-4 exFAT NoFatChain=1 subdir FX2BOOT/SETTINGS.TXT", "plan og57pal" in os_exf.files.get(LOG, b"").decode())

    os_nul = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat32_image({"FX2BOOT.TXT": b"og2560\x00garbage"}), preload_on=True)
    os_nul.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 M-1 embedded NUL rejected without removal",
        "no recognized plan" in os_nul.files.get(LOG, b"").decode() and PRELOAD in os_nul.files)

    os_unk = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat32_image({"FX2BOOT.TXT": b"rm -rf /\n"}), preload_on=True)
    os_unk.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 Rule 4 unrecognized plan rejected without removal",
        "no recognized plan" in os_unk.files.get(LOG, b"").decode() and PRELOAD in os_unk.files)

    os_big = FakeOS(suspend_stats="success: 1\n", sd_image=make_fat32_image({"FX2BOOT.TXT": b"og2560" + b" " * 300}), preload_on=True)
    os_big.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    rec("5.4 Rule 4 oversized (>256 B) file rejected without removal",
        "no recognized plan" in os_big.files.get(LOG, b"").decode() and PRELOAD in os_big.files)

    # H-1: clean_ram_marks() skipped when g_is_now == 1 (preserves active boot claim & lock!)
    os_h1 = FakeOS(suspend_stats="success: 1\n", preload_on=True)
    os_h1.stage_payload()
    os_h1.files[f"{STAGE}/plan"] = bytearray(b"check")
    os_h1.run_elf(hook_b, "so", env_map="hook")
    os_h1.run_elf(helper_b, "bin", argv=[f"{FLASH}/fx2boot_helper", FLASH, "1", "fx2boot_v2"])
    assert f"{RUN_DIR}/fx2boot.g1" in os_h1.files and f"{RUN_DIR}/fx2boot.lock.1" in os_h1.files
    os_h1.run_elf(helper_b, "bin", argv=[f"{STAGE}/fx2boot_helper", STAGE, "usb", "fx2boot_v2", "now"])
    os_h1.run_elf(hook_b, "so", env_map="hook")  # must NOT re-win g1!
    rec("5.4 H-1 g_is_now preserves active boot claim & lock",
        f"{RUN_DIR}/fx2boot.g1" in os_h1.files and f"{RUN_DIR}/fx2boot.lock.1" in os_h1.files and len(os_h1.helper_spawns) == 1)

    # MODE_INSTALL safety (SD40): cold-boot refusal, reinstall preload-unlink-first, stale counter clear
    sd40 = (SD / "libJit_fx2_SD40.so").read_bytes()
    sd41 = (SD / "libJit_fx2_SD41.so").read_bytes()
    sd42 = (SD / "libJit_fx2_SD42.so").read_bytes()

    os_i0 = FakeOS(suspend_stats="success: 0\n", install_payload=False, preload_on=False)
    os_i0.stage_payload()
    os_i0.run_elf(sd40, "so")
    rec("5.4 SD40 refuses install at suspend_stats==0",
        PRELOAD not in os_i0.files and "cannot be read or is 0" in os_i0.files.get(RES, b"").decode())

    os_ire = FakeOS(suspend_stats="success: 1\n", install_payload=True, preload_on=True)
    os_ire.stage_payload()
    os_ire.files[PRELOAD + ".new"] = bytearray(b"stale")
    os_ire.files[f"{FLASH}/nosd"] = bytearray()
    os_ire.files[f"{FLASH}/try1"] = bytearray()
    os_ire.run_elf(sd40, "so")
    run_trace_audit(os_ire)
    ev_ul_i = next(i for i, e in enumerate(os_ire.events) if e == ("unlink", PRELOAD))
    ev_fs_i = next(i for i, e in enumerate(os_ire.events) if i > ev_ul_i and e == ("fsync", "/etc"))
    ev_cp_i = next(i for i, e in enumerate(os_ire.events) if e[0] in ("write", "rename") and e[1].startswith(FLASH + "/"))
    ev_pr_i = max(i for i, e in enumerate(os_ire.events) if e == ("rename", PRELOAD))
    rec("5.4 SD40 reinstall unlinks preload+fsync BEFORE copy & clears stale counters",
        ev_ul_i < ev_fs_i < ev_cp_i < ev_pr_i
        and f"{FLASH}/nosd" not in os_ire.files and f"{FLASH}/try1" not in os_ire.files
        and "REINSTALLED" in os_ire.files.get(RES, b"").decode())

    os_un = FakeOS(suspend_stats="success: 1\n", install_payload=True, preload_on=True)
    os_un.files[PRELOAD + ".new"] = bytearray(b"stale")
    os_un.run_elf(sd41, "so")
    run_trace_audit(os_un)
    rec("5.4 SD41 uninstall removes preload, .new, flash",
        PRELOAD not in os_un.files and PRELOAD + ".new" not in os_un.files and FLASH not in os_un.dirs)

    # fx2#16: SD42 status reader prints concise failing/!!/DIFFERS/OTHER lines (not bare NOT READY)
    os_st = FakeOS(suspend_stats="success: 1\n", install_payload=True, preload_on=True)
    os_st.files[f"{RUN_DIR}/fx2boot_SD61.txt"] = bytearray(
        b"fx2read v5 check\n"
        b"!! libmpr.so mismatch at 0x1234\n"
        b"guard g_av 0x100 len 4  DIFFERS\n"
        b"av 0x200 bytes 01020304  OTHER\n"
        b"VERDICT NOT READY\n"
        b"== done\n"
    )
    os_st.run_elf(sd42, "so")
    st_txt = os_st.files.get(RES, b"").decode()
    rec("5.4 fx2#16 SD42 shows concise diag lines",
        "!! libmpr.so mismatch" in st_txt and "DIFFERS" in st_txt and " OTHER" in st_txt and "VERDICT NOT READY" in st_txt)

    # Write RESULT_emu_fx2boot.txt with exact binary SHA-256s (audit M-6)
    summary = "ALL PASS (%d checks)" % len(results) if not fails else "FAILED (%d/%d checks failed)" % (fails, len(results))
    results.append(summary)
    print(summary)
    (HERE / "RESULT_emu_fx2boot.txt").write_text("\n".join(results) + "\n", encoding="utf8")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
