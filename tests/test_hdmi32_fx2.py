"""Offline Unicorn ARM32 Thumb-2, AArch64 ELF, and lifecycle tests for ILME-FX2 1.01 HDMI 3:2 steps (HM43..HM48).

Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_GRP_JUMP, CS_MODE_THUMB, Cs
from capstone.arm import ARM_CC_AL, ARM_INS_B, ARM_INS_BX, ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG
from capstone.arm_const import ARM_REG_IP, ARM_REG_PC, ARM_REG_R0, ARM_REG_R1, ARM_REG_R5, ARM_REG_R6, ARM_REG_R7, ARM_REG_R8, ARM_REG_SB, ARM_REG_SP
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ERR_FETCH_PROT,
    UC_ERR_WRITE_PROT,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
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
from unicorn.arm_const import (
    UC_ARM_REG_FP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_SB,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import ct1_common as c  # noqa: E402
import fx2_apply  # noqa: E402
import fx2_run  # noqa: E402

DESIGNS = ROOT / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
CP_BASE = 0x108000
CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x02000000
DRIVE_MODE_ADDR = 0x01750D9C


def find_cpapp():
    for var in ("FX2_CPAPP_B", "FX2_CPAPP"):
        env = os.environ.get(var)
        if env and Path(env).is_file():
            return Path(env)
    return None


def parse_elf64(path: Path) -> dict:
    elf = path.read_bytes()
    assert len(elf) <= 65520, f"{path.name}: {len(elf)} > 65520"
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1
    e_type, e_machine = struct.unpack_from("<HH", elf, 0x10)
    assert e_type == 3 and e_machine == 183
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff, pf))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    assert dyn_ph is not None
    va2off = lambda va: next(poff + va - pva for pva, pfsz, _, poff, _ in loads if pva <= va < pva + pfsz)
    cstr = lambda off: elf[off : elf.index(b"\0", off)].decode("ascii")
    dyns = []
    off = dyn_ph[2]
    while off < dyn_ph[2] + dyn_ph[1]:
        t, v = struct.unpack_from("<qQ", elf, off)
        off += 16
        if t == 0:
            break
        dyns.append((t, v))
    dmap = {t: v for t, v in dyns}
    strtab = va2off(dmap[5])
    symtab = va2off(dmap[6])
    assert [cstr(strtab + v) for t, v in dyns if t == 1] == ["libsencore.so"]
    assert cstr(strtab + dmap[14]) == "libJit.so"
    assert dmap.get(27, 0) == 8
    _, nchain = struct.unpack_from("<II", elf, va2off(dmap[4]))
    syms, undef = {}, set()
    for si in range(nchain):
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", elf, symtab + si * 24)
        nm = cstr(strtab + st_name) if st_name else ""
        syms[si] = nm
        if si > 0 and st_shndx == 0:
            undef.add(nm)
    assert undef == {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}, undef
    relas = []
    for bt, st in ((7, 8), (23, 2)):
        if bt in dmap:
            ro = va2off(dmap[bt])
            for j in range(0, dmap[st], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, ro + j)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "init_array_va": dmap[25], "syms": syms, "relas": relas}


def run_elf_on_ram(elf_info: dict, ram: bytearray, fail_on_write_num=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    SO_BASE, STUB_BASE, DMA_BUF, DMA_PHYS = 0x10000000, 0x20000000, 0x30000000, 0x410000000
    STACK, STOP = 0x40000000, 0x50000000
    for b, sz in ((SO_BASE, 0x100000), (STUB_BASE, 0x1000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(b, sz)
    mu.mem_map(DMA_BUF, 0x2000, UC_PROT_READ)
    elf = elf_info["bytes"]
    for pva, pfsz, _, poff, _ in elf_info["loads"]:
        mu.mem_write(SO_BASE + pva, elf[poff : poff + pfsz])
    stubs = {"_Z9dmm_allocjPj": STUB_BASE, "_Z8dmm_freej": STUB_BASE + 16, "sen_dma_transfer": STUB_BASE + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for r_off, r_type, r_sym, r_add in elf_info["relas"]:
        if r_type == 1027:
            val = SO_BASE + r_add
        elif r_type in (1025, 1026):
            val = stubs[elf_info["syms"][r_sym]] + r_add
        else:
            raise AssertionError(f"unsupported reloc {r_type}")
        mu.mem_write(SO_BASE + r_off, struct.pack("<Q", val))

    st = {"dma_reads": [], "dma_writes": [], "alloc": 0, "files": {}, "mmap_rw": 0, "mmap_ro": 0, "dma_prot": UC_PROT_READ}
    xs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5]

    def ret(v):
        mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
        mu.reg_write(UC_ARM64_REG_PC, mu.reg_read(UC_ARM64_REG_LR))

    def on_alloc(*_):
        mu.mem_write(mu.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 1))
        st["alloc"] += 1
        ret(DMA_PHYS)

    def on_free(*_):
        st["alloc"] -= 1
        ret(0)

    def on_dma(*_):
        d, src, dst, n = (mu.reg_read(r) for r in xs[:4])
        if d == 0:
            assert dst == DMA_PHYS and src % 64 == 0 and n % 64 == 0 and n <= 4096
            st["dma_reads"].append((src, n))
            mu.mem_protect(DMA_BUF, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
            mu.mem_write(DMA_BUF, bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n]))
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            ret(0)
        elif d == 1:
            assert src == DMA_PHYS and dst % 64 == 0 and n == 64
            st["dma_writes"].append(dst)
            if fail_on_write_num and len(st["dma_writes"]) == fail_on_write_num:
                ret(1)
                return
            ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = mu.mem_read(DMA_BUF, n)
            ret(0)
        else:
            raise AssertionError(f"invalid dma dir {d}")

    mu.hook_add(UC_HOOK_CODE, on_alloc, begin=stubs["_Z9dmm_allocjPj"], end=stubs["_Z9dmm_allocjPj"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_free, begin=stubs["_Z8dmm_freej"], end=stubs["_Z8dmm_freej"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_dma, begin=stubs["sen_dma_transfer"], end=stubs["sen_dma_transfer"] + 3)

    def on_svc(*_):
        nr = mu.reg_read(UC_ARM64_REG_X8)
        a = [mu.reg_read(r) for r in xs]
        r = 0
        if nr == 56:
            p = bytearray()
            while (b := mu.mem_read(a[1] + len(p), 1)[0]) != 0:
                p.append(b)
            path = p.decode("utf8", "replace")
            if path == "/tmp_wbshd/readcheck_result.txt":
                st["files"][10] = bytearray()
                r = 10
            elif path == "/dev/mem":
                r = 11
            else:
                r = -2
        elif nr == 64:
            if a[0] == 10:
                st["files"][10] += mu.mem_read(a[1], a[2])
                r = a[2]
            else:
                r = -9
        elif nr == 63:
            r = 0
        elif nr == 222:
            assert a[4] == 11 and a[5] == (DMA_PHYS & ~0xFFF)
            if a[2] & 2:
                st["mmap_rw"] += 1
                st["dma_prot"] = UC_PROT_READ | UC_PROT_WRITE
            else:
                st["mmap_ro"] += 1
                st["dma_prot"] = UC_PROT_READ
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            r = DMA_BUF
        elif nr not in (57, 61, 175, 215):
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(UC_ARM64_REG_X0, r)

    mu.hook_add(UC_HOOK_INTR, on_svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(UC_ARM64_REG_LR, STOP)
    ctor = struct.unpack("<Q", mu.mem_read(SO_BASE + elf_info["init_array_va"], 8))[0]
    mu.emu_start(ctor, STOP, count=50_000_000)
    assert st["alloc"] == 0, "DMA buffer leaked"
    return st["files"][10].decode("utf8"), st


def make_ram_from_designs(cpapp=None) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    if cpapp is not None:
        img = cpapp.read_bytes()
        ram[CP_BASE - CP_RAM_BASE : CP_BASE - CP_RAM_BASE + len(img)] = img
    else:
        for fname in ("hdmi32_fx2_v1.json", "hdmi32_pro_fx2_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            for s in d["sites"]:
                a = int(s["ram_address"], 16)
                ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                b = bytes.fromhex(g["bytes"])
                ram[a - CP_RAM_BASE : a - CP_RAM_BASE + len(b)] = b
    return ram


def apply_design_to_ram(ram: bytearray, design_name: str):
    d = json.loads((DESIGNS / f"{design_name}.json").read_text(encoding="utf8"))
    for s in d["sites"]:
        a = int(s["ram_address"], 16)
        ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])


def make_thumb_uc(ram: bytearray):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Enforce XN on .rodata / .data (>= 0x00ccd000) matching FX2 cpapp-b.bin boundary
    mu.mem_map(0x00100000, 0x00CCD000 - 0x00100000, UC_PROT_ALL)
    mu.mem_map(0x00CCD000, 0x02100000 - 0x00CCD000, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_write(0x00100000, bytes(ram[:0x02000000]))
    STACK, STUB, STOP = 0x20000000, 0x21000000, 0x22000000
    mu.mem_map(STACK, 0x20000)
    mu.mem_map(STUB, 0x1000)
    mu.mem_map(STOP, 0x1000)
    mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
    mu.reg_write(UC_ARM_REG_LR, STOP | 1)
    return mu, STACK, STUB, STOP


def setup_fake_obj(mu, stub_base: int, dsq_code=0, dsq_active=0, aspect=8, aspect_alt=2, interlace=0):
    vtable = stub_base + 0x200
    obj = stub_base + 0xA00
    dsq_buf = stub_base + 0xA40
    mu.mem_write(obj, struct.pack("<I", vtable))
    mu.mem_write(dsq_buf, bytes([dsq_code, dsq_active, 0, 0]))
    handlers = {}
    for idx, (off, r0_val, r1_val) in enumerate((
        (0x688, 0x01E00000, 0x8),
        (0x798, dsq_buf, None),
        (0x4C0, aspect, None),
        (0x480, aspect_alt, None),
        (0x6D0, interlace, None),
        (0x4BC, 0, None),
    )):
        fn_addr = stub_base + 0x80 + idx * 8
        mu.mem_write(fn_addr, bytes.fromhex("704700bf"))  # bx lr; nop
        mu.mem_write(vtable + off, struct.pack("<I", fn_addr | 1))
        handlers[fn_addr] = (r0_val, r1_val)

    def on_stub(uc, addr, size, _):
        if addr in handlers:
            r0v, r1v = handlers[addr]
            uc.reg_write(UC_ARM_REG_R0, r0v)
            if r1v is not None:
                uc.reg_write(UC_ARM_REG_R1, r1v)

    def on_mmu_check(uc, addr, size, _):
        # 0x64f914 checks ARM MMU hardware permission and returns r0 unchanged if valid
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, on_stub, begin=stub_base + 0x80, end=stub_base + 0x100)
    mu.hook_add(UC_HOOK_CODE, on_mmu_check, begin=0x64F914, end=0x64F917)
    return obj


def walk_thumb_cfg(ram: bytearray, entries: list, code_ranges: list, allowed_store_fn, baseline_tbb=(0x1F9EA8, 0x1FA33A, 0x1FA5D2, 0x1FA74E)):
    """Static Thumb-2 CFG walker checking decode integrity, PC-as-store-source, stray stores, and unguarded TBB."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    in_ranges = lambda a: any(lo <= a < hi for lo, hi in code_ranges)

    visited = set()
    decoded_insns = {}
    issues = []
    work = [(e, None) for e in entries]

    while work:
        addr, cmp_state = work.pop()
        key = (addr, cmp_state)
        if key in visited or not in_ranges(addr):
            continue
        visited.add(key)

        off = addr - CP_RAM_BASE
        insns = list(md.disasm(bytes(ram[off : off + 4]), addr, count=1))
        if not insns or insns[0].address != addr:
            issues.append(("decode_failure", addr, ram[off : off + 4].hex()))
            continue
        insn = insns[0]
        mnem = insn.mnemonic
        op_str = insn.op_str
        decoded_insns[addr] = (insn.size, mnem, op_str, bytes(insn.bytes))
        next_addr = addr + insn.size

        for b_off in range(1, insn.size):
            if addr + b_off in decoded_insns:
                issues.append(("mid_insn_overlap", addr, f"{mnem} {op_str}"))

        base_mnem = mnem.split(".")[0]
        is_store = base_mnem in ("str", "strb", "strh", "strd", "stm", "stmdb", "stmia", "push")
        if is_store:
            ops = insn.operands
            src_ops = ops[:-1] if base_mnem.startswith("str") else ops
            if base_mnem == "strd":
                src_ops = ops[:2]
            for o in src_ops:
                if o.type == ARM_OP_REG and o.reg == ARM_REG_PC:
                    issues.append(("pc_store_source", addr, f"{mnem} {op_str}"))
            if not allowed_store_fn(addr, insn):
                issues.append(("stray_store", addr, f"{mnem} {op_str}"))

        if base_mnem == "tbb":
            idx_reg = insn.operands[0].mem.index
            strict_ok = (
                cmp_state is not None
                and cmp_state[0] == ARM_REG_R0
                and cmp_state[2] is True
                and cmp_state[3] is True
            )
            if not strict_ok and addr not in baseline_tbb:
                issues.append(("unguarded_tbb", addr, f"{mnem} {op_str} cmp_state={cmp_state}"))
            if cmp_state is not None and cmp_state[0] == idx_reg and cmp_state[2] is True:
                limit = cmp_state[1]
                for idx in range(limit + 1):
                    tb = ram[(addr + 4 + idx) - CP_RAM_BASE]
                    tgt = (addr + 4) + 2 * tb
                    work.append((tgt, None))
            continue

        if insn.id == ARM_INS_BX:
            continue
        if base_mnem == "pop" and any(o.type == ARM_OP_REG and o.reg == ARM_REG_PC for o in insn.operands):
            continue
        if insn.group(CS_GRP_JUMP) and insn.operands and insn.operands[-1].type == ARM_OP_IMM:
            tgt = insn.operands[-1].imm
            if insn.id == ARM_INS_B and insn.cc == ARM_CC_AL:
                if in_ranges(tgt):
                    work.append((tgt, None))
                continue
            if in_ranges(tgt):
                work.append((tgt, None))
            if mnem in ("bhi", "bhi.w") and cmp_state is not None:
                next_cmp = (cmp_state[0], cmp_state[1], True, insn.size == 2)
            else:
                next_cmp = None
            work.append((next_addr, next_cmp))
            continue
        if base_mnem == "bl":
            tgt = insn.operands[0].imm
            if in_ranges(tgt):
                work.append((tgt, None))
            work.append((next_addr, None))
            continue
        if base_mnem == "blx":
            work.append((next_addr, None))
            continue

        next_cmp = cmp_state
        if base_mnem == "cmp" and len(insn.operands) == 2 and insn.operands[0].type == ARM_OP_REG and insn.operands[1].type == ARM_OP_IMM:
            next_cmp = (insn.operands[0].reg, insn.operands[1].imm, False, False)
        elif cmp_state is not None:
            _, written_regs = insn.regs_access()
            if cmp_state[0] in written_regs:
                next_cmp = None

        work.append((next_addr, next_cmp))

    return decoded_insns, issues


def _hdmi32_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if 0x1FA328 <= addr < 0x1FA42C:
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_IP and m.index == 0 and m.disp in (0, 2, 4, 6)
        return False
    if 0x00CCC680 <= addr < 0x00CCC6E0:
        if base_mnem == "str" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_R7 and m.index == 0 and m.disp == 8
        return False
    if 0x1FA728 <= addr < 0x1FA882:
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_SB and m.index == 0 and m.disp in (2, 6)
        return False
    if 0x1FA6C8 <= addr < 0x1FA6F0 or 0x71FD88 <= addr < 0x71FDBC or 0x7217C4 <= addr < 0x7217FE:
        if base_mnem in ("str", "strb", "strd") and insn.operands[-1].type == ARM_OP_MEM:
            m = insn.operands[-1].mem
            return m.base == ARM_REG_SP and 0 <= m.disp <= 0x40
        return False
    if 0x7214B6 <= addr < 0x7216BA:
        if base_mnem in ("str", "strd") and insn.operands[-1].type == ARM_OP_MEM:
            m = insn.operands[-1].mem
            return m.base == ARM_REG_SP and 0 <= m.disp <= 0x40
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R5, ARM_REG_R6) and m.index == 0 and m.disp in (0, 2, 4, 6)
        return False
    if 0x721E3C <= addr < 0x721F8A:
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_R8 and m.index == 0 and m.disp in (0xC, 0x10)
        return False
    return False


def _hdmi32_pro_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if base_mnem in ("str", "strb", "strd", "strh") and insn.operands[-1].type == ARM_OP_MEM:
        m = insn.operands[-1].mem
        if m.base == ARM_REG_SP and 0 <= m.disp <= 0x60:
            return True
    if 0x00CCC4C0 <= addr < 0x00CCC660:
        if base_mnem == "strh" and insn.operands[-1].type == ARM_OP_MEM:
            m = insn.operands[-1].mem
            return (m.base == ARM_REG_R0 and m.index == 0 and m.disp in (0, 2, 4, 6)) or (
                m.base == ARM_REG_SP and 0 <= m.disp <= 0x60
            )
    return False


class Hdmi32Fx2Tests(unittest.TestCase):
    def test_libraries_present_pinned_and_audited(self):
        for step, lvl in (("HM43", 3243), ("HM44", 3244), ("HM45", 3245), ("HM46", 3246), ("HM47", 3247), ("HM48", 3248)):
            name, sha, _ = fx2_run.WRITE_STEPS[step]
            p = fx2_run.S3 / name
            self.assertTrue(p.is_file(), name)
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            self.assertEqual(fx2_run.LEVELS[step], lvl)
            parse_elf64(p)

    def test_levels_unique_and_zero_design_overlap(self):
        new_keys = {"F18", "F19", "F20", "E19", "E20", "HM43", "HM44", "HM45", "HM46", "HM47", "HM48"}
        other_lvls = {fx2_run.LEVELS[k] for k in fx2_run.WRITE_STEPS if k not in new_keys}
        wave3_lvls = [fx2_run.LEVELS[k] for k in sorted(new_keys)]
        self.assertEqual(len(wave3_lvls), len(set(wave3_lvls)))
        self.assertFalse(set(wave3_lvls) & other_lvls)

        ours = []
        for fname in ("hdmi32_fx2_v1.json", "hdmi32_pro_fx2_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            hdr = (HELPER / f"expected_words_{d['design']}.h").read_text(encoding="utf8")
            self.assertIn(f'#define WORDS_DESIGN "{d["design"]}"', hdr)
            self.assertIn("#define WORDS_ORDERED 1", hdr)
            c0, c1 = (int(x, 16) for x in d["summary"]["cave_range"])
            if fname == "hdmi32_pro_fx2_v1.json":
                self.assertGreaterEqual(c0, 0x00CCC4C0)
                self.assertLessEqual(c1, 0x00CCC660)
                self.assertLess(c1, 0x00CCD000)
                self.assertEqual(int(d["guards"][0]["ram_address"], 16), 0x00CCC4B0)
            else:
                self.assertGreaterEqual(c0, 0x00CCC680)
                self.assertLessEqual(c1, 0x00CCC6E0)
                self.assertLess(c1, 0x00CCD000)
                self.assertEqual(int(d["guards"][0]["ram_address"], 16), 0x00CCC670)
            seen = set()
            for s in d["sites"]:
                a = int(s["ram_address"], 16)
                self.assertEqual(a % 4, 0, s)
                seen.add(a)
                ours.append((d["design"], a, a + 4))
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                n = len(bytes.fromhex(g["bytes"]))
                for sa in seen:
                    self.assertFalse(a < sa + 4 and sa < a + n, f"{fname} guard {a:#x} overlaps site {sa:#x}")

        for path in sorted(DESIGNS.glob("*.json")):
            if path.name in ("hdmi32_fx2_v1.json", "hdmi32_pro_fx2_v1.json"):
                continue
            other = json.loads(path.read_text(encoding="utf8"))
            other_ranges = []
            patches = other.get("patches")
            sites_list = other.get("sites")
            guards_list = other.get("guards")
            for p in (patches if isinstance(patches, list) else []) + (sites_list if isinstance(sites_list, list) else []):
                if not isinstance(p, dict) or p.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = p.get("ram_address") or p.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = p.get("length", len(bytes.fromhex(p["old"])) if "old" in p else 4)
                other_ranges.append((a, a + l))
            for g in (guards_list if isinstance(guards_list, list) else []):
                if not isinstance(g, dict) or g.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = g.get("ram_address") or g.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = g.get("length", len(bytes.fromhex(g["bytes"])) if "bytes" in g else 16)
                other_ranges.append((a, a + l))
            for my_name, ma, mb in ours:
                for oa, ob in other_ranges:
                    self.assertFalse(ma < ob and oa < mb, f"{my_name} [{ma:#x},{mb:#x}) overlaps {path.name} [{oa:#x},{ob:#x})")

    def test_aarch64_elf_emulation_roundtrip_and_refusals(self):
        cpapp = find_cpapp()
        ram0 = make_ram_from_designs(cpapp)
        elves = {k: parse_elf64(fx2_run.S3 / fx2_run.WRITE_STEPS[k][0]) for k in ("HM43", "HM44", "HM45", "HM46", "HM47", "HM48")}

        for check_k, apply_k, put_k in (("HM43", "HM44", "HM45"), ("HM46", "HM47", "HM48")):
            ram = bytearray(ram0)
            txt, st = run_elf_on_ram(elves[check_k], ram)
            self.assertEqual(st["mmap_rw"], 0)
            self.assertGreaterEqual(st["mmap_ro"], 1)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: READY:", txt)

            txt, _ = run_elf_on_ram(elves[apply_k], ram)
            self.assertIn("DONE:", txt)

            txt, st = run_elf_on_ram(elves[check_k], ram)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: APPLIED:", txt)

            txt, _ = run_elf_on_ram(elves[apply_k], ram)
            self.assertIn("NOTHING TO DO", txt)

            txt, _ = run_elf_on_ram(elves[put_k], ram)
            self.assertIn("DONE:", txt)

            txt, _ = run_elf_on_ram(elves[check_k], ram)
            self.assertIn("verdict: READY:", txt)
            self.assertEqual(ram, ram0)

            d = json.loads((DESIGNS / ("hdmi32_fx2_v1.json" if check_k == "HM43" else "hdmi32_pro_fx2_v1.json")).read_text(encoding="utf8"))
            ga = int(d["guards"][0]["ram_address"], 16)
            bad = bytearray(ram0)
            bad[ga - CP_RAM_BASE] ^= 0xFF
            txt, _ = run_elf_on_ram(elves[check_k], bad)
            self.assertIn("verdict: NOT READY:", txt)
            txt, st = run_elf_on_ram(elves[apply_k], bad)
            self.assertIn("nothing is written", txt)
            self.assertEqual(len(st["dma_writes"]), 0)

            fail_ram = bytearray(ram0)
            txt, _ = run_elf_on_ram(elves[apply_k], fail_ram, fail_on_write_num=3)
            self.assertIn("NOT DONE:", txt)
            self.assertEqual(fail_ram, ram0)

        probe = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        probe.mem_map(0x10000000, 0x1000)
        probe.mem_map(0x30000000, 0x1000, UC_PROT_READ)
        probe.mem_write(0x10000000, struct.pack("<II", 0x39000020, 0xD65F03C0))
        probe.reg_write(UC_ARM64_REG_X0, 0xEE)
        probe.reg_write(UC_ARM64_REG_X1, 0x30000000)
        with self.assertRaises(UcError) as ctx:
            probe.emu_start(0x10000000, 0x10000008)
        self.assertEqual(ctx.exception.errno, UC_ERR_WRITE_PROT)

    def test_arm32_picture_ratio_hdmi_desqueeze_and_crop(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("FX2 cpapp-b.bin not set in FX2_CPAPP_B")
        ram = make_ram_from_designs(cpapp)
        apply_design_to_ram(ram, "hdmi32_fx2_v1")
        mu, STACK, STUB, STOP = make_thumb_uc(ram)

        # 1. pic_ratio_32 (cave+0) & calc_rect (0x1fa328): 16:9 HDMI panel (panel=2) + 16:9 picture (pic=2) -> (150,0,1620,1080) / (300,0,3240,2160)
        d32 = json.loads((DESIGNS / "hdmi32_fx2_v1.json").read_text(encoding="utf8"))
        pic_ratio_va = int(d32["summary"]["cave_range"][0], 16)

        def call_pic_ratio_32(panel_type, picture_aspect):
            mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
            mu.reg_write(UC_ARM_REG_R0, panel_type)
            mu.reg_write(UC_ARM_REG_R1, picture_aspect)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(pic_ratio_va | 1, STOP, count=2000)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_pic_ratio_32(2, 2), 2)
        self.assertEqual(call_pic_ratio_32(1, 2), 3)
        self.assertEqual(call_pic_ratio_32(0, 2), 3)
        self.assertEqual(call_pic_ratio_32(5, 2), 2)
        self.assertEqual(call_pic_ratio_32(6, 2), 0)

        # Verify patched call site at 0x7217d8 invokes pic_ratio_7217 and loads r1 from [r7,#0x10]
        mu_c = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu_c.mem_map(0x00100000, 0x00CCD000 - 0x00100000, UC_PROT_ALL)
        mu_c.mem_map(0x00CCD000, 0x02100000 - 0x00CCD000, UC_PROT_READ | UC_PROT_WRITE)
        mu_c.mem_write(0x00100000, bytes(ram[:0x02000000]))
        mu_c.mem_map(STACK, 0x20000)
        sp_c = STACK + 0x10000
        mu_c.mem_write(sp_c + 0x40, struct.pack("<I", 0xDEADBEEF))
        mu_c.reg_write(UC_ARM_REG_SP, sp_c)
        mu_c.reg_write(UC_ARM_REG_R6, 2)
        mu_c.reg_write(UC_ARM_REG_R5, 2)
        from unicorn.arm_const import UC_ARM_REG_R7
        mu_c.reg_write(UC_ARM_REG_R7, sp_c + 0x30)
        mu_c.emu_start(0x7217D6 | 1, 0x7217E0, count=2000)
        self.assertEqual(mu_c.reg_read(UC_ARM_REG_R0), 2)
        self.assertEqual(mu_c.reg_read(UC_ARM_REG_R1), 0xDEADBEEF)

        # calc_rect (0x1fa328) produces exact 3:2 pillarbox rects on 16:9 HDMI
        rect_buf = STUB + 0x900

        def call_calc_rect(panel_w, panel_h, panel_type, aspect_idx, fit):
            sp = STACK + 0x10000
            mu.mem_write(rect_buf, b"\x00" * 8)
            mu.mem_write(sp, struct.pack("<III", fit, 0, rect_buf))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R1, (panel_h << 16) | panel_w)
            mu.reg_write(UC_ARM_REG_R2, panel_type)
            mu.reg_write(UC_ARM_REG_R3, aspect_idx)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1FA328 | 1, STOP, count=5000)
            return struct.unpack("<4H", mu.mem_read(rect_buf, 8))

        self.assertEqual(call_calc_rect(1920, 1080, 2, 2, 0), (150, 0, 1620, 1080))
        self.assertEqual(call_calc_rect(1920, 1080, 2, 2, 2), (150, 0, 1620, 1080))
        self.assertEqual(call_calc_rect(3840, 2160, 2, 2, 2), (300, 0, 3240, 2160))
        self.assertEqual(call_calc_rect(1440, 1080, 0, 2, 3), (0, 135, 1440, 810))

        # 2. hdmi_desqueeze_ratio (0x1fa728) across all 5 codes on 1920x1080 (active 1620), 3840x2160 (3240), & full 1920
        for aspect in (8, 1):
            for code, out_w, panel_w, panel_h, exp_y, exp_h in (
                (1, 1920, 1920, 1080, 48, 984),
                (2, 1920, 1920, 1080, 114, 852),
                (3, 1920, 1920, 1080, 152, 776),
                (4, 1920, 1920, 1080, 184, 712),
                (5, 1920, 1920, 1080, 220, 640),
                (1, 1620, 1920, 1080, 124, 832),
                (2, 1620, 1920, 1080, 180, 720),
                (3, 1620, 1920, 1080, 212, 656),
                (4, 1620, 1920, 1080, 240, 600),
                (5, 1620, 1920, 1080, 270, 540),
                (1, 3840, 3840, 2160, 96, 1968),
                (5, 3240, 3840, 2160, 540, 1080),
            ):
                mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram)
                obj = setup_fake_obj(mu2, STUB2, dsq_code=code, dsq_active=1, aspect=aspect, aspect_alt=2, interlace=0)
                out_r = STUB2 + 0x900
                mu2.mem_write(out_r, struct.pack("<4H", (panel_w - out_w) // 2, 0, out_w, panel_h))
                sp = STACK2 + 0x10000
                mu2.mem_write(sp, struct.pack("<I", obj))
                mu2.reg_write(UC_ARM_REG_SP, sp)
                mu2.reg_write(UC_ARM_REG_R2, (panel_h << 16) | panel_w)
                mu2.reg_write(UC_ARM_REG_R3, out_r)
                mu2.reg_write(UC_ARM_REG_LR, STOP2 | 1)
                mu2.emu_start(0x1FA728 | 1, STOP2, count=10000)
                _, y, _, h = struct.unpack("<4H", mu2.mem_read(out_r, 8))
                self.assertEqual((y, h), (exp_y, exp_h), f"aspect={aspect} code={code} out_w={out_w}")

        # 3. Verify 4:3 centre crop at 0x721e3c and device rect crop at 0x7214b6 are bypassed
        mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram)
        obj = setup_fake_obj(mu2, STUB2, dsq_code=5, dsq_active=1)
        rect_a = STUB2 + 0xB00
        rect_b = STUB2 + 0xB80
        mu2.mem_write(rect_a, b"\x00" * 8 + struct.pack("<HHHHHH", 1920, 1080, 0, 0, 1920, 1080))
        mu2.mem_write(rect_b, b"\x00" * 0x20)
        mu2.reg_write(UC_ARM_REG_R0, rect_a)
        mu2.reg_write(UC_ARM_REG_R1, rect_b)
        mu2.reg_write(UC_ARM_REG_R2, obj)
        mu2.reg_write(UC_ARM_REG_R3, 4)
        mu2.reg_write(UC_ARM_REG_LR, STOP2 | 1)
        mu2.emu_start(0x721E3C | 1, STOP2, count=5000)
        crop_w = struct.unpack_from("<H", mu2.mem_read(rect_a, 0x14), 0x10)[0]
        self.assertEqual(crop_w, 1920)

    def test_arm32_hdmi32_pro_cave_and_hooks(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("FX2 cpapp-b.bin not set in FX2_CPAPP_B")
        d = json.loads((DESIGNS / "hdmi32_pro_fx2_v1.json").read_text(encoding="utf8"))
        cave_addr = int(d["summary"]["cave_range"][0], 16)

        ram = make_ram_from_designs(cpapp)
        apply_design_to_ram(ram, "hdmi32_pro_fx2_v1")
        mu, STACK, STUB, STOP = make_thumb_uc(ram)

        # Verify XN=1 on .rodata (>= 0x00ccd000)
        mu_xn, _, _, STOP_XN = make_thumb_uc(ram)
        with self.assertRaises(UcError) as ctx:
            mu_xn.emu_start(0x00CCD000 | 1, STOP_XN, count=10)
        self.assertEqual(ctx.exception.errno, UC_ERR_FETCH_PROT)

        # Test pillarbox_rect_3x2 directly @ cave_addr
        rect_p = STUB + 0x900
        for (x, y, w, h), exp in (
            ((0, 0, 1920, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 3840, 2160), (300, 0, 3240, 2160)),
            ((150, 0, 1620, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 1440, 1080), (0, 60, 1440, 960)),
        ):
            mu.mem_write(rect_p, struct.pack("<4H", x, y, w, h))
            mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
            mu.reg_write(UC_ARM_REG_R0, rect_p)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(cave_addr | 1, STOP, count=2000)
            self.assertEqual(struct.unpack("<4H", mu.mem_read(rect_p, 8)), exp)

        # Test Hook 1 @ 0x1fa540 (reaches 0x1fa608 on 3:2 / done, 0x1fa548 when stock, 0x1fa5ec when de-squeezing!)
        for drv, applied_h32, osd_flag, dsq_on, exp_rect, exp_stop in (
            (0x08C0, False, 0, False, (150, 0, 1620, 1080), 0x1FA608),
            (0x0880, False, 0, False, (150, 0, 1620, 1080), 0x1FA608),
            (0x0810, True,  0, False, (150, 0, 1620, 1080), 0x1FA608),
            (0x0810, False, 0, False, (0, 0, 1920, 1080),   0x1FA548),
            (0x08C0, False, 0, True,  (0, 0, 1920, 1080),   0x1FA5EC),
            (0x08C0, False, 1, False, (0, 0, 1920, 1080),   0x1FA608),
        ):
            r2 = bytearray(ram)
            if applied_h32:
                apply_design_to_ram(r2, "hdmi32_fx2_v1")
            mu2, STACK2, STUB2, STOP2 = make_thumb_uc(r2)
            mu2.mem_write(DRIVE_MODE_ADDR, struct.pack("<H", drv))
            obj = setup_fake_obj(mu2, STUB2, dsq_code=(1 if dsq_on else 0), dsq_active=(1 if dsq_on else 0))
            sp = STACK2 + 0x10000
            mu2.mem_write(sp + 0x40, struct.pack("<H", osd_flag))
            mu2.mem_write(sp + 0x48, struct.pack("<4H", 0, 0, 1920, 1080))
            mu2.reg_write(UC_ARM_REG_SP, sp)
            mu2.reg_write(UC_ARM_REG_SB, 4)
            mu2.reg_write(UC_ARM_REG_FP, obj)
            mu2.emu_start(0x1FA540 | 1, exp_stop, count=5000)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_PC), exp_stop)
            self.assertEqual(struct.unpack("<4H", mu2.mem_read(sp + 0x48, 8)), exp_rect)

        # Test Hook 2 @ 0x71fef0..0x71fef4 (chunk 0x17 HDMI OSD preservation using stock [sp,#0x20] panel_aspect)
        for panel_aspect, drv, dsq_on, exp_rect in (
            (2, 0x08C0, False, (150, 0, 1620, 1080)),
            (2, 0x0880, False, (150, 0, 1620, 1080)),
            (0, 0x08C0, False, (0, 0, 1440, 1080)),
            (2, 0x0810, False, (0, 0, 1920, 1080)),
            (2, 0x08C0, True,  (0, 0, 1920, 1080)),
        ):
            w_init = 1440 if panel_aspect == 0 else 1920
            mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram)
            mu2.mem_write(DRIVE_MODE_ADDR, struct.pack("<H", drv))
            obj = setup_fake_obj(mu2, STUB2, dsq_code=(1 if dsq_on else 0), dsq_active=(1 if dsq_on else 0))
            sp = STACK2 + 0x10000
            mu2.mem_write(sp + 0x20, struct.pack("<I", panel_aspect))
            mu2.mem_write(sp + 0x40, struct.pack("<4H", 0, 0, w_init, 1080))
            mu2.reg_write(UC_ARM_REG_SP, sp)
            mu2.reg_write(UC_ARM_REG_R4, obj)
            mu2.reg_write(UC_ARM_REG_R2, 0x12345678)
            mu2.emu_start(0x71FEF0 | 1, 0x71FEF4, count=5000)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_R2), 0x12345678)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_R0), obj)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_R1), sp + 0x40)
            self.assertEqual(struct.unpack("<4H", mu2.mem_read(sp + 0x40, 8)), exp_rect)

    def test_launchers_and_desktop_options(self):
        for name in ("hdmi32_check", "hdmi32_apply", "hdmi32_putback", "hdmi32_pro_check", "hdmi32_pro_apply", "hdmi32_pro_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file())
            self.assertTrue((ROOT / "linux" / (name + ".sh")).is_file())
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        for act in ("hdmi32-check", "hdmi32", "hdmi32-putback", "hdmi32-pro-check", "hdmi32-pro", "hdmi32-pro-putback"):
            self.assertIn((act,), args)
        boxes = [tuple(b["args"]) for b in d["boxes"]]
        self.assertIn(("--hdmi32",), boxes)
        self.assertIn(("--hdmi32-pro",), boxes)

    def test_fx2_apply_cli_selftest_and_dry_run(self):
        apply_py = CT6 / "fx2_apply.py"
        for argv in (
            ["hdmi32-check", "--selftest"],
            ["hdmi32", "--selftest"],
            ["hdmi32-putback", "--selftest"],
            ["hdmi32-pro-check", "--selftest"],
            ["hdmi32-pro", "--selftest"],
            ["hdmi32-pro-putback", "--selftest"],
            ["og2560", "--ntsc", "--hdmi32", "--hdmi32-pro", "--selftest"],
            ["putback-2560", "--ntsc", "--hdmi32", "--hdmi32-pro", "--selftest"],
            ["hdmi32", "--dry-run"],
            ["hdmi32-pro", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(apply_py)] + argv, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{argv}: {r.stdout}\n{r.stderr}")

    def test_hm44_hm45_write_order_and_chain_validation(self):
        d = json.loads((DESIGNS / "hdmi32_fx2_v1.json").read_text(encoding="utf8"))
        addrs = [s["ram_address"] for s in d["sites"]]
        # 1.8x (12->27 before 5->10) and 1.65x (44->99 before 15->40) must write denominator before numerator
        self.assertLess(addrs.index("0x1fa74c"), addrs.index("0x1fa748"))
        self.assertLess(addrs.index("0x1fa7a4"), addrs.index("0x1fa7a0"))
        # 1.5x keeps 0x1fa780 (cmp r0,#7; bhi) intact, and 0x7217d8 leaves 0x7217dc untouched (no torn bl)
        self.assertNotIn("0x1fa780", addrs)
        self.assertNotIn("0x7217dc", addrs)

        sys.path.insert(0, str(ROOT / "windows/tools/modding/fx2"))
        import gen_fx2_hdmi32  # noqa: E402

        bad_design = {
            "design": "bad_chain_test",
            "generated_by": "test",
            "status": "TEST",
            "sites": [
                {"ram_address": "0x1fa74c", "old": "0c24dfe8", "new": "1b24dfe8", "note": "p1"},
                {"ram_address": "0x1fa74c", "old": "deadbeef", "new": "1b24dfe8", "note": "broken"},
            ],
            "guards": [],
        }
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(AssertionError):
                gen_fx2_hdmi32.write_expected_header(bad_design, Path(td) / "unused_bad_chain.h")

    def test_arm32_every_intermediate_state_cfg_and_runtime(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("FX2 cpapp-b.bin not set in FX2_CPAPP_B")
        ram0 = make_ram_from_designs(cpapp)
        d = json.loads((DESIGNS / "hdmi32_fx2_v1.json").read_text(encoding="utf8"))

        h32_entries = [0x1F9E98, 0x1FA328, 0x1FA6C8, 0x71FD88, 0x7217C4, 0x1FA728, 0x721E3C, 0x7214B6]
        h32_ranges = [
            (0x1F9E98, 0x1F9EE6),
            (0x1FA328, 0x1FA42C),
            (0x1FA6C8, 0x1FA6F0),
            (0x71FD88, 0x71FDBC),
            (0x7217C4, 0x7217FE),
            (0x1FA728, 0x1FA882),
            (0x721E3C, 0x721F8A),
            (0x7214B6, 0x7216BA),
            (0x00CCC680, 0x00CCC6E0),
        ]

        _, base_issues = walk_thumb_cfg(ram0, h32_entries, h32_ranges, _hdmi32_allowed_store)
        self.assertEqual(base_issues, [])

        # Negative regression 1: prove 0x1fa748 (5->10) before 0x1fa74c (12->27) overshoots y=65276, h=1600 (>1080)
        bad_dsq = bytearray(ram0)
        stock_48 = ram0[0x1FA748 - CP_RAM_BASE : 0x1FA748 - CP_RAM_BASE + 4]
        bad_dsq[0x1FA748 - CP_RAM_BASE : 0x1FA748 - CP_RAM_BASE + 4] = stock_48[:2] + bytes.fromhex("0a25")
        mu_b, STACK_B, STUB_B, STOP_B = make_thumb_uc(bad_dsq)
        obj_b = setup_fake_obj(mu_b, STUB_B, dsq_code=4, dsq_active=1, aspect=8, aspect_alt=2, interlace=0)
        out_b = STUB_B + 0x900
        mu_b.mem_write(out_b, struct.pack("<4H", 0, 0, 1920, 1080))
        sp_b = STACK_B + 0x10000
        mu_b.mem_write(sp_b, struct.pack("<I", obj_b))
        mu_b.reg_write(UC_ARM_REG_SP, sp_b)
        mu_b.reg_write(UC_ARM_REG_R2, (1080 << 16) | 1920)
        mu_b.reg_write(UC_ARM_REG_R3, out_b)
        mu_b.reg_write(UC_ARM_REG_LR, STOP_B | 1)
        mu_b.emu_start(0x1FA728 | 1, STOP_B, count=10000)
        _, y_b, _, h_b = struct.unpack("<4H", mu_b.mem_read(out_b, 8))
        self.assertGreater(y_b + h_b, 1080)

        # Negative regression 2: prove naive 0x1fa780 overwrite unguards tbb at 0x1fa788
        bad_tbb = bytearray(ram0)
        bad_tbb[0x1FA780 - CP_RAM_BASE : 0x1FA780 - CP_RAM_BASE + 4] = bytes.fromhex("04250924")
        _, bad_tbb_issues = walk_thumb_cfg(bad_tbb, [0x1FA728], [(0x1FA728, 0x1FA882)], _hdmi32_allowed_store)
        self.assertTrue(any(tag == "unguarded_tbb" and addr == 0x1FA788 for tag, addr, _ in bad_tbb_issues))

        # Walk CFG and simulate EVERY sequential state across apply (k=1..N) and putback (k=1..N)
        states = []
        cur = bytearray(ram0)
        for k, s in enumerate(d["sites"], 1):
            a = int(s["ram_address"], 16)
            cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            states.append(("apply", k, bytearray(cur)))
        for k, s in enumerate(reversed(d["sites"]), 1):
            a = int(s["ram_address"], 16)
            cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            states.append(("putback", k, bytearray(cur)))

        guard_sentinel = bytes(range(0xA0, 0xB0))
        from unicorn.arm_const import UC_ARM_REG_R7
        for direction, k, ram_k in states:
            _, issues = walk_thumb_cfg(ram_k, h32_entries, h32_ranges, _hdmi32_allowed_store)
            self.assertEqual(issues, [], f"{direction} k={k}: CFG issues {issues}")

            # 0x7217d6..0x7217e0 output framing caller (must never hit torn bl / UC_ERR_INSN_INVALID)
            mu_c, STACK_C, _, _ = make_thumb_uc(ram_k)
            sp_c = STACK_C + 0x10000
            mu_c.mem_write(sp_c + 0x40, struct.pack("<I", 0xDEADBEEF))
            mu_c.reg_write(UC_ARM_REG_SP, sp_c)
            mu_c.reg_write(UC_ARM_REG_R6, 2)
            mu_c.reg_write(UC_ARM_REG_R5, 2)
            mu_c.reg_write(UC_ARM_REG_R7, sp_c + 0x30)
            mu_c.emu_start(0x7217D6 | 1, 0x7217E0, count=2000)
            self.assertEqual(mu_c.reg_read(UC_ARM_REG_R1), 0xDEADBEEF, f"{direction} k={k} 0x7217d6")

            # calc_rect (0x1fa328)
            mu_r, STACK_R, STUB_R, STOP_R = make_thumb_uc(ram_k)
            rect_buf = STUB_R + 0x900
            for disp, src, fit in ((2, 2, 0), (2, 2, 2), (1, 2, 0), (0, 2, 3)):
                sp_r = STACK_R + 0x10000
                mu_r.mem_write(rect_buf - 16, guard_sentinel)
                mu_r.mem_write(rect_buf, b"\xaa" * 8)
                mu_r.mem_write(rect_buf + 8, guard_sentinel)
                mu_r.mem_write(sp_r, struct.pack("<III", fit, 0, rect_buf))
                mu_r.reg_write(UC_ARM_REG_SP, sp_r)
                mu_r.reg_write(UC_ARM_REG_R1, (1080 << 16) | 1920)
                mu_r.reg_write(UC_ARM_REG_R2, disp)
                mu_r.reg_write(UC_ARM_REG_R3, src)
                mu_r.reg_write(UC_ARM_REG_LR, STOP_R | 1)
                mu_r.emu_start(0x1FA328 | 1, STOP_R, count=5000)
                self.assertEqual(mu_r.mem_read(rect_buf - 16, 16), guard_sentinel)
                self.assertEqual(mu_r.mem_read(rect_buf + 8, 16), guard_sentinel)
                x, y, w, h = struct.unpack("<4H", mu_r.mem_read(rect_buf, 8))
                self.assertGreater(w, 0, f"{direction} k={k}")
                self.assertGreater(h, 0, f"{direction} k={k}")
                self.assertLessEqual(x + w, 1920, f"{direction} k={k}: ({x},{y},{w},{h})")
                self.assertLessEqual(y + h, 1080, f"{direction} k={k}: ({x},{y},{w},{h})")

            # hdmi_desqueeze_ratio (0x1fa728) across ALL 5 codes and ALL aspect inputs (1, 2, 5, 8, 22)
            for code in (1, 2, 3, 4, 5):
                for aspect in (8, 1, 2, 5, 22):
                    for aspect_alt in (8, 1, 2, 5):
                        mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram_k)
                        obj = setup_fake_obj(mu2, STUB2, dsq_code=code, dsq_active=1, aspect=aspect, aspect_alt=aspect_alt, interlace=0)
                        out_r = STUB2 + 0x900
                        mu2.mem_write(out_r - 16, guard_sentinel)
                        mu2.mem_write(out_r, struct.pack("<4H", 0, 0, 1920, 1080))
                        mu2.mem_write(out_r + 8, guard_sentinel)
                        sp2 = STACK2 + 0x10000
                        mu2.mem_write(sp2, struct.pack("<I", obj))
                        mu2.reg_write(UC_ARM_REG_SP, sp2)
                        mu2.reg_write(UC_ARM_REG_R2, (1080 << 16) | 1920)
                        mu2.reg_write(UC_ARM_REG_R3, out_r)
                        mu2.reg_write(UC_ARM_REG_LR, STOP2 | 1)
                        mu2.emu_start(0x1FA728 | 1, STOP2, count=10000)
                        self.assertEqual(mu2.mem_read(out_r - 16, 16), guard_sentinel)
                        self.assertEqual(mu2.mem_read(out_r + 8, 16), guard_sentinel)
                        _, y, _, h = struct.unpack("<4H", mu2.mem_read(out_r, 8))
                        self.assertGreater(h, 0, f"{direction} k={k} code={code} aspect={aspect} alt={aspect_alt}: h==0")
                        self.assertLessEqual(y + h, 1080, f"{direction} k={k} code={code} aspect={aspect} alt={aspect_alt}: y={y}, h={h}")

        # Walk CFG across every intermediate state of hdmi32_pro_fx2_v1
        pro = json.loads((DESIGNS / "hdmi32_pro_fx2_v1.json").read_text(encoding="utf8"))
        pro_entries = [0x1FA540, 0x71FEE6]
        pro_ranges = [(0x1FA540, 0x1FA6C0), (0x71FEE6, 0x71FEF8), (0x00CCC4C0, 0x00CCC660)]
        cur_p = bytearray(ram0)
        _, issues = walk_thumb_cfg(cur_p, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
        self.assertEqual(issues, [])
        for k, s in enumerate(pro["sites"], 1):
            a = int(s["ram_address"], 16)
            cur_p[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            _, issues = walk_thumb_cfg(cur_p, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
            self.assertEqual(issues, [], f"hdmi32_pro apply k={k}: {issues}")
        for k, s in enumerate(reversed(pro["sites"]), 1):
            a = int(s["ram_address"], 16)
            cur_p[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            _, issues = walk_thumb_cfg(cur_p, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
            self.assertEqual(issues, [], f"hdmi32_pro putback k={k}: {issues}")


if __name__ == "__main__":
    unittest.main()
