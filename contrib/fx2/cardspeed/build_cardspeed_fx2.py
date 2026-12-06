"""ILME-FX2 1.01: card-speed check of movie recording (libmpr.so RateCheck::GetMediaTransferRateInh) as a two-site design,
derived from the firmware file and checked by RUNNING the file's own code (Unicorn) at every threshold, stock and patched.
Port of the hardware-proven ZV-E1 (#32) / FX30 card-speed step; OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01).

  python build_cardspeed_fx2.py LIBMPR.so OUT.json
"""
import hashlib
import json
import struct
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1, UC_ARM64_REG_LR, UC_ARM64_REG_SP,
    UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X29,
)


def main():
    path, out = sys.argv[1], sys.argv[2]
    b = Path(path).read_bytes()
    elf = ELFFile(open(path, "rb"))
    sym = next(s for sec in (".dynsym", ".symtab") if elf.get_section_by_name(sec)
               for s in elf.get_section_by_name(sec).iter_symbols()
               if "GetMediaTransferRateInh" in s.name)
    F, SZ = sym["st_value"], sym["st_size"]
    assert SZ == 604, SZ
    HELPER = F - 32
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ins = {i.address: i for i in md.disasm(b[F:F + SZ], F)}

    # Relocations inside the guard range: none allowed (the helper compares running code with the file)
    rel = elf.get_section_by_name(".rela.dyn")
    bad = [r["r_offset"] for r in rel.iter_relocations() if HELPER <= r["r_offset"] < F + SZ]
    assert not bad, bad

    # Extract frame offsets from the compare chains
    ldr_rate = ins[F + 0x124]
    ldrh_fmt = ins[F + 0x1c8]
    assert ldr_rate.mnemonic == "ldr" and "x29, #0x" in ldr_rate.op_str, ldr_rate.op_str
    assert ldrh_fmt.mnemonic == "ldrh" and "x29, #0x" in ldrh_fmt.op_str, ldrh_fmt.op_str
    RATE_OFF = int(ldr_rate.op_str.split("#")[1].rstrip("]"), 16)
    FMT_OFF = int(ldrh_fmt.op_str.split("#")[1].rstrip("]"), 16)
    assert RATE_OFF == 0x29c and FMT_OFF == 0x2a0, (hex(RATE_OFF), hex(FMT_OFF))

    stores = sorted(a for a, i in ins.items() if i.mnemonic == "str" and i.op_str == "w0, [x19]")
    print("str w0,[x19] at", [hex(a) for a in stores])
    assert stores == [F + 0x84, F + 0x140, F + 0x1e0, F + 0x254], [hex(a) for a in stores]
    assert ins[F + 0x78].op_str == "w0, #0x400" and ins[F + 0x248].op_str == "w0, #0x400"
    SITES = [F + 0x140, F + 0x1e0]
    assert ins[F + 0x13c].op_str == "w0, #0x800" and ins[F + 0x1dc].op_str == "w0, #0x2000"
    stock = {a: b[a:a + 4] for a in SITES}
    NOP = bytes.fromhex("1f2003d5")
    assert all(v == bytes.fromhex("600200b9") for v in stock.values())

    IMG = 0x10000000

    def run_case(entry, rate, tail, patched):
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        size = (len(b) + 0xFFFFF) & ~0xFFFFF
        mu.mem_map(IMG, size)
        mu.mem_write(IMG, b)
        if patched:
            for a in SITES:
                mu.mem_write(IMG + a, NOP)
        mu.mem_map(0x20000000, 0x100000)
        fp = 0x20080000
        mu.mem_write(fp + RATE_OFF, struct.pack("<I", rate))
        mu.mem_write(fp + FMT_OFF, struct.pack("<H", 4 if tail else 0))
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
            if addr in (IMG + F + 0x14c, IMG + F + 0x1e4):
                u.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hk)
        mu.emu_start(IMG + entry, 0, count=2000)
        return struct.unpack("<I", bytes(mu.mem_read(inh, 4)))[0]

    CHAINS = [
        ("class10 (0x50)", F + 0x124, 0x50,  0x800,  0),
        ("V30 (0x78)",     F + 0x198, 0x78,  0x1000, 0),
        ("V60 (0x190)",    F + 0x1b8, 0x190, 0x2000, 1),
        ("V90 (0x258)",    F + 0x1ec, 0x258, 0x4000, 1),
        ("VPG200 (0x546)", F + 0x218, 0x546, 0x8000, 0),
        ("VPG400 (0xa8c)", F + 0x238, 0xa8c, 0x8000, 0),
    ]
    results = []
    ok = True
    for name, entry, thr, bit, tail in CHAINS:
        for rate in (thr - 1, thr, thr + 1, 1, 0xFFFF):
            s = run_case(entry, rate, tail, False)
            p = run_case(entry, rate, tail, True)
            results.append((name, rate, hex(s), hex(p)))
            if p != 0 or s not in (0, bit):
                ok = False
        assert run_case(entry, 1, tail, False) == bit
        assert run_case(entry, 0xFFFF, tail, False) == 0
        if tail:
            assert run_case(entry, 0xFFFF, 0, False) == bit
            assert run_case(entry, 0xFFFF, 0, True) == 0
    # Missing-from-table 0x400 store must stay intact
    assert run_case(F + 0x248, 0xFFFF, 1, False) == 0x400
    assert run_case(F + 0x248, 0xFFFF, 1, True) == 0x400
    print("every chain: stock sets only its own bit below threshold and nothing above; patched sets nothing; 0x400 preserved:", ok)
    assert ok

    d = {
        "design": "cardspeed_off_fx2_v1",
        "build": "fx2_101",
        "camera": "ILME-FX2, firmware 1.01",
        "title": "OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01). Card-speed check of movie recording removed: RateCheck::GetMediaTransferRateInh (libmpr.so) never sets a 'card too slow' bit (Class 10, V30, V60, V90, CFexpress VPG200/VPG400); a setting missing from Sony's tables is still refused (0x400). Volatile RAM only; strictly disjoint from Wave 1 cardspeed400_fx2_v1.",
        "generated_by": "build_cardspeed_fx2.py",
        "artifact_sha256": {"libmpr.so": hashlib.sha256(b).hexdigest()},
        "function": {"va": hex(F), "size": SZ, "file_off": hex(F)},
        "compare_helper": hex(HELPER),
        "sites": [
            {"va": hex(a), "file_off": hex(a), "len": 4, "stock": stock[a].hex(), "new": NOP.hex(),
             "label": "str w0, [x19] after mov w0, #%s -> nop" % ("0x800 / 0x1000" if a == SITES[0] else "0x2000 / 0x4000 / 0x8000")}
            for a in SITES
        ],
        "guard": {
            "va": hex(HELPER), "file_off": hex(HELPER), "len": SZ + 32, "stock": b[HELPER:F + SZ].hex(),
            "about": "the compare helper and the whole check, as in the file; the sites inside it are compared separately"
        },
        "elf_header": {"stock": b[:64].hex()},
        "verify": {
            "ok": True,
            "method": "the file's own code run in Unicorn from all six compare chains at rates around every threshold plus missing-from-tables 0x400 path, stock and patched",
            "cases": len(results),
            "rows": results[:12],
            "on_camera": "OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01)"
        },
        "while_applied": [
            "a card of any speed is accepted for every setting in Sony's tables: the camera no longer says the card is too slow (the movie may then stop when the card cannot keep up)",
            "a setting missing from Sony's tables is still refused (0x400)"
        ]
    }
    Path(out).write_text(json.dumps(d, indent=1) + "\n", encoding="utf8")
    print("wrote", out, "guard", d["guard"]["len"], "bytes at", d["guard"]["va"])


if __name__ == "__main__":
    main()
