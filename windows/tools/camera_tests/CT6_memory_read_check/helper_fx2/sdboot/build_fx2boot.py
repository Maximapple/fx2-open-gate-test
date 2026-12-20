"""Build the FX2 (ILME-FX2) 1.01 start-up loader ("sdboot", fx2boot_v2) and its kit steps. Offline; nothing is sent anywhere.

  FX2_DEV=/path/to/0700_part_image/dev python3 -B build_fx2boot.py [--regen]

What it makes, in this folder:
  fx2boot_mp_gen.c            helper/readcheck.c with MP_EDITS (levels 18 to 20 for a process OUTSIDE im.elf)
  fx2boot_read_out_gen.c      helper_fx2/fx2read.c with OUT_EDITS (read-only check SD61 outside im.elf)
  libJit_fx2_SD60,62..67.so   encoder steps outside im.elf
  libJit_fx2_SD61.so          read-only check outside im.elf (imports libsencore.so -> fx2boot_cp.so)
  fx2boot_cp.so               fx2boot_cp.c (soname libsencore.so)
  fx2boot_plans.h             build name and compiled-in plan allowlist for fx2boot_helper
  fx2boot_helper              static freestanding AArch64 binary (no PT_INTERP, no dynamic libs)
  fx2boot_manifest.h          build name, payload files (size + SHA-256), plan names
  fx2boot_hook.so             fx2boot_hook.c (holds fx2boot_manifest.h)
  fx2boot_hookfile.h          fx2boot_hook.so size + SHA-256 for MODE_INSTALL / MODE_STATUS
  put/*.h, libJit_fx2_SD*.so  kit steps SD1.. (stage pieces to RAM), SD30 (run now), SD40..SD42, SD50..SD59
  fx2boot_pins.json           all built files and kit step pins (SHA-256 + size + description)
  fx2boot_plan.json           compiled-in plans, payload list, and build metadata

The coprocessor step libraries (L13, H5, P5, L5, L16, S16, K5, J5, K16) are copied byte-for-byte
from .. and verified against fx2_run.py's pinned SHA-256s.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent                                  # helper_fx2
HELPER = KIT.parent / "helper"
REPO = KIT.parents[4]
BUILD = "fx2boot_v2"
LIMIT = 65520
CHUNK = 56000


def _default_zig():
    if os.environ.get("ZIG_CC"):
        return os.environ["ZIG_CC"].split()
    try:
        import ziglang  # noqa: F401
        return [sys.executable, "-m", "ziglang", "cc"]
    except ImportError:
        return [str(REPO / "work/venv_zig/Scripts/python.exe"), "-m", "ziglang", "cc"]


ZIG = _default_zig()
_dev_env = os.environ.get("FX2_DEV") or os.environ.get("FX2_FW_DEV")
DEV = Path(_dev_env) if _dev_env else REPO / "work/extracted/fx2_101/0700_part_image/dev"

FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
    "-fno-builtin", "-fno-asynchronous-unwind-tables", "-Wl,--no-undefined",
    "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
]
HELPER_FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
    "-fno-asynchronous-unwind-tables", "-static", "-Wl,--build-id=none", "-g0", "-s",
]

MP_DESIGN_2560 = "expected_mp_ogfile2560_hs_s_fx2_v2.h"
MP_DESIGN_2560_V1 = "expected_mp_ogfile2560_hs_s_fx2_v1.h"
MP_DESIGN_57_V4 = "expected_mp_ogfile57r300m1_fx2_v4.h"
MP_DESIGN_57_V3 = "expected_mp_ogfile57r300m1_fx2_v3.h"

KIT_STEPS = ("L13", "H5", "P5", "L5", "L16", "S16", "K5", "J5", "K16")

# name -> (steps, put-back steps on failure / warm card-out, is_read)
PLANS = {
    "check":        (("SD61",), (), 1),
    "og2560":       (("L13", "H5", "L16", "SD62", "S16"), ("SD63",), 0),
    "og2560pal":    (("L13", "P5", "L16", "SD62", "S16"), ("SD63",), 0),
    "og2560nometa": (("L13", "H5", "L16", "SD66", "S16"), ("SD63",), 0),
    "squeeze":      (("SD63", "L13", "L5", "S16"), ("SD63",), 0),
    "og57":         (("L13", "K5", "K16", "SD64", "S16"), ("SD65",), 0),
    "og57pal":      (("L13", "J5", "K16", "SD64", "S16"), ("SD65",), 0),
    "og57nometa":   (("L13", "K5", "K16", "SD67", "S16"), ("SD65",), 0),
}

PAYLOAD = (
    "fx2boot_helper", "fx2boot_cp.so", "fx2boot_hook.so",
    "libJit_fx2_SD61.so",
    "libJit_fx2_SD60.so", "libJit_fx2_SD62.so", "libJit_fx2_SD63.so",
    "libJit_fx2_SD64.so", "libJit_fx2_SD65.so", "libJit_fx2_SD66.so",
    "libJit_fx2_SD67.so",
    "libJit_fx2_L13.so", "libJit_fx2_H5.so", "libJit_fx2_P5.so",
    "libJit_fx2_L5.so", "libJit_fx2_L16.so", "libJit_fx2_S16.so",
    "libJit_fx2_K5.so", "libJit_fx2_J5.so", "libJit_fx2_K16.so",
)

CTL = (
    ("SD30", "MODE_RUN", None, "RAM only: start the start-up loader's helper once, now, from the RAM copy (the chosen plan); no flash is written"),
    ("SD40", "MODE_INSTALL", None, "FLASH: install the start-up loader (copies its checked files to /etc/fx2boot and writes /etc/ld.so.preload)"),
    ("SD41", "MODE_UNINSTALL", None, "FLASH: uninstall the start-up loader (removes /etc/ld.so.preload first, then /etc/fx2boot and RAM marks)"),
    ("SD42", "MODE_STATUS", None, "read-only: status of the start-up loader (what is installed, RAM staging, helper log & reports)"),
    ("SD50", "MODE_PLAN", "check", "RAM only: choose the helper's plan for SD30: check (read-only SD61 from outside im.elf)"),
    ("SD51", "MODE_PLAN", "og2560", "RAM only: choose the helper's plan for SD30: og2560 (3840x2560 open gate 23.98p/24p NTSC)"),
    ("SD52", "MODE_PLAN", "og2560pal", "RAM only: choose the helper's plan for SD30: og2560pal (3840x2560 open gate 25p PAL)"),
    ("SD53", "MODE_PLAN", "og2560nometa", "RAM only: choose the helper's plan for SD30: og2560nometa (3840x2560 without MP4 headers)"),
    ("SD54", "MODE_PLAN", "squeeze", "RAM only: choose the helper's plan for SD30: squeeze (squeezed open gate, stock encoder side)"),
    ("SD55", "MODE_PLAN", "og57", "RAM only: choose the helper's plan for SD30: og57 (5760x3840 300 Mbps open gate 23.98p/24p NTSC)"),
    ("SD56", "MODE_PLAN", "og57pal", "RAM only: choose the helper's plan for SD30: og57pal (5760x3840 300 Mbps open gate 25p PAL)"),
    ("SD57", "MODE_PLAN", "og57nometa", "RAM only: choose the helper's plan for SD30: og57nometa (5760x3840 without MP4 headers)"),
    ("SD58", "MODE_OFF", None, "FLASH (one empty file): switch the start-up hook off (/etc/fx2boot/off)"),
    ("SD59", "MODE_ON", None, "FLASH: switch the start-up hook on again (removes /etc/fx2boot/off)"),
)

APP_HELPERS = r'''/* ---- FX2 1.01 start-up loader, "outside" build (helper_fx2/sdboot/build_fx2boot.py). This library does NOT run inside im.elf:
 * it finds the one process named APP_COMM and reaches that process's MP_LIB through /proc/<pid>/maps and /proc/<pid>/mem. */
#define APP_COMM "im.elf"
static char app_maps[48], app_mem[48];
static i64 app_pid;
static int app_pm = -1;

__attribute__((noinline)) static int app_get(u64 addr, u8 *out, u32 len)
{
    return app_pm >= 0 && sc(67, app_pm, (i64)out, (i64)len, (i64)addr, 0, 0) == (i64)len;
}

static void app_path(char *dst, const char *pid, const char *tail)
{
    static const char head[] = TEST_ROOT "/proc/";
    u64 k = 0;
    for (u64 i = 0; head[i]; i++) dst[k++] = head[i];
    for (u64 i = 0; pid[i] && i < 11; i++) dst[k++] = pid[i];
    for (u64 i = 0; tail[i]; i++) dst[k++] = tail[i];
    dst[k] = 0;
}

static int app_find(void)
{
    static u8 d[4096];
    static char one[16];
    static const char want[] = APP_COMM;
    char p[48], c[24];
    int count = 0;
    i64 fd = sys_open("/proc", F_DIR, 0), n;
    if (fd < 0) return 0;
    while ((n = sc(NR_getdents64, fd, (i64)d, sizeof d, 0, 0, 0)) > 0)
        for (i64 q = 0; q < n; ) {
            const char *nm = (const char *)d + q + 19;
            u64 len = 0; int digits = 1;
            for (; nm[len]; len++) if (nm[len] < '0' || nm[len] > '9') digits = 0;
            if (digits && len > 0 && len < 12) {
                app_path(p, nm, "/comm");
                i64 cf = sys_open(p, F_RDONLY, 0);
                if (cf >= 0) {
                    i64 r = sys_read((int)cf, c, sizeof c - 1);
                    sys_close((int)cf);
                    if (r > 0 && c[r - 1] == '\n') r--;
                    int eq = r == (i64)(sizeof want - 1);
                    for (i64 k = 0; eq && k < r; k++) if (c[k] != want[k]) eq = 0;
                    if (eq) { if (!count) for (u64 k = 0; k <= len; k++) one[k] = nm[k]; count++; }
                }
            }
            q += *(const unsigned short *)(d + q + 16);
        }
    sys_close((int)fd);
    if (count != 1) return count > 1 ? -1 : 0;
    app_pid = 0;
    for (u64 k = 0; one[k]; k++) app_pid = app_pid * 10 + (one[k] - '0');
    app_path(app_maps, one, "/maps");
    app_path(app_mem, one, "/mem");
    return 1;
}

#if LEVEL == 18
static int app_lm_check(u64 lo, u64 hi, struct mp_tally *y)
{
    int all = 1;
    i64 pm = sys_open(app_mem, F_RDONLY, 0);
    if (pm < 0) { puts_("!! the camera application's memory file could not be opened "); putnum(pm); puts_("\n"); return 0; }
    app_pm = (int)pm;
    const struct mp_site *e = mp_lm;
    for (u64 i = 0; i < sizeof mp_lm / sizeof mp_lm[0]; i++, e++) {
        u8 got[16];
        if (e->len > 16 || e->off + e->len > hi - lo || !app_get(lo + e->off, got, e->len)) {
            puts_("  lm entry "); mp_putx(e->off); puts_(" !! could not be read from the camera application's memory\n"); y->other++; all = 0; continue;
        }
        mp_check("lm", e, 1, got, e->off, e->len, y);
    }
    sys_close((int)pm);
    app_pm = -1;
    return all;
}
#endif

'''

MP_LINE = '/* One line of /proc/self/maps: "start-end perms offset dev inode path". Taken when the path ends with /MP_LIB and the offset is 0. */'
LM_PASS1 = r'''__attribute__((noinline)) static int app_lm_pass1(u64 lo, u64 hi, u32 *n_todo)
{
    const struct mp_site *e = mp_lm;
    for (u64 i = 0; i < sizeof mp_lm / sizeof mp_lm[0]; i++, e++) {
        u8 got[16];
        mp_do_lm[i] = 0;
        if (e->len > 16 || e->off + e->len > hi - lo) return mp_refuse("lm", e, "lies outside the range that may be read");
        if (!app_get(lo + e->off, got, e->len)) return mp_refuse("lm", e, "cannot be read from the camera application's memory");
        if (!mp_pass1("lm", e, 1, &mp_do_lm[i], got, e->off, e->len, -1, n_todo)) return 0;
    }
    return 1;
}

'''
MP_RUN = "static void mp_run(volatile u8 *av, int fd, int pm, u64 lo, u64 hi)\n{"

MP_EDITS = (
    (MP_LINE, APP_HELPERS + MP_LINE, 1),
    ('static int mp_find_lib(u64 *lo, u64 *hi, char *perms)\n{\n    static u8 buf[4096];\n    static char line[512];\n'
     '    u64 n = 0; int found = 0, over = 0;\n    i64 fd = sys_open(TEST_ROOT "/proc/self/maps", F_RDONLY, 0);',
     'static int mp_find_lib(u64 *lo, u64 *hi, char *perms)\n{\n    static u8 buf[4096];\n    static char line[512];\n'
     '    u64 n = 0; int found = 0, over = 0;\n    i64 fd = sys_open(app_maps, F_RDONLY, 0);', 1),
    ('static int mp_lm_is(u64 lo, const struct mp_site *e, const u8 *bytes)\n{\n    const volatile u8 *mem = (const volatile u8 *)lo;\n'
     '    for (u32 k = 0; k < e->len; k++) if (mem[e->off + k] != bytes[k]) return 0;\n    return 1;\n}',
     'static int mp_lm_is(u64 lo, const struct mp_site *e, const u8 *bytes)\n{\n    u8 got[16];\n'
     '    if (e->len > 16 || !app_get(lo + e->off, got, e->len)) return 0;\n    return mp_eq(got, bytes, e->len);\n}', 1),
    (MP_RUN, LM_PASS1 + MP_RUN, 1),
    ('    if (!mp_pass1("lm", mp_lm, n_lm, mp_do_lm, (const volatile u8 *)lo, 0, hi - lo, -1, &n_todo)) return;',
     '    if (!app_lm_pass1(lo, hi, &n_todo)) return;', 1),
    ('    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process\'s list of mappings; nothing is written\\n");\n'
     '    else if (perms[0] != \'r\') puts_("!! the mapping of " MP_LIB " is not readable; nothing is written\\n");\n'
     '    else {\n'
     '        i64 pm = sys_open(TEST_ROOT "/proc/self/mem", F_RDWR, 0);\n'
     '        if (pm < 0) { puts_("!! /proc/self/mem open failed "); putnum(pm); puts_("; nothing is written\\n"); }\n'
     '        else {\n',
     '    if (app_find() != 1) { puts_("!! not exactly one process is named " APP_COMM " (see above); nothing is written\\n"); }\n'
     '    else if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in the camera application\'s list of mappings; nothing is written\\n");\n'
     '    else if (perms[0] != \'r\') puts_("!! the mapping of " MP_LIB " is not readable; nothing is written\\n");\n'
     '    else {\n'
     '        i64 pm = sys_open(app_mem, F_RDWR, 0);\n'
     '        if (pm < 0) { puts_("!! the camera application\'s memory file could not be opened "); putnum(pm); puts_("; nothing is written\\n"); }\n'
     '        else {\n'
     '            app_pm = (int)pm;\n'
     '            puts_("outside build: the camera application is process "); putnum(app_pid); puts_("; its " MP_LIB " is reached through its memory file\\n");\n', 1),
    ('    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process\'s list of mappings\\n");\n'
     '    else {\n',
     '    if (app_find() != 1) { puts_("!! not exactly one process is named " APP_COMM " (see above)\\n"); }\n'
     '    else if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in the camera application\'s list of mappings\\n");\n'
     '    else {\n'
     '        puts_("outside build: the camera application is process "); putnum(app_pid); puts_("\\n");\n', 1),
    ('        else { mp_check("lm", mp_lm, n_lm, (const u8 *)lo, 0, hi - lo, &lm); lm_read = 1; }     /* this process\'s own memory, inside that mapping only */',
     '        else lm_read = app_lm_check(lo, hi, &lm);', 1),
)

OUT_HELPERS = r'''/* ---- FX2 1.01 start-up loader, "outside" build of fx2read (SD61; fixes GitHub issue #16). */
#define APP_COMM "im.elf"
static char app_maps[48], app_mem[48];
static i64 app_pid;
static int app_pm = -1;

__attribute__((noinline)) static int app_get(u64 addr, u8 *out, u32 len)
{
    return app_pm >= 0 && sc(67, app_pm, (i64)out, (i64)len, (i64)addr, 0, 0) == (i64)len;
}

static void app_path(char *dst, const char *pid, const char *tail)
{
    static const char head[] = "/proc/";
    u64 k = 0;
    for (u64 i = 0; head[i]; i++) dst[k++] = head[i];
    for (u64 i = 0; pid[i] && i < 11; i++) dst[k++] = pid[i];
    for (u64 i = 0; tail[i]; i++) dst[k++] = tail[i];
    dst[k] = 0;
}

static int app_find(void)
{
    static u8 d[4096];
    static char one[16];
    static const char want[] = APP_COMM;
    char p[48], c[24];
    int count = 0;
    i64 fd = sys_open("/proc", F_DIR, 0), n;
    if (fd < 0) return 0;
    while ((n = sc(NR_getdents64, fd, (i64)d, sizeof d, 0, 0, 0)) > 0)
        for (i64 q = 0; q < n; ) {
            const char *nm = (const char *)d + q + 19;
            u64 len = 0; int digits = 1;
            for (; nm[len]; len++) if (nm[len] < '0' || nm[len] > '9') digits = 0;
            if (digits && len > 0 && len < 12) {
                app_path(p, nm, "/comm");
                i64 cf = sys_open(p, F_RDONLY, 0);
                if (cf >= 0) {
                    i64 r = sys_read((int)cf, c, sizeof c - 1);
                    sys_close((int)cf);
                    if (r > 0 && c[r - 1] == '\n') r--;
                    int eq = r == (i64)(sizeof want - 1);
                    for (i64 k = 0; eq && k < r; k++) if (c[k] != want[k]) eq = 0;
                    if (eq) { if (!count) for (u64 k = 0; k <= len; k++) one[k] = nm[k]; count++; }
                }
            }
            q += *(const unsigned short *)(d + q + 16);
        }
    sys_close((int)fd);
    if (count != 1) return count > 1 ? -1 : 0;
    app_pid = 0;
    for (u64 k = 0; one[k]; k++) app_pid = app_pid * 10 + (one[k] - '0');
    app_path(app_maps, one, "/maps");
    app_path(app_mem, one, "/mem");
    return 1;
}
'''

OUT_ID_OLD = (
    '    puts_("== identity: files of this process\\n");\n'
    '    for (u64 i = 0; i < sizeof id_files / sizeof id_files[0]; i++) {\n'
    '        char path[200]; path[0] = 0;\n'
    '        u64 at = mapped_at(id_files[i].name, 0, path, sizeof path);\n'
    '        puts_("file "); puts_(id_files[i].name);\n'
    '        if (!path[0]) { puts_("  NOT MAPPED in this process\\n"); n_other++; continue; }'
)
OUT_ID_NEW = (
    '    puts_("== identity: files of the camera application, process "); putnum(app_pid); puts_("\\n");\n'
    '    for (u64 i = 0; i < sizeof id_files / sizeof id_files[0]; i++) {\n'
    '        char path[200]; path[0] = 0;\n'
    '        u64 at = mapped_at(id_files[i].name, 0, path, sizeof path);\n'
    '        puts_("file "); puts_(id_files[i].name);\n'
    '        if (!path[0]) { puts_("  NOT MAPPED in the camera application\\n"); n_other++; continue; }'
)

OUT_LM_OLD = (
    '        puts_(" at "); putaddr(at);\n'
    '        mp_report(e, (const u8 *)at);'
)
OUT_LM_NEW = (
    '        u8 got[256];\n'
    '        if (e->length > sizeof got || !app_get(at, got, e->length)) { puts_("  !! cannot be read from the camera application\'s memory\\n"); n_other++; continue; }\n'
    '        puts_(" at "); putaddr(at);\n'
    '        mp_report(e, got);'
)

OUT_MP_OLD = '    puts_("== main-processor sites: libmpr.so in this process\\n");'
OUT_MP_NEW = '    puts_("== main-processor sites: libmpr.so in the camera application\\n");'

OUT_EDITS = (
    ('static i64 sys_munmap(void *p, u64 len) { return sc(NR_munmap, (i64)p, (i64)len, 0, 0, 0, 0); }',
     'static i64 sys_munmap(void *p, u64 len) { return sc(NR_munmap, (i64)p, (i64)len, 0, 0, 0, 0); }\n\n' + OUT_HELPERS, 1),
    ('    maps_len = read_all("/proc/self/maps", maps, sizeof maps);',
     '    { int a_ = app_find();\n'
     '      if (a_ != 1) { app_say(a_); n_other++; }\n'
     '      else { app_pm = (int)sys_open(app_mem, F_RDONLY, 0); maps_len = read_all(app_maps, maps, sizeof maps); } }', 1),
    ('static void file_identity(void)',
     'static void app_say(int found)\n'
     '{\n'
     '    if (found == 0) puts_("!! the camera application (a process named " APP_COMM ") was not found\\n");\n'
     '    else if (found < 0) puts_("!! more than one process is named " APP_COMM ": it is not known which one is the camera\\n");\n'
     '    else puts_("!! the camera application\'s list of mappings could not be read\\n");\n'
     '}\n'
     'static void file_identity(void)', 1),
    (OUT_ID_OLD, OUT_ID_NEW, 1),
    (OUT_LM_OLD, OUT_LM_NEW, 1),
    (OUT_MP_OLD, OUT_MP_NEW, 1),
    ('    mp_part();',
     '    mp_part();\n'
     '    if (app_pm >= 0) { sys_close(app_pm); app_pm = -1; }', 1),
)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def dev_file(*rels):
    for rel in rels:
        p = DEV / rel
        if p.is_file():
            return p
    raise SystemExit("STOP: none of %s found under FX2_DEV=%s" % (rels, DEV))


def cc(args, out):
    env = os.environ.copy()
    cache_dir = HERE / ".zig-cache"
    cache_dir.mkdir(exist_ok=True)
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(cache_dir))
    env.setdefault("ZIG_LOCAL_CACHE_DIR", str(cache_dir))
    r = subprocess.run(ZIG + args + ["-o", str(out)], capture_output=True, text=True, cwd=str(HERE), env=env)
    if r.returncode:
        raise SystemExit("STOP: the compiler failed for %s:\n%s\n%s" % (out.name, r.stdout[-3000:], r.stderr[-6000:]))
    for stray in (out.with_suffix(".lib"), out.with_suffix(".pdb")):
        stray.unlink(missing_ok=True)
    return out.read_bytes()


def elf_dyn(b):
    e_phoff, = struct.unpack_from("<Q", b, 32)
    e_shoff, = struct.unpack_from("<Q", b, 40)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", b, 54)
    phs = [struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    loads = [(p[3], p[2], p[5]) for p in phs if p[0] == 1]
    v2o = lambda va: next(va - v + o for v, o, n in loads if v <= va < v + n)
    dyn, needed = {}, []
    for p in phs:
        if p[0] == 2:
            for k in range(0, p[5], 16):
                tag, val = struct.unpack_from("<qQ", b, p[2] + k)
                if tag == 0:
                    break
                needed.append(val) if tag == 1 else dyn.setdefault(tag, val)
    st = v2o(dyn[5]) if 5 in dyn else None
    def s(o):
        end = b.find(b"\0", st + o)
        assert end >= st + o
        return b[st + o:end].decode()
    und, defd = [], []
    nsym = 0
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize)
        if sh[1] == 11:
            nsym = sh[5] // 24
    if not nsym and 4 in dyn:
        nsym = struct.unpack_from("<I", b, v2o(dyn[4]) + 4)[0]
    if 6 in dyn:
        so = v2o(dyn[6])
        for i in range(1, nsym):
            name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, so + i * 24)
            (und if shndx == 0 else defd).append(s(name))
    return {
        "needed": [s(o) for o in needed],
        "soname": s(dyn[14]) if 14 in dyn else None,
        "undefined": sorted(und),
        "defined": sorted(defd),
        "init_array": dyn.get(27, 0),
        "fini_array": dyn.get(28, 0),
    }


def check_freestanding(name, b, soname, needs=None):
    d = elf_dyn(b)
    if needs:
        assert d["needed"] == [needs[0]] and d["undefined"] == sorted(needs[1]), "%s needs %s / imports %s" % (name, d["needed"], d["undefined"])
    else:
        assert not d["needed"] and not d["undefined"], "%s needs %s / imports %s" % (name, d["needed"], d["undefined"])
    assert d["soname"] == soname and d["init_array"] == 8 and not d["fini_array"], "%s: soname %s, init_array %d" % (name, d["soname"], d["init_array"])
    assert len(b) <= LIMIT, "%s is %d bytes: over %d" % (name, len(b), LIMIT)


def check_static_helper(b):
    e_type, e_mach = struct.unpack_from("<HH", b, 16)
    e_phoff, = struct.unpack_from("<Q", b, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", b, 54)
    assert e_type == 2 and e_mach == 183, (e_type, e_mach)
    pts = [struct.unpack_from("<I", b, e_phoff + i * e_phentsize)[0] for i in range(e_phnum)]
    assert 2 not in pts and 3 not in pts, "fx2boot_helper must not have PT_DYNAMIC or PT_INTERP: %s" % pts
    assert len(b) <= 256 * 1024


def c_bytes(b):
    return ", ".join("0x%02x" % x for x in b)


def main():
    regen = "--regen" in sys.argv
    sys.path.insert(0, str(KIT.parent))
    import fx2_run  # noqa: E402

    gen = HERE / "fx2boot_mp_gen.c"
    src = HELPER / "readcheck.c"
    if regen or not gen.is_file():
        text = src.read_bytes().decode("utf8").replace("\r\n", "\n")
        for old, new, count in MP_EDITS:
            if text.count(old) != count:
                raise SystemExit("STOP: readcheck.c holds %d times (wanted %d) the text\n%s" % (text.count(old), count, old[:300]))
            text = text.replace(old, new)
        head = (
            "/* GENERATED by helper_fx2/sdboot/build_fx2boot.py from helper/readcheck.c (SHA-256 %s). Do not edit. */\n"
            % sha(src.read_bytes())
        )
        gen.write_bytes((head + text).encode("utf8"))
        print("generated", gen.name)

    pins = {}

    def pin(step, name, data, what):
        pins[step] = {"file": name, "sha256": sha(data), "size": len(data), "what": what}

    def build_mp(step, design_h, level, what):
        flags = FLAGS + ["-Wl,-soname,libJit.so", "-I", str(HELPER), '-DMP_H="%s"' % design_h, "-DAVCAM_PHYS=0x401000000UL"]
        b = cc(flags + ["-DLEVEL=%d" % level, gen.name], HERE / ("libJit_fx2_%s.so" % step))
        check_freestanding(step, b, "libJit.so")
        pin(step, "libJit_fx2_%s.so" % step, b, what)
        return b

    for old in HERE.glob("libJit_fx2_SD*.so"):
        old.unlink()

    build_mp("SD60", MP_DESIGN_2560, 18, "outside im.elf: read-only check of ogfile2560_hs_s_fx2_v2")
    build_mp("SD62", MP_DESIGN_2560, 19, "outside im.elf: apply ogfile2560_hs_s_fx2_v2 (3840x2560 encoder + MP4 headers)")
    build_mp("SD63", MP_DESIGN_2560, 20, "outside im.elf: put back ogfile2560_hs_s_fx2_v2 (or v1)")
    build_mp("SD64", MP_DESIGN_57_V4, 19, "outside im.elf: apply ogfile57r300m1_fx2_v4 (5760x3840 300 Mbps + MP4 headers)")
    build_mp("SD65", MP_DESIGN_57_V4, 20, "outside im.elf: put back ogfile57r300m1_fx2_v4 (or v3)")
    build_mp("SD66", MP_DESIGN_2560_V1, 19, "outside im.elf: apply ogfile2560_hs_s_fx2_v1 (3840x2560 without MP4 headers)")
    build_mp("SD67", MP_DESIGN_57_V3, 19, "outside im.elf: apply ogfile57r300m1_fx2_v3 (5760x3840 without MP4 headers)")

    osal_so = dev_file("nflasha15_unpacked/lib/libosal_uipc.so", "nflasha15/lib/libosal_uipc.so")
    libc_so = dev_file("nflasha7_unpacked/lib/libc-2.25.so", "nflasha7/lib/libc-2.25.so")
    cp = cc(FLAGS + ["-Wl,-soname,libsencore.so", "fx2boot_cp.c", str(osal_so), str(libc_so)], HERE / "fx2boot_cp.so")
    d = elf_dyn(cp)
    want_und = [
        "close", "ioctl", "open", "osal_dynamic_id", "osal_free_msg", "osal_rcv_msg_tmo",
        "osal_set_msg_src", "osal_snd_msg", "osal_snd_sync_msg", "osal_valloc_msg_wait", "write",
    ]
    assert d["needed"] == ["libosal_uipc.so", "libc.so.6"] and d["soname"] == "libsencore.so", d
    assert d["undefined"] == want_und, d["undefined"]
    assert set(d["defined"]) >= {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"} and not d["init_array"], d

    rgen = HERE / "fx2boot_read_out_gen.c"
    rsrc = KIT / "fx2read.c"
    if regen or not rgen.is_file():
        text = rsrc.read_bytes().decode("utf8").replace("\r\n", "\n")
        for old, new, count in OUT_EDITS:
            if text.count(old) != count:
                raise SystemExit("STOP: fx2read.c holds %d times (wanted %d) the text\n%s" % (text.count(old), count, old[:300]))
            text = text.replace(old, new)
        head = (
            "/* GENERATED by helper_fx2/sdboot/build_fx2boot.py from helper_fx2/fx2read.c (SHA-256 %s). Do not edit. */\n"
            % sha(rsrc.read_bytes())
        )
        rgen.write_bytes((head + text).encode("utf8"))
        print("generated", rgen.name)

    sd61 = cc(FLAGS + ["-Wl,-soname,libJit.so", "-I", str(KIT), rgen.name, str(HERE / "fx2boot_cp.so")], HERE / "libJit_fx2_SD61.so")
    check_freestanding("SD61", sd61, "libJit.so", needs=("libsencore.so", ["_Z8dmm_freej", "_Z9dmm_allocjPj", "sen_dma_transfer"]))
    pin("SD61", "libJit_fx2_SD61.so", sd61, "outside im.elf: read-only check fx2read_v5 reading im.elf maps and memory")

    for step in KIT_STEPS:
        b = (KIT / ("libJit_fx2_%s.so" % step)).read_bytes()
        assert sha(b) == fx2_run.WRITE_STEPS[step][1], "%s is not the kit's pinned file" % step
        k = elf_dyn(b)
        assert k["needed"] in ([], ["libsencore.so"]) and set(k["undefined"]) <= set(d["defined"]), (step, k["needed"], k["undefined"])
        (HERE / ("libJit_fx2_%s.so" % step)).write_bytes(b)

    plan_rows = []
    for name, (steps, backs, is_read) in PLANS.items():
        s_init = ", ".join('"%s"' % x for x in steps) + ", 0"
        b_init = (", ".join('"%s"' % x for x in backs) + ", 0") if backs else "0"
        plan_rows.append('    { "%s", { %s }, %d, { %s } },' % (name, b_init, is_read, s_init))
    (HERE / "fx2boot_plans.h").write_bytes((
        "/* GENERATED by build_fx2boot.py. Compiled-in plan allowlist for fx2boot_helper. Do not edit. */\n"
        + "#ifndef FX2BOOT_PLANS_H\n#define FX2BOOT_PLANS_H\n"
        + '#define FX2BOOT_BUILD "%s"\n' % BUILD
        + "struct fx2boot_plan { const char *name; const char *backs[4]; int is_read; const char *steps[12]; };\n"
        + "static const struct fx2boot_plan fx2boot_plans[] = {\n" + "\n".join(plan_rows) + "\n};\n"
        + "#endif\n"
    ).encode("utf8"))

    helper_bin = cc(HELPER_FLAGS + ["fx2boot_helper.c"], HERE / "fx2boot_helper")
    check_static_helper(helper_bin)

    files = [n for n in PAYLOAD if n != "fx2boot_hook.so"]
    rows = []
    for n in files:
        b = (HERE / n).read_bytes()
        assert len(n) < 40 and len(b) <= 256 * 1024
        rows.append('    { "%s", %d, { %s } },' % (n, len(b), c_bytes(hashlib.sha256(b).digest())))

    (HERE / "fx2boot_manifest.h").write_bytes((
        "/* GENERATED by build_fx2boot.py. Files of build %s verified by fx2boot_hook. Do not edit. */\n" % BUILD
        + '#define FX2BOOT_BUILD "%s"\n' % BUILD
        + "struct fx2boot_file { char name[40]; unsigned int size; unsigned char sha256[32]; };\n"
        + "static const struct fx2boot_file fx2boot_files[] = {\n" + "\n".join(rows) + "\n};\n"
        + "__attribute__((unused)) static const char fx2boot_plans[][16] = { %s };\n" % ", ".join('"%s"' % p for p in PLANS)
    ).encode("utf8"))

    hook = cc(FLAGS + ["-Wl,-soname,fx2boot_hook.so", "fx2boot_hook.c"], HERE / "fx2boot_hook.so")
    check_freestanding("fx2boot_hook.so", hook, "fx2boot_hook.so")
    (HERE / "fx2boot_hookfile.h").write_bytes((
        "/* GENERATED by build_fx2boot.py. Start-up hook of build %s. Do not edit. */\n" % BUILD
        + 'static const struct fx2boot_file fx2boot_hook = { "fx2boot_hook.so", %d, { %s } };\n' % (len(hook), c_bytes(hashlib.sha256(hook).digest()))
    ).encode("utf8"))

    put_dir = HERE / "put"
    put_dir.mkdir(exist_ok=True)
    for old in list(put_dir.glob("*.h")):
        old.unlink()
    step = 0
    order = []
    for n in PAYLOAD:
        b = (HERE / n).read_bytes()
        parts = [(o, b[o:o + CHUNK]) for o in range(0, len(b), CHUNK)]
        for i, (o, chunk) in enumerate(parts):
            step += 1
            sname = "SD%d" % step
            order.append(sname)
            h = put_dir / ("%s.h" % sname)
            h.write_bytes((
                '#define PUT_NAME "%s"\n#define PUT_TOTAL %dU\n#define PUT_OFFSET %dU\n' % (n, len(b), o)
                + "static const u8 put_bytes[] = { %s };\n" % c_bytes(chunk)
            ).encode("utf8"))
            out = cc(
                FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%d" % (7100 + step), '-DPUT_H="put/%s.h"' % sname, "fx2boot_put.c"],
                HERE / ("libJit_fx2_%s.so" % sname),
            )
            check_freestanding(sname, out, "libJit.so")
            piece = "" if len(parts) == 1 else ", piece %d of %d" % (i + 1, len(parts))
            pin(sname, "libJit_fx2_%s.so" % sname, out, "RAM only: bring %s (%d bytes%s) of the start-up loader to the camera's RAM disk" % (n, len(b), piece))
    assert step < 30, "stage steps (%d) would collide with SD30" % step

    for sname, mode, plan_name, what in CTL:
        level = 7100 + int(sname[2:])
        extra = ["-DMODE=%s" % mode] + (['-DPLAN_NAME="%s"' % plan_name] if plan_name else [])
        out = cc(FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%d" % level] + extra + ["fx2boot_ctl.c"], HERE / ("libJit_fx2_%s.so" % sname))
        check_freestanding(sname, out, "libJit.so")
        pin(sname, "libJit_fx2_%s.so" % sname, out, what)

    meta = {
        "build": BUILD,
        "model": "ILME-FX2",
        "firmware": "1.01",
        "firmware_version_txt": "45002_02.2025101101",
        "readcheck_c_sha256_of_generated_source": sha(src.read_bytes()),
        "fx2read_c_sha256_of_generated_source": sha(rsrc.read_bytes()),
        "stage_order": order,
        "plans": {k: " ".join(v[0]) for k, v in PLANS.items()},
        "backs": {k: " ".join(v[1]) for k, v in PLANS.items()},
        "files": {n: {"sha256": sha((HERE / n).read_bytes()), "size": len((HERE / n).read_bytes())} for n in PAYLOAD},
        "steps": dict(sorted(pins.items(), key=lambda kv: int(kv[0][2:]))),
    }
    (HERE / "fx2boot_pins.json").write_bytes((json.dumps(meta, indent=1) + "\n").encode("utf8"))
    plan_doc = {
        "build": BUILD,
        "model": "ILME-FX2",
        "firmware": "1.01",
        "firmware_version_txt": "45002_02.2025101101",
        "status": "OFFLINE-EMULATED ONLY",
        "sd_paths": ["FX2BOOT/SETTINGS.TXT", "FX2BOOT.TXT"],
        "sd_nodes": ["/dev/mmcb1", "/dev/mmcb"],
        "sd_file_cap_bytes": 256,
        "plans": {
            k: {"steps": list(v[0]), "backs": list(v[1]), "is_read": bool(v[2])}
            for k, v in PLANS.items()
        },
        "payload_count": len(PAYLOAD),
        "stage_count": len(order),
    }
    (HERE / "fx2boot_plan.json").write_bytes((json.dumps(plan_doc, indent=1) + "\n").encode("utf8"))
    print("built %s: %d payload files, %d stage steps, %d total SD steps" % (BUILD, len(PAYLOAD), len(order), len(pins)))


if __name__ == "__main__":
    main()
