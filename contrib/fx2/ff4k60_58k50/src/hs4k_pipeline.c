/*
 * Lean production 4K HS FULL (mode 0x5002, XAVC HS 4K tag 0xA6) + 3.5K OG/HD
 * + 5.8K PAL 50p (0x0882) CP pipeline for Sony ILME-FX2 (1.01).
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * Volatile RAM-only: zero flash, NAND, Backup.bin, BKID 0x00030072, or loader
 * writes. Exposes a compact 64-byte read-only diag header at *k60_stream_bound
 * (0x01A2F000) for zero-flash memory inspection.
 */
#include "hs4k_splitee.h"
#include "hs4k_ddx.h"
#include <stddef.h>
#ifdef K58_FRONTEND
#include "hs58k_catalog.h"
#endif

typedef uint32_t u32;
typedef uint8_t  u8;

#define HS4K_DIAG_MAGIC 0x4B345348u /* 'HS4K' */

/* Verified FX2 1.01 CP RAM addresses. */
#define FX2_B_BASE        0x015cdfc8u
#define FX2_C_BASE        0x015cefe0u /* b + 0x1018 */
#define FX2_BUNDLE_BASE   0x015e0d90u
#define FX2_MODE_PLAN_OUT 0x015cf4a4u
#define FX2_OWNER_BASE    0x018f94e0u
#define FX2_OWNER_STRIDE  0x1970u
#define FX2_PARENT_PTR    0x018f7adcu
#define FX2_PARENT_SLOT   0x018f7ae0u
#define FX2_PIN_PUB_ROW   0x0190dbb0u
#define FX2_PIN_META_BASE 0x015e11e8u
#define FX2_TARGET_WH     0x018f6028u
#define FX2_TARGET_UNIT   0x018f602cu
#define FX2_ASPECT_PAIR   0x018f62d8u
#define FX2_AF_BASE_PTR   0x014c2a30u
#define FX2_PANEL_PTR     0x019d9e88u
#define FX2_BB_STATE      0x011e1b0cu
#define FX2_VT_MAIN       0x00df61c4u
#define FX2_VT_CHILD      0x00df6284u
#define FX2_SPLIT_SPAN    0x13b4u
#define FX2_MEMCPY_FN     0x0066f388u

/* Verified FX2 1.01 CP function entry points (Thumb bit set). */
#define FX2_FN_SELECT_ORIG    0x005090fdu
#define FX2_FN_BUILD_PLAN     0x00bc3783u
#define FX2_FN_BUILD_CB       0x00bc3c6du
#define FX2_FN_PREPARE_ORIG   0x005069a9u
#define FX2_FN_CLEAR_ORIG     0x005068fdu
#define FX2_FN_EXEC_ORIG      0x0051cb39u
#define FX2_FN_PREFLIGHT_CH   0x00521655u
#define FX2_FN_SPLIT_QUERY    0x007d0911u
#define FX2_FN_PREP_GEOM      0x007cd2bbu
#define FX2_FN_NRV_GEOM       0x007cd037u
#define FX2_FN_TIMING         0x007d1297u
#define FX2_FN_REF_ALLOC      0x00bdf2b5u
#define FX2_FN_REF_FREE       0x00bdf38fu
#define FX2_FN_MAIN_YC_WRITER 0x0013b179u
#define FX2_FN_MPE_ORIG       0x00bc3f2bu
#define FX2_FN_PB_LCD_ORIG    0x00721dc3u
#define FX2_FN_TRK_ASPECT     0x0069f12bu

enum {
    FULL_FORMAT_SIZE = 3u,
    FULL_FORMAT_YUV  = 0u,
    FULL_FORMAT_TAG  = 0xa6u,
};

/* Compact 64-byte zero-flash diagnostics header at offset 0 of hs4k_state. */
struct hs4k_diag {
    u32 magic;          /* 0x00: 'HS4K' */
    u32 abi;            /* 0x04: K60_RT_ABI */
    u32 build;          /* 0x08: K60_RT_BUILD */
    u32 selected;       /* 0x0C: 0x5002 / 0x0882 selections */
    u32 first_error;    /* 0x10: first error code (0 = clean) */
    u32 mode_epoch;     /* 0x14: odd = active mode, even = exited */
    u32 q_epoch;        /* 0x18: last Q preflight epoch */
    u32 channel_epoch;  /* 0x1C: last channel preflight epoch */
    u32 main_seen;      /* 0x20: Pin 0 main record metadata seen */
    u32 main_eligible;  /* 0x24: Pin 0 main record passed checks */
    u32 main_submitted; /* 0x28: Pin 0 main record transferred to writer */
    u32 main_write_rc;  /* 0x2C: last main writer stage (1..4) */
    u32 preview_pins;   /* 0x30: Pin 1/2 LCD+EVF writer calls */
    u32 subout2_iso;    /* 0x34: SubOut2 FOPD isolations */
    u32 state_bytes;    /* 0x38: sizeof(struct hs4k_state) */
    u32 reserved;       /* 0x3C */
};
_Static_assert(sizeof(struct hs4k_diag) == 64u, "hs4k_diag must be 64 bytes");

struct hs4k_slot {
    u32 ready, work, bound, finished, first;
    struct k60_split5002_scope scope;
#ifdef K60_FORMAT_PROFILES
    u32 format_token;
#endif
};

struct hs4k_state {
    struct hs4k_diag diag;
    u32 build_lock, preflight_lock;
    u32 source;
    struct k60_split5002_family family;
    _Alignas(8) u32 stack[4096];
    u32 mode_plan[165];
    u32 mode_geometry[52];
    struct hs4k_slot slots[12];
#ifdef K60_FORMAT_PROFILES
    u32 active_token;
    u32 format_token, format_plan;
    u32 lcd_owned, lcd_prev_panel;
#endif
#ifdef K58_FRONTEND
    u32 k58_error;
    struct k58_catalog k58_catalog;
    _Alignas(8) struct k58_ddx_runtime ddx_58k;
#endif
    _Alignas(8) struct k60_ddx_runtime ddx;
};
_Static_assert(offsetof(struct hs4k_state, family) == 76u, "read-only family probe ABI");
_Static_assert(sizeof(struct k60_split5002_family) == 6996u, "FX2 family size");
_Static_assert(offsetof(struct k60_split5002_family, input.target) == 252u, "canvas probe ABI");
_Static_assert(offsetof(struct hs4k_state, ddx) + sizeof(struct k60_ddx_runtime) == sizeof(struct hs4k_state),
               "ddx tail probe ABI");

/* Exactly 4 words (16 B) in unused zero-initialized BSS slack 0x01A2F000..0x01A2F010. */
__attribute__((section(".bss.bound")))
struct hs4k_state *k60_stream_bound;
u32 k60_stream_init_taken;
u32 k60_full_format_desired;
u32 k60_full_format_snapshot;

extern void *k60_native_alloc(u32);
extern int   k60_native_free(void *);
extern u32   k60_stage2_family_on_stack(void *, const void *, void *);
extern void  k60_preview_master_timing(const u32 *);

static u32 load(u32 a) { return *(volatile const u32 *)(uintptr_t)a; }
static u32 word(const void *p) { return load((u32)(uintptr_t)p); }
static void copy(void *d, const void *s, u32 n) {
    for (u32 i = 0; i < n; ++i) ((u8 *)d)[i] = ((const u8 *)s)[i];
}
static void zero(void *d, u32 n) {
    for (u32 i = 0; i < n; ++i) ((u8 *)d)[i] = 0;
}
static int equal(const void *a, const void *b, u32 n) {
    for (u32 i = 0; i < n; ++i)
        if (((const u8 *)a)[i] != ((const u8 *)b)[i]) return 0;
    return 1;
}
static struct hs4k_state *state(void) {
    return __atomic_load_n(&k60_stream_bound, __ATOMIC_ACQUIRE);
}
struct k60_ddx_runtime *k60_ddx_runtime_ptr(void) {
    struct hs4k_state *s = state();
    return s ? &s->ddx : 0;
}
#ifdef K58_FRONTEND
struct k58_ddx_runtime *k58_ddx_runtime_ptr(void) {
    struct hs4k_state *s = state();
    return s ? &s->ddx_58k : 0;
}
#endif
static u32 claim(u32 *p) {
    u32 empty = 0;
    return __atomic_compare_exchange_n(p, &empty, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
static u32 mode_epoch(struct hs4k_state *s) {
    return __atomic_load_n(&s->diag.mode_epoch, __ATOMIC_ACQUIRE);
}
static void preflight_unlock(struct hs4k_state *s) {
    __atomic_store_n(&s->preflight_lock, 0u, __ATOMIC_RELEASE);
}
static void fail(struct hs4k_state *s, u32 error) {
    __atomic_store_n(&s->diag.first_error, error, __ATOMIC_RELEASE);
}
static int any_slot_ready(const struct hs4k_state *s) {
    for (u32 i = 0; i < 12u; ++i)
        if (__atomic_load_n(&s->slots[i].ready, __ATOMIC_ACQUIRE)) return 1;
    return 0;
}
u32 k60_stream_execute(u8 *);
void *k60_stream_prepare(void *, u32);
u32 k60_stream_clear(void *);

#ifdef K60_FORMAT_PROFILES
static u32 profile_wh(u32 token) {
    static const u32 wh[] = {0x08700f00u, 0x09000d80u, 0x04380780u
#ifdef K58_FRONTEND
        , 0x08700f00u, 0x04380780u
#endif
    };
    u32 code = token & 7u;
    return code >= 2u && code < 2u + sizeof(wh) / sizeof(wh[0]) ? wh[code - 2u] : 0u;
}

/* One active plan generation. Select cannot replace it until all slots drain. */
u32 k60_profile_plan_wh(const void *plan) {
    struct hs4k_state *s = state();
    u32 p = (u32)(uintptr_t)plan;
    if (!s || !s->format_plan ||
        (p != s->format_plan && p != FX2_MODE_PLAN_OUT &&
         p != (u32)(uintptr_t)s->mode_plan) ||
        !k60_stream_mode(word(plan)) ||
        load(p + 0x30u) != (u32)(uintptr_t)k60_stream_execute ||
        load(p + 0x48u) != (u32)(uintptr_t)k60_stream_prepare)
        return 0;
    return profile_wh(s->format_token);
}

u32 k60_profile_output_wh(const void *plan, u32 offset, const u8 *table) {
    u32 wh = k60_profile_plan_wh(plan);
    return wh ? wh : word(table + offset);
}

u32 k60_calcrc_aspect(const u32 *v7) {
    return k60_profile_plan_wh(v7) == 0x09000d80u ? 2u : v7[41];
}
#else
static u32 k60_target_wh(void) {
    u32 wh = load(FX2_TARGET_WH);
    if ((wh & 0xffffu) == 3840u) {
        u32 h = wh >> 16;
        if (h == 2160u || h == 2560u) return wh;
    }
    return 0x08700f00u;
}
u32 k60_calcrc_aspect(const u32 *v7) {
    u32 asp = v7[41];
    if (v7[0] == 0x5002u && k60_target_wh() == 0x0a000f00u) {
        struct hs4k_state *s = state();
        if (!s || __atomic_load_n(&s->diag.reserved, __ATOMIC_RELAXED) != 2u)
            return 2u;
    }
    return asp;
}
#endif

static int slot_index(u32 o) {
    for (u32 i = 0; i < 12u; ++i)
        if (o == FX2_OWNER_BASE + i * FX2_OWNER_STRIDE) return (int)i;
    return -1;
}

int k60_s2_private_span(const void *p, u32 n) {
    uintptr_t base = (uintptr_t)state(), a = (uintptr_t)p, offset = a - base;
    return base && !(a & 3u) && offset <= sizeof(struct hs4k_state) &&
           n <= sizeof(struct hs4k_state) - offset;
}

static struct hs4k_state *initialize(void) {
    struct hs4k_state *s = state();
    if (s) return s;
    u32 empty = 0;
    if (!__atomic_compare_exchange_n(&k60_stream_init_taken, &empty, 1u, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 0;
    s = k60_native_alloc(sizeof(*s));
    if (!s) {
        __atomic_store_n(&k60_stream_init_taken, 0u, __ATOMIC_RELEASE);
        return 0;
    }
    if ((uintptr_t)s & 7u) {
        k60_native_free(s);
        __atomic_store_n(&k60_stream_init_taken, 0u, __ATOMIC_RELEASE);
        return 0;
    }
    zero(s, sizeof(*s));
    s->diag.magic = HS4K_DIAG_MAGIC;
    s->diag.abi = K60_RT_ABI;
    s->diag.build = K60_RT_BUILD;
    s->diag.state_bytes = sizeof(*s);
#ifdef K58_FRONTEND
    s->k58_error = k58_catalog_attach(&s->k58_catalog);
#endif
    __atomic_store_n(&k60_stream_bound, s, __ATOMIC_RELEASE);
    return s;
}

/* ---------------------------------------------------------------------------
 * 1. Format selection (XAVC HS 4K FULL 0xA6 / 3.5K OG 0xA7 / HD 0xA8 / 5.8K 0xA9/AA)
 * --------------------------------------------------------------------------- */
void k60_full_format_commit(const u8 *message) {
    u32 pending = __atomic_load_n(&k60_full_format_desired, __ATOMIC_RELAXED);
    u32 full_sysfr = message[9] <= 1u;
    u32 tagged = message[0] == 5u && message[2] == 0u && message[3] == 0x40u &&
                 message[8] == FULL_FORMAT_SIZE && full_sysfr && !message[10] &&
                 !message[12] && !message[13] && !message[14] && !message[15] &&
                 !message[16] && !message[17] && message[18] == FULL_FORMAT_YUV &&
#ifdef K60_FORMAT_PROFILES
                 ((message[19] >= 0xa6u && message[19] <= 0xa8u)
#ifdef K58_FRONTEND
                  || (message[9] == 1u && (message[19] == 0xa9u || message[19] == 0xaau))
#endif
                 );
    __atomic_store_n(&k60_full_format_desired,
                     (pending & ~7u) | (tagged ? message[19] - 0xa4u : 0u), __ATOMIC_RELEASE);
#else
                 message[19] == FULL_FORMAT_TAG;
    __atomic_store_n(&k60_full_format_desired,
                     (pending & ~3u) | (tagged ? 2u : 0u), __ATOMIC_RELEASE);
#endif
}

static u32 full_format_selected(void) {
    u32 snapshot = __atomic_load_n(&k60_full_format_snapshot, __ATOMIC_ACQUIRE);
#ifdef K60_FORMAT_PROFILES
    return profile_wh(snapshot) &&
           snapshot == __atomic_load_n(&k60_full_format_desired, __ATOMIC_ACQUIRE) ? snapshot : 0u;
#else
    return (snapshot & 3u) == 2u &&
           snapshot == __atomic_load_n(&k60_full_format_desired, __ATOMIC_ACQUIRE);
#endif
}

static u32 qualified(void *c, void *out, u32 f5, u32 f6, u32 variant) {
    const u32 b = FX2_B_BASE;
#ifdef K60_FORMAT_PROFILES
    u32 token = full_format_selected();
    if (!token) return 0;
#else
    if (!full_format_selected()) return 0;
#endif
    if ((uintptr_t)c != FX2_BUNDLE_BASE || (uintptr_t)out != FX2_MODE_PLAN_OUT ||
        f5 || f6 || variant)
        return 0;
    if (word(c) != b || load((u32)(uintptr_t)c + 12u) != FX2_C_BASE)
        return 0;
    u32 kind = (load(b + 0x19b0u) >> 17) & 31u;
    u32 rec_cls = load(b + 0x11ccu);
    return (kind == 7u || kind == 8u) && load(b + 0x11d8u) >= 4u &&
           load(b + 0x28u) == FULL_FORMAT_SIZE && load(b + 0x1204u) == 2u &&
           rec_cls != 5u && rec_cls != 6u && !load(b + 0x1214u)
#ifdef K60_FORMAT_PROFILES
           ? token : 0u
#endif
           ;
}

u32 k60_full_output_selector(const u8 *source) {
    const u32 selector = word(source + 0x9cu);
    if (k60_stream_mode(word(source)) &&
        word(source + 0x30u) == (u32)(uintptr_t)k60_stream_execute &&
        word(source + 0x48u) == (u32)(uintptr_t)k60_stream_prepare)
        return 3u; /* Stock UHD 4K geometry and DMM bank. */
    return selector;
}

u32 k60_stream_select(void *c, u32 a1, u32 a2, u32 f5, u32 f6, u32 variant,
                      u32 policy, u32 a7, u32 auxiliary, u32 option, void *out) {
    typedef u32 (*dispatch)(void *, u32, u32, u32, u32, u32, u32, u32, u32, u32, void *);
    typedef u32 (*build_plan)(u32, u32, u32, u32, u32, u32, u32, u32, u32, void *);
    struct hs4k_state *s = state();
    u32 epoch = 0;

#ifdef K60_FORMAT_PROFILES
    if ((uintptr_t)c != FX2_BUNDLE_BASE || (uintptr_t)out != FX2_MODE_PLAN_OUT)
        return ((dispatch)FX2_FN_SELECT_ORIG)(c, a1, a2, f5, f6, variant, policy, a7, auxiliary, option, out);
    u32 token = qualified(c, out, f5, f6, variant);
    if (!s && token) s = initialize();
    if (s && !claim(&s->preflight_lock)) return 0x8000880au;
    if (token) {
#else
    if (qualified(c, out, f5, f6, variant)) {
#endif
        if (!s) s = initialize();
        if (s) {
            u32 selected_mode = 0x5002u;
#ifdef K58_FRONTEND
            if ((token & 7u) >= 5u) {
                if (s->k58_error) {
                    fail(s, 0x88580000u | s->k58_error);
                    preflight_unlock(s);
                    return 0x8000880au;
                }
                if (!any_slot_ready(s)) {
                    u32 krc = k58_catalog_refresh(&s->k58_catalog);
                    if (krc) {
                        fail(s, 0x88580100u | krc);
                        preflight_unlock(s);
                        return 0x8000880au;
                    }
                }
                selected_mode = K58_MODE;
            }
#endif
            u32 rc = ((build_plan)FX2_FN_BUILD_PLAN)(
                selected_mode, f5, f6, FX2_FN_BUILD_CB, variant, 0u, 0u, 1u, 3u, out);
            if (word(out) == selected_mode) {
#ifdef K60_FORMAT_PROFILES
                int reuse_same = any_slot_ready(s) && (mode_epoch(s) & 1u) &&
                                 (s->format_token & 7u) == (token & 7u) &&
                                 (s->active_token & 7u) == (token & 7u);
                s->format_plan = (u32)(uintptr_t)out;
                s->format_token = token;
                if (!reuse_same)
                    s->diag.q_epoch = s->diag.channel_epoch = 0;
#endif
                __atomic_fetch_add(&s->diag.selected, 1u, __ATOMIC_RELAXED);
                *(u32 *)((u8 *)out + 0x48u) = (u32)(uintptr_t)k60_stream_prepare;
                *(u32 *)((u8 *)out + 0x5cu) = (u32)(uintptr_t)k60_stream_clear;
                *(u32 *)((u8 *)out + 0x30u) = (u32)(uintptr_t)k60_stream_execute;
#ifdef K60_FORMAT_PROFILES
                if (!reuse_same) {
                    epoch = (mode_epoch(s) & ~1u) + 2u;
                    __atomic_store_n(&s->diag.mode_epoch, (epoch ? epoch : 2u) | 1u, __ATOMIC_RELEASE);
                }
#else
                epoch = mode_epoch(s);
                if (epoch && !(epoch & 1u)) epoch += 2u;
                u32 active = (epoch ? epoch : 2u) | 1u;
                __atomic_store_n(&s->diag.mode_epoch, active, __ATOMIC_RELEASE);
#endif
            }
#ifdef K60_FORMAT_PROFILES
            preflight_unlock(s);
#endif
            return rc;
        }
    }

#ifdef K60_FORMAT_PROFILES
    if (s && !any_slot_ready(s)) s->active_token = s->format_plan = s->format_token = 0;
#endif
    u32 result = ((dispatch)FX2_FN_SELECT_ORIG)(c, a1, a2, f5, f6, variant, policy, a7, auxiliary, option, out);
    if (s && (uintptr_t)c == FX2_BUNDLE_BASE && (uintptr_t)out == FX2_MODE_PLAN_OUT &&
        (!k60_stream_mode(word(out)) || word((const u8 *)out + 0x48u) != (u32)(uintptr_t)k60_stream_prepare) &&
        (mode_epoch(s) & 1u)) {
        epoch = (mode_epoch(s) & ~1u) + 2u;
        __atomic_store_n(&s->diag.mode_epoch, epoch, __ATOMIC_RELEASE);
    }
#ifdef K60_FORMAT_PROFILES
    if (s) preflight_unlock(s);
#endif
    return result;
}

/* ---------------------------------------------------------------------------
 * 2. Family recipe build & RC Q/channels preflight
 * --------------------------------------------------------------------------- */
static struct k60_split5002_family *recipe(struct hs4k_state *s, const u8 *r) {
    if (k60_family_matches(&s->family, r) &&
        s->family.aspect[0] == load(FX2_ASPECT_PAIR) &&
        s->family.aspect[1] == load(FX2_ASPECT_PAIR + 4u))
        return &s->family;
    if (!claim(&s->build_lock))
        return 0;
    struct k60_split5002_family *f = 0;
    if (k60_family_matches(&s->family, r) &&
        s->family.aspect[0] == load(FX2_ASPECT_PAIR) &&
        s->family.aspect[1] == load(FX2_ASPECT_PAIR + 4u)) {
        f = &s->family;
    } else if (!s->family.publication || !any_slot_ready(s)) {
        f = &s->family;
        __atomic_store_n(&f->publication, 0u, __ATOMIC_RELEASE);
        zero(f, sizeof(*f));
        f->publication = 1;
        for (u32 j = 0; j < 4096u; ++j) s->stack[j] = 0x5354414bu;
        u32 rc = k60_stage2_family_on_stack(f, r, s->stack + 4096);
        u32 j = 0;
        while (j < 4096u && s->stack[j] == 0x5354414bu) ++j;
        if (rc || j < 16u) {
            f->publication = 0;
            f = 0;
            fail(s, rc ? rc : 0x80008801u);
        }
    }
    __atomic_store_n(&s->build_lock, 0u, __ATOMIC_RELEASE);
    return f;
}

u32 k60_rc_prepare_target(const void *bundle) {
    if ((uintptr_t)bundle != FX2_BUNDLE_BASE) return 0;
    u32 c = load((u32)(uintptr_t)bundle + 12u);
    if (c != FX2_C_BASE) return 0;
    u32 src = c + (load(c + 0xa68u) ? 0x20u : 0x960u);
    return k60_stream_mode(load(src)) && load(src + 0xcu) == 3u &&
           load(src + 0x18u) == 2u && load(src + 0x1cu) == 2u && !load(src + 0x20u) &&
           load(src + 0x30u) == (u32)(uintptr_t)k60_stream_execute &&
           load(src + 0x48u) == (u32)(uintptr_t)k60_stream_prepare;
}

__attribute__((section(".text.mode_preflight")))
u32 k60_rc_prepare_bound(const void *bundle, void *q) {
    struct hs4k_state *s = state();
    if (!s) return 0x80008802u;
    u32 c = load((u32)(uintptr_t)bundle + 12u);
    u32 src = c + (load(c + 0xa68u) ? 0x20u : 0x960u);
    u32 epoch = mode_epoch(s);
    if (!(epoch & 1u) || !claim(&s->preflight_lock)) return 0x80008802u;
    s->diag.q_epoch = 0;
    s->diag.channel_epoch = 0;
    if ((uintptr_t)q != c + 0xf14u) goto bad;
    struct k60_split5002_family *f = recipe(s, (const u8 *)(uintptr_t)(src + 0x124u));
    if (!f) goto bad;
    u32 rc = k60_split5002_prepare_rc_reuse(
        &f->pair, (const u8 *)(uintptr_t)(src + 0x124u),
        (const u8 *)(uintptr_t)src, bundle, q);
    if (rc) goto failed;
    if (mode_epoch(s) != epoch) {
        preflight_unlock(s);
        return 0x80008802u;
    }
    s->source = src;
    copy(s->mode_plan, (const void *)(uintptr_t)src, 0x124u);
    copy(s->mode_plan + 73, (const void *)(uintptr_t)(src + 0x124u), K60_SPLIT_REQUEST_SIZE);
    __atomic_store_n(&s->diag.first_error, 0u, __ATOMIC_RELEASE);
    s->diag.q_epoch = epoch;
    preflight_unlock(s);
    return 0;
bad:
    rc = 0x80008802u;
failed:
    preflight_unlock(s);
    fail(s, rc);
    return rc;
}

__attribute__((section(".text.mode_preflight")))
u32 k60_preflight_channels(void *bundle, void *channels) {
    struct hs4k_state *s = state();
    int target = s && k60_rc_prepare_target(bundle);
    u32 epoch = target ? mode_epoch(s) : 0;
    int locked = (epoch & 1u) && claim(&s->preflight_lock);
#ifdef K60_FORMAT_PROFILES
    u32 og_pin_mask = 0u;
    u32 c_pre = 0u;
    if (locked && profile_wh(s->format_token) == 0x09000d80u) {
        c_pre = load((u32)(uintptr_t)bundle + 12u);
        if ((uintptr_t)channels == c_pre + 0xf68u && s->diag.q_epoch == epoch &&
            load(c_pre + 0xf5cu) == 0x09000d80u) {
            for (u32 i = 0; i < 3u; ++i) {
                volatile u32 *p = (volatile u32 *)(uintptr_t)(c_pre + 0x1020u + 20u * i);
                if (p[0] == 1u && p[1] == 1920u && p[2] == 1080u) {
                    p[1] = 1728u;
                    p[2] = 1152u;
                    og_pin_mask |= (1u << i);
                }
            }
        }
    }
#endif
    u32 rc = ((u32 (*)(void *, void *))FX2_FN_PREFLIGHT_CH)(bundle, channels);
#ifdef K60_FORMAT_PROFILES
    if (og_pin_mask) {
        for (u32 i = 0; i < 3u; ++i) {
            if (og_pin_mask & (1u << i)) {
                volatile u32 *p = (volatile u32 *)(uintptr_t)(c_pre + 0x1020u + 20u * i);
                p[1] = 1920u;
                p[2] = 1080u;
            }
        }
    }
#endif
    if (!locked) return rc;
    u32 c = load((u32)(uintptr_t)bundle + 12u);
    u32 src = c + (load(c + 0xa68u) ? 0x20u : 0x960u);
    if (mode_epoch(s) != epoch || s->diag.q_epoch != epoch || s->source != src ||
        (uintptr_t)channels != c + 0xf68u || !*(const u8 *)channels) {
        preflight_unlock(s);
        return rc;
    }
    copy(s->mode_geometry, (const void *)(uintptr_t)(c + 0xf14u), 80);
    copy(s->mode_geometry + 20, channels, 128);
    s->diag.channel_epoch = epoch;
#ifdef K60_FORMAT_PROFILES
    s->active_token = s->format_token;
#endif
    preflight_unlock(s);
    return rc;
}

/* ---------------------------------------------------------------------------
 * 3. Request prepare, active SplitEE binding, execute & clear
 * --------------------------------------------------------------------------- */
void *k60_stream_prepare(void *owner, u32 arg) {
    struct hs4k_state *s = state();
    u32 o = (u32)(uintptr_t)owner;
    int index = slot_index(o);
    if (s && index >= 0 && s->slots[index].ready) {
        fail(s, 0x8000880au);
        return (void *)(uintptr_t)(o + 0x54cu);
    }
#ifdef K60_FORMAT_PROFILES
    if (s && !claim(&s->preflight_lock)) return (void *)(uintptr_t)(o + 0x54cu);
#endif
    void *r = ((void *(*)(void *, u32))FX2_FN_PREPARE_ORIG)(owner, arg);
    if (!s || !k60_s2_live_slot(owner) || !k60_stream_mode(load(o + 0x5a4u))) {
#ifdef K60_FORMAT_PROFILES
        if (s) preflight_unlock(s);
#endif
        return r;
    }
    u32 epoch = mode_epoch(s);
#ifdef K60_FORMAT_PROFILES
    if (index < 0 || !(epoch & 1u)) {
        preflight_unlock(s);
        return r;
    }
#else
    if (index < 0 || !(epoch & 1u) || !claim(&s->preflight_lock))
        return r;
#endif
    if (s->diag.q_epoch != epoch || s->diag.channel_epoch != epoch) {
        preflight_unlock(s);
        return r;
    }
    struct hs4k_slot *slot = s->slots + index;
    zero(slot, sizeof(*slot));
    u32 policy = load(o + 0x730u);
    u32 native_error = *(const u8 *)(uintptr_t)(o + 0x1536u);
    u32 auxiliary = *(const u8 *)(uintptr_t)(o + 0x156bu);
    u32 guard = (load(o + 0x14eeu) != 3u ? 2u : 0u) |
                (native_error ? 32u : 0u) |
                (auxiliary ? 64u : 0u) |
                (policy < 1u || policy > 3u ? 16u : 0u);
    u32 c = FX2_C_BASE;
    u32 src = c + (load(c + 0xa68u) ? 0x20u : 0x960u);
#ifdef K60_FORMAT_PROFILES
    u32 want_wh = k60_profile_plan_wh((const void *)(uintptr_t)src);
#else
    u32 want_wh = k60_target_wh();
#endif
    if (s->source != src) guard |= 256u;
    if (!equal(s->mode_plan, (const void *)(uintptr_t)src, 0x124u)) guard |= 512u;
    if (!equal(s->mode_plan + 73, (const void *)(uintptr_t)(o + 0x5acu), K60_SPLIT_REQUEST_SIZE)) guard |= 1024u;
    if (!equal(s->mode_plan + 73, (const void *)(uintptr_t)(src + 0x124u), K60_SPLIT_REQUEST_SIZE)) guard |= 2048u;
    if (!equal(s->mode_geometry, (const void *)(uintptr_t)(c + 0xf14u), 80)) guard |= 4096u;
    if (!equal(s->mode_geometry + 20, (const void *)(uintptr_t)(c + 0xf68u), 128)) guard |= 8192u;
    if (!k60_family_matches(&s->family, (const u8 *)owner + 0x5acu)) guard |= 16384u;
    if (want_wh == 0u || load(FX2_TARGET_UNIT) != 811u) guard |= 32768u;

    if (mode_epoch(s) != epoch) {
        preflight_unlock(s);
        return r;
    }
    if (guard) {
        preflight_unlock(s);
        fail(s, 0x88040000u | guard);
        return r;
    }
#ifdef K60_FORMAT_PROFILES
    slot->format_token = s->format_token;
#endif
    slot->first = epoch;
#ifdef K60_FORMAT_PROFILES
    __atomic_store_n(&slot->ready, 1u, __ATOMIC_RELEASE);
    preflight_unlock(s);
#else
    preflight_unlock(s);
    __atomic_store_n(&slot->ready, 1u, __ATOMIC_RELEASE);
#endif
    return r;
}

u32 k60_terminal_active(u32 o) {
    struct hs4k_state *s = state();
    int index = slot_index(o);
    if (!s || index < 0 || !s->slots[index].ready) return 0;
    struct hs4k_slot *slot = s->slots + index;
    u32 cpsr, error;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    if ((cpsr & 31u) != 31u || ++slot->bound != 1 ||
        !k60_family_matches(&s->family, (const u8 *)(uintptr_t)(o + 0x5acu))) {
        error = 0x80008806u;
    } else {
        u32 parent = load(FX2_PARENT_PTR);
        u32 core = load(o + 0x96cu);
        if (!k60_s2_native_span((void *)(uintptr_t)parent, FX2_SPLIT_SPAN) ||
            load(o + 0x964u) != parent || load(o + 0x968u) != FX2_PARENT_SLOT ||
            !k60_s2_native_span((void *)(uintptr_t)core, 0x398u)) {
            error = 0x80008807u;
        } else if (!*(const u8 *)(uintptr_t)(core + 0x394u)) {
            error = 0x80008808u;
        } else {
            error = k60_split5002_bind(&slot->scope, &s->family.pair,
                                       (void *)(uintptr_t)parent,
                                       (const u8 *)(uintptr_t)(o + 0x5acu));
        }
    }
    if (error) fail(s, error);
    return error;
}

static const struct k60_split5002_family *family(const u8 *r) {
    struct hs4k_state *s = state();
    u32 o = (u32)(uintptr_t)r - 0x5acu;
    int index = slot_index(o);
    return s && index >= 0 && s->slots[index].ready &&
           k60_s2_live_slot((void *)(uintptr_t)o) &&
           k60_stream_mode(load(o + 0x5a4u)) &&
           k60_family_matches(&s->family, r) ? &s->family : 0;
}

static const struct k60_split5002_family *family_from_pay(const u8 *pay) {
    if (!pay || ((uintptr_t)pay & 3u)) return 0;
    return family(pay - 0x24u);
}

static const struct k60_split5002_family *family_from_msg(const u8 *msg) {
    if (!msg || ((uintptr_t)msg & 3u)) return 0;
    return family_from_pay((const u8 *)(uintptr_t)word(msg + 4u));
}

u32 k60_stream_owns(u32 o) {
    return family((const u8 *)(uintptr_t)(o + 0x5acu)) != 0;
}

u32 k60_stream_clear(void *owner) {
    struct hs4k_state *s = state();
    u32 o = (u32)(uintptr_t)owner;
    int i = slot_index(o);
    if (s && i >= 0 && s->slots[i].ready) {
#ifdef K60_FORMAT_PROFILES
        if (!claim(&s->preflight_lock)) return 0x80009201u;
#endif
        if (load(o + 4u)) {
            fail(s, 0x80009201u);
#ifdef K60_FORMAT_PROFILES
            preflight_unlock(s);
#endif
            return 0x80009201u;
        }
        u32 r = ((u32 (*)(void *))FX2_FN_CLEAR_ORIG)(owner);
        zero(s->slots + i, sizeof(s->slots[i]));
#ifdef K60_FORMAT_PROFILES
        if (!any_slot_ready(s) && !(mode_epoch(s) & 1u))
            s->active_token = s->format_plan = s->format_token = 0;
        preflight_unlock(s);
#endif
        return r;
    }
    return ((u32 (*)(void *))FX2_FN_CLEAR_ORIG)(owner);
}

u32 k60_stream_execute(u8 *w) {
    struct hs4k_state *s = state();
    u32 o = word(w), stage = w[39];
    int i = slot_index(o);
    if (!s || i < 0 || !k60_s2_live_slot((void *)(uintptr_t)o) || !k60_stream_mode(load(o + 0x5a4u)))
        return 3;
    struct hs4k_slot *slot = s->slots + i;
    if (!slot->ready) {
        if (!stage) return 4;
        fail(s, 0x80009202u);
        return 3;
    }
    if (!slot->work) {
        if (stage) {
            fail(s, 0x80009202u);
            return 3;
        }
        if (slot->first != mode_epoch(s)) {
            slot->finished = 1;
            return 4;
        }
        slot->work = (u32)(uintptr_t)w;
    } else if (slot->work != (u32)(uintptr_t)w) {
        fail(s, 0x80009203u);
        return 3;
    }
    if (stage > 4 || slot->finished) {
        fail(s, 0x80009204u);
        return 3;
    }
    u32 r = ((u32 (*)(void *))FX2_FN_EXEC_ORIG)(w);
    if (r == 4 || r == 5) slot->finished = 1;
    return r;
}

/* ---------------------------------------------------------------------------
 * 4. SplitEE controller query, cache keys, geometry & SubOut2/FOPD gate
 * --------------------------------------------------------------------------- */
int k60_stream_query(void *ctl, const u8 *msg, u32 mode) {
    const u8 *pay = (msg && !((uintptr_t)msg & 3u)) ? (const u8 *)(uintptr_t)word(msg + 4u) : 0;
    if (!pay || ((uintptr_t)pay & 3u) || !k60_stream_mode(word(pay)))
        return ((int (*)(void *, const void *, u32))FX2_FN_SPLIT_QUERY)(ctl, msg, mode);
    const struct k60_split5002_family *f = family_from_pay(pay);
    u32 c = (u32)(uintptr_t)ctl;
    if (!f || (mode != 14u && mode != 26u) ||
        !k60_s2_native_span(ctl, FX2_SPLIT_SPAN) ||
        load(c) != (mode == 14u ? FX2_VT_MAIN : FX2_VT_CHILD) ||
        load(c + 0x154u) != c + 0x888u)
        return 0;
    if (mode == 14u) {
        u32 child = load(c + 0x310u);
        if (!k60_s2_native_span((void *)(uintptr_t)child, FX2_SPLIT_SPAN) || child == c ||
            load(child) != FX2_VT_CHILD || load(child + 0x154u) != child + 0x888u)
            return 0;
    }
    copy((u8 *)ctl + 0x888u, f->pair.config[mode == 26u], K60_SPLIT_INLINE_SIZE);
    return 1;
}

u32 k60_preview_cache_key(const u8 *pay, void *ctl) {
    const struct k60_split5002_family *f = family_from_pay(pay);
    u32 c = (u32)(uintptr_t)ctl;
    if (f && k60_s2_native_span(ctl, FX2_SPLIT_SPAN) &&
        (load(c) == FX2_VT_MAIN || load(c) == FX2_VT_CHILD) &&
        load(c + 0x154u) == c + 0x888u)
        return (u32)(uintptr_t)f ^ word(pay);
    return word(pay);
}

const void *k60_preview_ipl0_source(const u8 *c, const u8 *pay) {
    const struct k60_split5002_family *f = family_from_pay(pay);
    if (f && k60_s2_native_span(c, K60_SPLIT_INLINE_SIZE)) {
        u32 kind = word(c);
        if (kind == 1u || kind == 2u) {
            for (u32 i = 0; i < 2u; ++i)
                if (equal(c + 4u, f->pair.config[i] + 4u, 0x890u))
                    return f->pair.config[i] + 0x3fcu;
        }
    }
    return 0;
}

u32 k60_stream_prepare_geometry(const u8 *msg, u32 split, u32 f0, u32 f1, u32 extra,
                                uint16_t *out, uint16_t *l, uint16_t *right, u32 *timing) {
    const struct k60_split5002_family *f = family_from_msg(msg);
    if (!f || f0 || f1)
        return ((u32 (*)(const void *, u32, u32, u32, u32, void *, void *, void *, void *))FX2_FN_PREP_GEOM)(
            msg, split, f0, f1, extra, out, l, right, timing);
    const u8 *pay = (const u8 *)(uintptr_t)word(msg + 4u);
    uint16_t local[10];
    if (!out) out = local;
    k60_family_geometry(f, 0x48, out, l, right);
    *timing = ((u32 (*)(u32, u32, u32, u32, u32))FX2_FN_TIMING)(
        out[4] >> 2, word(pay + 0x10u), *(const volatile uint16_t *)FX2_ASPECT_PAIR, extra, 1);
    return 0;
}

u32 k60_preview_nrv_geometry(u32 mode, u32 split, u32 f0, u32 f1, uint16_t *out, const u8 *q) {
    struct hs4k_state *s = state();
    const struct k60_split5002_family *f =
        (s && k60_stream_mode(mode) && any_slot_ready(s) && q && !((uintptr_t)q & 3u) &&
         k60_family_matches(&s->family, q + 0x124u)) ? &s->family : 0;
    if (!f || f0 || f1)
        return ((u32 (*)(u32, u32, u32, u32, void *))FX2_FN_NRV_GEOM)(mode, split, f0, f1, out);
    k60_family_geometry(f, 0x128, out, 0, 0);
    return 0;
}

__attribute__((section(".text.subout2_gate")))
u32 k60_stream_subout2(u32 o) {
    u32 yes = k60_stream_owns(o);
    struct hs4k_state *s = state();
    if (yes && s) {
        u32 parent = load(o + 0x1910u), child = load(o + 0x1914u);
        u32 isolate = parent != 2u || child != 3u;
        if (isolate)
            __atomic_fetch_add(&s->diag.subout2_iso, 1u, __ATOMIC_RELAXED);
        return isolate;
    }
    return yes;
}

/* ---------------------------------------------------------------------------
 * 5. Multi-output YC metadata filter & writers (Pin 0 record + Pin 1/2/3 out)
 * --------------------------------------------------------------------------- */
static int k60_yc_unit_allowed(u32 unit) {
    return unit == 661u || unit == 662u || unit == 729u || unit == 811u ||
           unit == 1086u || unit == 1087u ||
           unit == 1219u || unit == 1220u || unit == 1274u;
}

static u32 k60_yc_required_bytes(u32 pw, u32 ph, u32 comp, u32 bitdepth) {
    u32 aw = (pw + 63u) & ~63u;
    u32 px = aw * ph;
    if (comp == 1u) return px;
    if (comp == 2u) return px + (px >> 2);
    if (comp == 3u) return px + (px >> 1);
    if (comp == 4u) return px << 1;
    return bitdepth ? (px + ((px * 3u) >> 1)) : (px << 1);
}

__attribute__((section(".text.vd_reference")))
static int k60_pin_published(u32 pin) {
    u32 metadata = FX2_PIN_META_BASE + 80u * pin;
    return load(FX2_PIN_PUB_ROW + 4u * pin) == 2u &&
           load(metadata) != 0u &&
           load(metadata + 4u) != 0xffffffffu &&
           *(const volatile u8 *)(uintptr_t)(metadata + 28u) == 1u;
}

__attribute__((section(".text.vd_reference")))
u32 k60_metadata_filter(u32 o, u32 caller, u32 kind, const u32 *args) {
    struct hs4k_state *s = state();
    (void)caller;
    if (!s || kind > 2u ||
        !k60_s2_native_span((void *)(uintptr_t)o, FX2_OWNER_STRIDE) ||
        !k60_stream_mode(load(o + 0x5a4u)) || load(o + 0x14eeu) != 3u ||
        !k60_family_matches(&s->family, (const u8 *)(uintptr_t)(o + 0x5acu)))
        return 0;

#ifdef K60_FORMAT_PROFILES
    int slot_id = slot_index(o);
    if (slot_id < 0 || !__atomic_load_n(&s->slots[slot_id].ready, __ATOMIC_ACQUIRE))
        return 0;
#endif
    u32 sp = (u32)(uintptr_t)args + 56u;
    u32 index = kind == 2u ? 4u : args[0];
    u32 config = kind == 2u ? args[0] : args[2];
    if (kind == 0u) *(u8 *)(uintptr_t)(sp + 47u) = 0;
    if (config != sp + 48u || (kind == 0u && args[3] != sp + 47u))
        return 1;

    u32 desc = load(config + 20u);
    u32 mapped = index < 4u ? load(o + 0x3b0u + 4u * index) : 4u;
    if ((kind != 2u && (index >= 4u || mapped >= 4u || desc != o + 0x1e0u + 128u * mapped)) ||
        (kind == 2u && desc != o + 0x460u))
        return 1;

#ifdef K60_FORMAT_PROFILES
    u32 want_wh = profile_wh(s->slots[slot_id].format_token);
#else
    u32 want_wh = k60_target_wh();
#endif
    if (kind != 2u && index == 0u && !(sp & 7u) &&
        sp >= 0x2000000u && sp <= 0x3800000u - 0x160u) {
        __atomic_fetch_add(&s->diag.main_seen, 1u, __ATOMIC_RELAXED);
        if (mapped == 0u && args[1] == FX2_BUNDLE_BASE &&
            load(desc) != 0xffffffffu && (load(desc + 4u) & 0xffffu) == 1u &&
            load(desc + 8u) == 811u && load(desc + 24u) == 13271040u &&
            (load(desc + 16u) || load(desc + 20u)) && !(load(desc + 16u) & 7u) &&
            load(config + 0x44u) == want_wh && load(config + 0x4cu) == want_wh &&
            load(config + 0x54u) == 2u && load(config + 0x58u) == 1u && load(config + 0x84u)) {
            __atomic_fetch_add(&s->diag.main_eligible, 1u, __ATOMIC_RELAXED);
            return 2;
        }
    }

    if (kind == 1u && index >= 1u && index <= 3u &&
        args[1] == FX2_BUNDLE_BASE && !(sp & 7u) &&
        sp >= 0x2000000u && sp <= 0x3800000u - 0x160u &&
        load(desc) != 0xffffffffu && (load(desc + 4u) & 0xffffu) == 1u &&
        k60_yc_unit_allowed(load(desc + 8u)) &&
        (load(desc + 16u) || load(desc + 20u)) && !(load(desc + 16u) & 7u) &&
        load(config + 0x84u)) {
        u32 comp = load(config + 0x54u);
        u32 bitdepth = load(config + 0x58u);
        u32 pwh = load(config + 0x44u);
        u32 pw = pwh & 0xffffu, ph = pwh >> 16;
        u32 cap = load(desc + 24u);
        if (comp <= 4u && bitdepth <= 1u &&
            pwh == load(config + 0x4cu) &&
            pw > 0u && pw <= 3840u && ph > 0u && ph <= 2560u &&
            cap <= 33554432u &&
            cap >= k60_yc_required_bytes(pw, ph, comp, bitdepth))
            return 2;
    }

    return 1;
}

static u32 native_main_yc_writer(u32 context, u32 *config) {
    const u32 descriptor = config[5];
    if (!load(FX2_PIN_PUB_ROW)) return 0;

    struct hs4k_state *s = state();
    if (s) __atomic_store_n(&s->diag.main_write_rc, 1u, __ATOMIC_RELAXED);

    const u32 msg = config[48];
    if (!k60_s2_native_span((const void *)(uintptr_t)msg, 8u)) return 0;
    const u8 *source = (const u8 *)(uintptr_t)load(msg);
    if (!k60_s2_native_span(source, 254u)) return 0;
    if (s) __atomic_store_n(&s->diag.main_write_rc, 2u, __ATOMIC_RELAXED);

    u32 reference[20];
    zero(reference, sizeof(reference));
    reference[0] = 0xffffffffu;
    if (((u32 (*)(void *, u32, u32, u32))FX2_FN_REF_ALLOC)(reference, descriptor, 1u, 5u))
        return 0;

    u8 transferred = 0;
    u32 result = 0;
    if (reference[0] != 0xffffffffu &&
        reference[1] == load(descriptor + 4u) &&
        reference[2] == load(descriptor + 8u) &&
        equal(reference + 4u, (const void *)(uintptr_t)(descriptor + 16u), 12u)) {
        const u32 auxiliary = config[35];
        config[5] = (u32)(uintptr_t)reference;
        config[35] = 0;
        transferred = 1;
        result = ((u32 (*)(u32, u32, const u32 *, u8 *))FX2_FN_MAIN_YC_WRITER)(0u, context, config, &transferred);
        config[35] = auxiliary;
        config[5] = descriptor;
    }
    if (!transferred)
        ((u32 (*)(void *, u32))FX2_FN_REF_FREE)(reference, 5u);
    if (s) {
        __atomic_store_n(&s->diag.main_write_rc, transferred ? 4u : 3u, __ATOMIC_RELAXED);
        if (transferred)
            __atomic_fetch_add(&s->diag.main_submitted, 1u, __ATOMIC_RELAXED);
    }
    return result;
}

__attribute__((section(".text.vd_reference")))
u32 k60_native_preview_yc_writer(u32 pin, u32 context, u32 *config) {
    if (pin == 0u)
        return native_main_yc_writer(context, config);
    if (pin >= 4u || !load(FX2_PIN_PUB_ROW + 4u * pin))
        return 0;

    struct hs4k_state *s = state();
    if (s) __atomic_fetch_add(&s->diag.preview_pins, 1u, __ATOMIC_RELAXED);

    u8 copy_flag = 0;
    u32 rc = ((u32 (*)(u32, u32, const u32 *, u8 *))FX2_FN_MAIN_YC_WRITER)(pin, context, config, &copy_flag);
    for (u32 earlier = 0u; earlier < pin; ++earlier) {
        if (k60_pin_published(earlier))
            return rc;
    }
    if (k60_pin_published(pin))
        k60_preview_master_timing(config);
    return rc;
}

#ifdef K60_FORMAT_PROFILES
static int k60_is_og_32_wh(u32 w, u32 h) {
    return (w == 3456u && h == 2304u) ||
           (w == 1728u && h == 1152u) ||
           (w == 1152u && h == 768u);
}

static int k60_ssyc_is_35k_og(u32 h, const u32 *d) {
    if (!h || (h & 3u) || !d || ((u32)(uintptr_t)d & 3u)) return 0;
    if (d[7] != 0u) return 0;
    u32 n = d[6] ? d[6] : 0x1000u;
    if (n < 0x20u || load(h) != 0x43595353u) return 0; /* "SSYC" */
    u32 count = load(h + 0x0cu);
    if (count < 1u || count > 64u) return 0;
    u32 e = load(h + 0x10u);
    for (u32 i = 0; i < count; ++i) {
        if ((e & 3u) || e > n - 0x18u) return 0;
        u32 ep = h + e;
        if (load(ep) != 0x59525445u) return 0; /* "ETRY" */
        if (load(ep + 4u) == 0u) {
            u32 plen = load(ep + 8u), poff = load(ep + 0x0cu);
            if (plen < 0x48u || poff > n || plen > n - poff) return 0;
            u32 vw = *(const volatile uint16_t *)(uintptr_t)(h + poff + 0x36u);
            u32 vh = *(const volatile uint16_t *)(uintptr_t)(h + poff + 0x38u);
            return k60_is_og_32_wh(vw, vh);
        }
        e = load(ep + 0x14u);
    }
    return 0;
}

static volatile u8 *fx2_panel_byte(void) {
    u32 p = load(FX2_PANEL_PTR);
    return p ? (volatile u8 *)(uintptr_t)p : 0;
}

/* Pure-CP LCD 3:2 / 16:9 auto-aspect hook at 0x72A362 (post BL 0x72AA58). */
void k60_lcd_aspect_update(u32 h, const u32 *d, const u32 *vdf_ctx) {
    struct hs4k_state *s = state();
    u32 bb = load(FX2_BB_STATE);
    u8 *state_obj = (vdf_ctx && !((u32)(uintptr_t)vdf_ctx & 3u))
                    ? (u8 *)(uintptr_t)vdf_ctx[2] : 0;
    int already_32_img = state_obj && !((u32)(uintptr_t)state_obj & 3u) &&
                         load((u32)(uintptr_t)state_obj + 0xb4u) == 1u;
    int want_32 = 0;
    if (bb == 1u || bb == 2u) {
        want_32 = s && (mode_epoch(s) & 1u) && (s->format_token & 7u) == 3u;
    } else if (bb == 3u || bb == 4u) {
        want_32 = !already_32_img && k60_ssyc_is_35k_og(h, d);
    }

    volatile u8 *panel = fx2_panel_byte();
    if (!panel) return;

    if (want_32) {
        if (!s) {
            s = initialize();
            if (!s) return;
        }
        int took_over = !s->lcd_owned;
        if (took_over) {
            u8 cur = *panel;
            s->lcd_prev_panel = (cur == 1u || cur == 3u) ? cur : 3u;
            s->lcd_owned = 1u;
        }
        if (*panel != 1u || took_over) {
            *panel = 1u;
            if (state_obj) state_obj[0xf9u] = 1u;
        }
    } else if (s && s->lcd_owned) {
        u8 restore = (s->lcd_prev_panel == 1u || s->lcd_prev_panel == 3u)
                     ? (u8)s->lcd_prev_panel : 3u;
        *panel = restore;
        s->lcd_owned = 0u;
        if (state_obj) state_obj[0xf9u] = 1u;
    }
}

/* 0x524BFE (BL cp_AreModePlansEquivalentForReuse): force rebuild across profiles. */
u32 k60_mode_plans_equivalent_impl(const u8 *active, const u8 *working) {
    u32 eq = ((u32 (*)(const u8 *, const u8 *))FX2_FN_MPE_ORIG)(active, working);
    if (eq && k60_stream_mode(word(active)) && word(working) == word(active)) {
        struct hs4k_state *s = state();
        if (s && s->format_token && (s->format_token & 7u) != (s->active_token & 7u))
            return 0u;
    }
    return eq;
}

/* 0x1FB2E2 (BL sub_721DC2): pure-CP LCD 3:2 / 16:9 refresh for LV & PB. */
u32 k60_pb_lcd_aspect_impl(u32 dev, uint16_t *v18, u32 r2, u32 r3, void *vdf_ctx) {
    u32 rc = ((u32 (*)(u32, uint16_t *, u32, u32, void *))FX2_FN_PB_LCD_ORIG)(dev, v18, r2, r3, vdf_ctx);
    if (dev != 1u || !v18 || !vdf_ctx || ((u32)(uintptr_t)vdf_ctx & 3u)) return rc;
    u32 bb = load(FX2_BB_STATE);
    int is_lv = (bb == 1u || bb == 2u);
    int is_pb = (bb == 3u || bb == 4u);
    if (!is_lv && !is_pb) return rc;

    struct hs4k_state *s = state();
    u8 *state_obj = (u8 *)(uintptr_t)load((u32)(uintptr_t)vdf_ctx + 8u);
    int valid_so = state_obj && !((u32)(uintptr_t)state_obj & 3u);
    u32 img_asp = valid_so ? load((u32)(uintptr_t)state_obj + 0xb4u) : 0u;

    int want_32 = 0;
    if (is_lv) {
        want_32 = s && (mode_epoch(s) & 1u) && (s->format_token & 7u) == 3u;
    } else {
        int is_35k_og = k60_is_og_32_wh(v18[4], v18[5]) ||
                        k60_is_og_32_wh(v18[8], v18[9]);
        want_32 = is_35k_og && img_asp != 1u;
    }

    volatile u8 *panel = fx2_panel_byte();
    if (!panel) return rc;

    if (want_32) {
        if (!s) {
            s = initialize();
            if (!s) return rc;
        }
        if (!s->lcd_owned) {
            u8 cur = *panel;
            s->lcd_prev_panel = (cur == 1u || cur == 3u) ? cur : 3u;
            s->lcd_owned = 1u;
        }
        if (*panel != 1u) {
            *panel = 1u;
            if (valid_so) state_obj[0xf9u] = 1u;
        }
    } else if (s && s->lcd_owned) {
        u8 restore = (s->lcd_prev_panel == 1u || s->lcd_prev_panel == 3u)
                     ? (u8)s->lcd_prev_panel : 3u;
        *panel = restore;
        s->lcd_owned = 0u;
        if (valid_so) state_obj[0xf9u] = 1u;
    }
    return rc;
}

static int k60_is_35k_og_active(void) {
    struct hs4k_state *s = state();
    return s && (mode_epoch(s) & 1u) && (s->format_token & 7u) == 3u;
}

struct tracking_viewport {
    int32_t top, bottom, left, right;
    uint16_t width, height;
};

/* 0x129930 (BL 0x69F12A): select 3:2 row for LCD viewport during 3.5K OG only. */
u32 k60_tracking_lcd_aspect_impl(u32 accessor, const struct tracking_viewport *view, u32 group) {
    u32 aspect = ((u32 (*)(u32))FX2_FN_TRK_ASPECT)(accessor);
    const volatile uint16_t *outputs = (const volatile uint16_t *)(uintptr_t)(accessor - 1240u + 30u);
    if (aspect == 4u && group == 1u && (*outputs & 1u) &&
        view->width == 720u && view->height == 480u &&
        view->left == 0 && view->right == 720 && view->top == 0 && view->bottom == 480 &&
        k60_is_35k_og_active())
        return 3u;
    return aspect;
}

/* FX2 Movie FF Table 2 e[3] (id48=0, 65 cols, dx=25) expanded vertically from
 * 27 rows @ y0=7 to 31 rows @ y0=1 during 3.5K OG. */
static const u32 k60_zpd_t2_e3_og[19] = {
    0u, 5u, 2u, 98u, 49u, (31u << 16) | 65u,
    80u, 1u, 25u, 3u,
    0u, 0u, 0u, 0u, 73u, 2376u, 16777811u, 65609u, 0u,
};
static const u32 k60_zpd_t2_a0_og[9] = {
    7360u, 4294u, 149120u, 100980u, (31u << 16) | 65u, 2015u, 2330u, 3366u, 0u,
};

u32 k60_zpd_hw_table_impl(u32 dst, u32 cap, const u32 *p_tidx) {
    if (cap < 0x900u) return 0u;
    u32 tidx = *p_tidx;
    u32 src = (tidx == 5u) ? 0x00f3f058u :
              (tidx == 4u) ? 0x00f3e758u :
              (tidx == 3u) ? 0x00f3de58u :
              (tidx == 2u) ? 0x00f3d558u :
              (tidx == 1u) ? 0x00f3c358u : 0x00f3cc58u;
    ((void *(*)(u32, u32, u32))FX2_MEMCPY_FN)(dst, src, 0x900u);
    if (tidx == 2u && k60_is_35k_og_active()) {
        *(volatile uint16_t *)(uintptr_t)(dst + 0xd6u) = 31u;     /* rows: 27 -> 31 */
        *(volatile uint16_t *)(uintptr_t)(dst + 0xd8u) = 0x0100u; /* y_start: 7<<8 -> 1<<8 */
    }
    return 1u;
}

u32 k60_zpd_grid_desc_impl(u32 tidx, u32 entry) {
    if (tidx == 2u && entry == 3u && k60_is_35k_og_active())
        return (u32)(uintptr_t)k60_zpd_t2_e3_og;
    return 0u;
}

u32 k60_zpd_area_desc_impl(u32 tidx, u32 id48) {
    if (tidx == 2u && id48 == 0u && k60_is_35k_og_active())
        return (u32)(uintptr_t)k60_zpd_t2_a0_og;
    return 0u;
}

/* 0x50EAD2 / 0x510794 (R9=o) & 0xBCA278 (R5=o): override *(o + 0x544) 0 -> 2 in 3.5K OG. */
u32 k60_idt_aspect_impl(u32 o) {
    u32 asp = load(o + 0x544u);
    if (asp == 0u) {
        struct hs4k_state *s = state();
        if (s) {
            int idx = slot_index(o);
            if (idx >= 0 && s->slots[idx].ready)
                return (s->slots[idx].format_token & 7u) == 3u ? 2u : asp;
            if ((mode_epoch(s) & 1u) && (s->format_token & 7u) == 3u &&
                load(o + 0x5a4u) == 0x5002u)
                return 2u;
        }
    }
    return asp;
}

u32 k60_afwin_aspect_impl(u32 o) {
    return k60_idt_aspect_impl(o);
}

/* 0xA21A7A: override *(load(0x14c2a30 + 0x40) + 0x710) from 0 -> 2 during 3.5K OG. */
u32 k60_af_aspect_impl(void) {
    u32 base = load(FX2_AF_BASE_PTR + 0x40u);
    u32 asp = base ? load(base + 0x710u) : 0u;
    if (asp >= 5u) asp = 0u;
    if (asp == 0u && k60_is_35k_og_active())
        return 2u;
    return asp;
}
#endif

#ifdef K58_FRONTEND
__attribute__((section(".text.rc_prepare")))
const void *k58_zaf_sgc_table_ptr(void) {
    struct hs4k_state *s = state();
    if (!s || s->k58_error || !__atomic_load_n(&s->k58_catalog.zaf_sgc_valid, __ATOMIC_ACQUIRE))
        return 0;
    return s->k58_catalog.zaf_sgc_table;
}
#endif
