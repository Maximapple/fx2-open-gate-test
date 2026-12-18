/*
 * SplitEE 5002 dual-EE pair builder, controller binder, 4352x2904 intermediate
 * family recipe, and 3840x2160 UHD RC geometry projection for ILME-FX2 1.01.
 */
#include "hs4k_splitee.h"
#include <stddef.h>

typedef uint32_t u32;
typedef uint8_t  u8;
#ifndef K60_INTERMEDIATE_WIDTH
#define K60_INTERMEDIATE_WIDTH 4352u
#endif
#ifndef K60_INTERMEDIATE_HEIGHT
#define K60_INTERMEDIATE_HEIGHT 2904u
#endif
_Static_assert((K60_INTERMEDIATE_WIDTH == 4352u && K60_INTERMEDIATE_HEIGHT == 2904u) ||
               (K60_INTERMEDIATE_WIDTH == 4032u && K60_INTERMEDIATE_HEIGHT == 2688u) ||
               (K60_INTERMEDIATE_WIDTH == 3840u && K60_INTERMEDIATE_HEIGHT == 2560u),
               "unsupported intermediate canvas");
typedef u32 (*builder_fn)(void *, const void *, const void *, u32, u32,
                          const void *, const void *, const void *,
                          const void *, const void *, void *);

_Static_assert(sizeof(void *) == 4, "CP32 ABI");
_Static_assert(sizeof(struct k60_split5002_inputs) == 612, "inputs ABI");
_Static_assert(sizeof(struct k60_split5002_pair) == 6372, "pair ABI");
_Static_assert(sizeof(struct k60_split5002_scope) == 20, "scope ABI");

static u32 word(const void *p) { return *(volatile const u32 *)p; }
static unsigned half(const void *p) { return *(const volatile uint16_t *)p; }
static u32 at(u32 a) { return *(volatile const u32 *)(uintptr_t)a; }

static int span_any(const void *p, u32 n) {
    uintptr_t a = (uintptr_t)p;
    return a && !(a & 3u) && a <= UINT32_MAX - n;
}
static int separate(const void *a, u32 na, const void *b, u32 nb) {
    return (uintptr_t)a + na <= (uintptr_t)b || (uintptr_t)b + nb <= (uintptr_t)a;
}
static int equal(const u8 *a, const u8 *b, u32 n) {
    for (u32 i = 0; i < n; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}
static void copy(u8 *a, const u8 *b, u32 n) {
    for (u32 i = 0; i < n; ++i) a[i] = b[i];
}
static void zero(u8 *a, u32 n) {
    for (u32 i = 0; i < n; ++i) a[i] = 0;
}
static int request5002(const u8 *r) {
    return k60_stream_mode(word(r + 0x24u)) && !r[0xa8u] && !r[0xacu] && !r[0xadu];
}
static int positive_float(const u8 *p) {
    u32 n = word(p);
    return !(n & 0x80000000u) && (n & 0x7fffffffu) && (n & 0x7f800000u) != 0x7f800000u;
}

uint32_t k60_split5002_build(struct k60_split5002_pair *p,
                             const struct k60_split5002_inputs *in) {
    if (!k60_s2_private_span(p, sizeof(*p)))
        return K60_SPLIT_INVALID;
    p->ready = 0;
    if (!k60_s2_private_span(in, sizeof(*in)) ||
        !separate(p, sizeof(*p), in, sizeof(*in)) ||
        !request5002(in->request))
        return K60_SPLIT_INVALID;
    if (!equal(in->source80, in->request + 0x4cu, 38u) ||
        !equal(in->signal80, in->request + 0x72u, 38u) ||
        in->source80[41] != 1u ||
        word(in->signal80 + 68u) != 2u || word(in->signal80 + 72u) ||
        half(in->signal80 + 80u) != 1u || half(in->signal80 + 90u) != 1u ||
        word(in->signal80 + 82u) || word(in->signal80 + 86u) ||
        !half(in->source80 + 52u) ||
        !positive_float(in->source80 + 56u) || !positive_float(in->source80 + 60u) ||
        !half(in->parameters12 + 8u) || !half(in->parameters12 + 10u) ||
        !in->target[0] || !in->target[1])
        return K60_SPLIT_INVALID;

    static const u32 aux[2] = { 1u, 0u };
    zero(&p->config[0][0], 2u * K60_SPLIT_CONFIG_SIZE);
    u32 rc = ((builder_fn)(uintptr_t)0x007d487fu)(
        p->config[0], in->source80, in->signal80, 0u, 0u,
        in->control36, in->parameters12, aux,
        in->coefficients20, in->target, p->config[1]);
    if (rc)
        return rc;
    if (word(p->config[0]) != 1u || word(p->config[1]) != 1u)
        return K60_SPLIT_INVALID;
    static const u32 main_desc[2] = { 0x00e01ca8u, 0x00e02860u };
    for (u32 i = 0; i < 2u; ++i) {
        if (!word(p->config[i] + 0xcu + 45u * 4u) ||
            word(p->config[i] + 0xcu + 130u * 4u) == UINT32_MAX)
            return K60_SPLIT_INVALID;
        /* Populate stock 0x0880 cam14/cam26 descriptor pointers (+0x250 = 0x00df9ba8 control36)
         * so dynamic Layer 2 rect reconfig (breathing/zoom/Active SS) never derefs NULL. */
        copy(p->config[i] + 4u, (const u8 *)&main_desc[i], 4u);
    }
    copy(p->request, in->request, K60_SPLIT_REQUEST_SIZE);
    __asm__ volatile("dmb ish" ::: "memory");
    p->ready = K60_SPLIT_PAIR_READY;
    return 0;
}

uint32_t k60_split5002_bind(struct k60_split5002_scope *s,
                            const struct k60_split5002_pair *p,
                            void *parent, const u8 *request) {
    if (!k60_s2_private_span(s, sizeof(*s)) ||
        !k60_s2_private_span(p, sizeof(*p)) ||
        !k60_s2_native_span(parent, 0x13b4u) ||
        !k60_s2_native_span(request, K60_SPLIT_REQUEST_SIZE) ||
        !separate(s, sizeof(*s), p, sizeof(*p)) ||
        !separate(s, sizeof(*s), parent, 0x13b4u) ||
        !separate(p, sizeof(*p), parent, 0x13b4u) ||
        !separate(request, K60_SPLIT_REQUEST_SIZE, s, sizeof(*s)) ||
        !separate(request, K60_SPLIT_REQUEST_SIZE, p, sizeof(*p)) ||
        !separate(request, K60_SPLIT_REQUEST_SIZE, parent, 0x13b4u))
        return K60_SPLIT_INVALID;
    for (u32 i = 0; i < sizeof(*s) / 4u; ++i)
        if (word((const u8 *)s + 4u * i))
            return K60_SPLIT_INVALID;
    if (p->ready != K60_SPLIT_PAIR_READY || !request5002(request))
        return K60_SPLIT_INVALID;
    __asm__ volatile("dmb ish" ::: "memory");
    if (!equal(request, p->request, K60_SPLIT_REQUEST_SIZE) ||
        word(parent) != 0x00df61c4u || word(p->config[0]) != 1u ||
        word(p->config[1]) != 1u)
        return K60_SPLIT_INVALID;

    void *child = (void *)(uintptr_t)word((const u8 *)parent + 0x3d0u);
    if (!k60_s2_native_span(child, 0x13b4u) ||
        !separate(parent, 0x13b4u, child, 0x13b4u) ||
        !separate(s, sizeof(*s), child, 0x13b4u) ||
        !separate(p, sizeof(*p), child, 0x13b4u) ||
        !separate(request, K60_SPLIT_REQUEST_SIZE, child, 0x13b4u) ||
        word(child) != 0x00df6284u ||
        word((const u8 *)parent + 0x15cu) != (u32)(uintptr_t)parent + 0x890u ||
        word((const u8 *)child + 0x15cu) != (u32)(uintptr_t)child + 0x890u)
        return K60_SPLIT_INVALID;

    s->controller[0] = parent;
    s->controller[1] = child;
    s->configuration[0] = (u8 *)parent + 0x890u;
    s->configuration[1] = (u8 *)child + 0x890u;
    __asm__ volatile("dmb ish" ::: "memory");
    s->pair = p;
    return 0;
}

uint32_t k60_family_build(struct k60_split5002_family *f, const u8 *r) {
    typedef void (*defaults)(u32, u32, void *, void *, void *, void *);
    struct k60_split5002_inputs *in = &f->input;
    if (__atomic_load_n(&f->publication, __ATOMIC_ACQUIRE) != 1u)
        return K60_SPLIT_INVALID;
    copy(in->request, r, K60_SPLIT_REQUEST_SIZE);
    copy(in->source80, r + 0x4cu, 38u);
    *(uint16_t *)(in->source80 + 52u) = *(const uint16_t *)(r + 0x34u);
    *(u32 *)(in->source80 + 56u) = 0x42900000u;
    *(u32 *)(in->source80 + 60u) = 0x43c60000u;
    in->source80[41] = 1u;
    copy(in->signal80, r + 0x72u, 38u);
    *(u32 *)(in->signal80 + 68u) = 2u;
    *(uint16_t *)(in->signal80 + 80u) = 1u;
    *(uint16_t *)(in->signal80 + 90u) = 1u;
    u32 aux[2] = { 0u, 0u };
    ((defaults)0x007e12a3u)(0x13u, 0u, in->control36, in->parameters12, aux, in->coefficients20);
    copy(in->control36, (const void *)0x00df9ba8u, 36u); /* 880 cam14 descriptor+250 */
    f->aspect[0] = at(0x0164b914u);
    f->aspect[1] = at(0x0164b918u);
    in->target[0] = K60_INTERMEDIATE_WIDTH;
    in->target[1] = K60_INTERMEDIATE_HEIGHT;
#ifdef K58_FRONTEND
    if (word(r + 0x24u) == 0x882u) {
        /* One immutable 4K intermediate for both final encoder profiles. HD
         * uses the existing RC downsampler after the 5.76K -> 4K EE stage. */
        if (half(r + 0x54u) != 5760u || half(r + 0x66u) != 3240u ||
            word(r + 0x28u) < 300u || word(r + 0x28u) > 2000u ||
            word(r + 0x2cu) < 2000u || word(r + 0x2cu) > 12000u)
            return K60_SPLIT_INVALID;
        in->target[0] = 3840u;
        in->target[1] = 2160u;
    }
#endif

    u32 rc = k60_split5002_build(&f->pair, in);
    if (!rc && (f->aspect[0] != at(0x0164b914u) || f->aspect[1] != at(0x0164b918u)))
        rc = K60_SPLIT_INVALID;
    for (u32 side = 0; !rc && side < 2u; ++side) {
        const u8 *p = f->pair.config[side];
#ifdef K58_FRONTEND
        if (word(r + 0x24u) == 0x882u) {
            const uint16_t *g = (const uint16_t *)(p + 0xa24u);
            if (g[0] != side * 1920u || g[1] || g[2] != 1920u || g[3] != 2160u)
                rc = K60_SPLIT_INVALID;
            continue;
        }
#endif
        if (!equal(p + 12u, (const void *)0x00e01cb4u, 68u) ||
            !equal(p + 80u, (const void *)0x00e01cf8u, 28u) ||
            !equal(p + 108u, (const void *)0x00e01d14u, 28u) ||
            *(const u32 *)(p + 0xcu + 45u * 4u) != UINT32_MAX ||
            *(const u32 *)(p + 0xcu + 130u * 4u) != 0x7ffffffeu)
            rc = K60_SPLIT_INVALID;
    }
    if (rc) {
        f->pair.ready = 0;
        return rc;
    }
    __atomic_store_n(&f->publication, K60_FAMILY_READY, __ATOMIC_RELEASE);
    return 0;
}

int k60_family_matches(const struct k60_split5002_family *f, const u8 *r) {
    return f &&
           __atomic_load_n(&f->publication, __ATOMIC_ACQUIRE) == K60_FAMILY_READY &&
           equal(f->pair.request, r, K60_SPLIT_REQUEST_SIZE);
}

void k60_family_geometry(const struct k60_split5002_family *f, u32 offset,
                         uint16_t *out, uint16_t *left, uint16_t *right) {
    typedef void (*project)(void *, const void *);
    typedef void (*merge)(void *, const void *, const void *, u32);
    uint16_t l[10], r[10];
    const u8 *a = f->pair.config[0] + 0x894u + offset;
    const u8 *b = f->pair.config[1] + 0x894u + offset;
    project p = (project)(offset == 0x128u ? 0x007cd1d3u : 0x007ccfe9u);
    p(l, a);
    p(r, b);
    if (left) copy((u8 *)left, (const u8 *)l, 20u);
    if (right) copy((u8 *)right, (const u8 *)r, 20u);
    ((merge)0x007ccecfu)(out, l, r, *(const uint16_t *)b);
}

int k60_split5002_same_recipe(const u8 *a, const u8 *b) {
    if (!span_any(a, K60_SPLIT_REQUEST_SIZE) || !span_any(b, K60_SPLIT_REQUEST_SIZE))
        return 0;
    return equal(a, b, K60_SPLIT_REQUEST_SIZE);
}

static void projected(const u8 *a, const u8 *b, u32 off, uintptr_t leaf, uint16_t *out) {
    typedef void (*project)(void *, const void *);
    typedef void (*merge)(void *, const void *, const void *, u32);
    uint16_t l[10], r[10];
    ((project)leaf)(l, a + off);
    ((project)leaf)(r, b + off);
    ((merge)0x007ccecfu)(out, l, r, *(const uint16_t *)(b + off));
}

static u32 rc_geometry_reuse(const struct k60_split5002_pair *p, const u8 *request,
                             const u8 *source, u8 *q) {
    if (!span_any(p, sizeof(*p)) || !span_any(source, 848u) || !span_any(q, 84u) ||
        !separate(p, sizeof(*p), source, 848u) ||
        !separate(p, sizeof(*p), q, 84u) ||
        !separate(source, 848u, q, 84u))
        return K60_SPLIT_INVALID;
    if (p->ready != K60_SPLIT_PAIR_READY || !k60_stream_mode(word(source)) ||
        source[9] || source[10] || word(source + 0x18u) || word(source + 0x1cu) ||
        word(source + 0x20u) || word(source + 0x148u) != word(source) ||
        !span_any(request, K60_SPLIT_REQUEST_SIZE) ||
        !equal(request, source + 0x124u, K60_SPLIT_REQUEST_SIZE) ||
        !k60_split5002_same_recipe(p->request, request) ||
        word(p->config[0]) != 1u || word(p->config[1]) != 1u)
        return K60_SPLIT_INVALID;

    const u8 *a = p->config[0] + 0x894u, *b = p->config[1] + 0x894u;
    uint16_t values[22];
    projected(a, b, 0xa8u, 0x007ccfe9u, values);
    projected(a, b, 0x128u, 0x007cd1d3u, values + 10);
    values[20] = *(const uint16_t *)(b + 0x190u) + *(const uint16_t *)(b + 0x1a4u)
               - *(const uint16_t *)(a + 0x1a0u);
    values[21] = *(const uint16_t *)(b + 0x1a6u);
    if (!values[20] || !values[21])
        return K60_SPLIT_INVALID;
    copy(q + 0x14u, (const u8 *)values, sizeof(values));
    return 0;
}

uint32_t k60_split5002_prepare_rc_reuse(const struct k60_split5002_pair *p,
                                        const u8 *request, const u8 *source,
                                        const void *bundle, u8 *q) {
    typedef u32 (*native_q)(const void *, void *);
    if (!span_any(request, K60_SPLIT_REQUEST_SIZE) || !span_any(q, 84u) ||
        !separate(request, K60_SPLIT_REQUEST_SIZE, q, 84u) ||
        !span_any(bundle, 0x60u) || !span_any(source, 848u) || !span_any(p, sizeof(*p)) ||
        !separate(bundle, 0x60u, q, 84u) || !separate(source, 848u, q, 84u) ||
        !separate(p, sizeof(*p), q, 84u))
        return K60_SPLIT_INVALID;

    const u8 *context = (const u8 *)(uintptr_t)word((const u8 *)bundle + 12u);
    if (!span_any(context, 0x1018u))
        return K60_SPLIT_INVALID;
    const u8 *selected = context + (word(context + 0xa68u)
        ? (*(const u8 *)(context + 0x9ecu) ? 0x960u : 0x20u) : 0x960u);
    if (source != selected)
        return K60_SPLIT_INVALID;

    u8 geometry_q[84] __attribute__((aligned(4)));
    u32 rc = rc_geometry_reuse(p, request, source, geometry_q);
    if (rc)
        return rc;

    u8 next[84] __attribute__((aligned(4)));
    copy(next, q, sizeof(next));
    rc = ((native_q)0x0051fbc1u)(bundle, next);
    if (rc)
        return rc;
    copy(next + 0x14u, geometry_q + 0x14u, 44u);

    const uint16_t *target = (const uint16_t *)(next + 64u);
    const uint16_t *combined = (const uint16_t *)(next + 60u);
#ifdef K60_FORMAT_PROFILES
    u32 want_wh = k60_profile_plan_wh(source);
    if (next[0] != 1u || !want_wh || word(next + 64u) != want_wh ||
#else
    if (next[0] != 1u || !((target[0] == 3840u &&
        (target[1] == 2160u || target[1] == 2560u))
#ifdef K60_ENABLE_35K
        || (target[0] == 3456u && target[1] == 2304u)
#endif
        ) ||
#endif
        combined[0] < target[0] || combined[1] < target[1])
        return K60_SPLIT_INVALID;
    copy(q, next, sizeof(next));
    return 0;
}
