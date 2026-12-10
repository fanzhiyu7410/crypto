#include "common/cpu.h"

static uint32_t g_features;
static int g_features_ready;
static int g_override_enabled;
static uint32_t g_override_features;

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)

#if defined(_MSC_VER)
#include <intrin.h>

static void cl_cpuid(uint32_t leaf, uint32_t sub,
                     uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    int regs[4];

    __cpuidex(regs, (int)leaf, (int)sub);
    *a = (uint32_t)regs[0];
    *b = (uint32_t)regs[1];
    *c = (uint32_t)regs[2];
    *d = (uint32_t)regs[3];
}
#else
#include <cpuid.h>

static void cl_cpuid(uint32_t leaf, uint32_t sub,
                     uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    __cpuid_count((unsigned)leaf, (unsigned)sub, *a, *b, *c, *d);
}
#endif

static uint32_t detect_x86(void)
{
    uint32_t a, b, c, d;
    uint32_t feats = 0;

    cl_cpuid(0, 0, &a, &b, &c, &d);
    if (a >= 1) {
        cl_cpuid(1, 0, &a, &b, &c, &d);
        if (c & (1u << 25)) /* AES-NI */
            feats |= CL_CPU_AESNI;
        if (c & (1u << 1)) /* PCLMULQDQ */
            feats |= CL_CPU_PCLMUL;
    }
    cl_cpuid(0, 0, &a, &b, &c, &d);
    if (a >= 7) {
        cl_cpuid(7, 0, &a, &b, &c, &d);
        if (b & (1u << 29)) /* SHA */
            feats |= CL_CPU_SHANI;
    }
    return feats;
}

#else

static uint32_t detect_x86(void)
{
    return 0;
}

#endif

uint32_t cl_cpu_features_native(void)
{
    if (!g_features_ready) {
        g_features = detect_x86();
        g_features_ready = 1;
    }
    return g_features;
}

void cl_cpu_features_override(int enabled, uint32_t features)
{
    g_override_enabled = enabled ? 1 : 0;
    g_override_features = features;
}

uint32_t cl_cpu_features(void)
{
    if (g_override_enabled)
        return g_override_features;
    return cl_cpu_features_native();
}
