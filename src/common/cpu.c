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

static uint32_t cl_xgetbv0(void)
{
    return (uint32_t)_xgetbv(0);
}
#else
#include <cpuid.h>

static void cl_cpuid(uint32_t leaf, uint32_t sub,
                     uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    __cpuid_count((unsigned)leaf, (unsigned)sub, *a, *b, *c, *d);
}

static uint32_t cl_xgetbv0(void)
{
    uint32_t eax, edx;
    __asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return eax;
}
#endif

static uint32_t detect_x86(void)
{
    uint32_t a, b, c, d;
    uint32_t feats = 0;
    int osxsave = 0;

    cl_cpuid(0, 0, &a, &b, &c, &d);
    if (a >= 1) {
        cl_cpuid(1, 0, &a, &b, &c, &d);
        if (c & (1u << 25)) /* AES-NI */
            feats |= CL_CPU_AESNI;
        if (c & (1u << 1)) /* PCLMULQDQ */
            feats |= CL_CPU_PCLMUL;
        if (c & (1u << 9)) /* SSSE3 */
            feats |= CL_CPU_SSSE3;
        if (c & (1u << 27)) /* OSXSAVE */
            osxsave = 1;
    }
    cl_cpuid(0, 0, &a, &b, &c, &d);
    if (a >= 7) {
        cl_cpuid(7, 0, &a, &b, &c, &d);
        if (b & (1u << 29)) /* SHA */
            feats |= CL_CPU_SHANI;
        if (b & (1u << 8)) /* BMI2 */
            feats |= CL_CPU_BMI2;
        if (b & (1u << 19)) /* ADX */
            feats |= CL_CPU_ADX;
        if (c & (1u << 8)) /* GFNI，不要求 AVX512 */
            feats |= CL_CPU_GFNI;
        /* AVX2 needs CPU bit + OS enabled XMM/YMM via XCR0 */
        if ((b & (1u << 5)) && osxsave && ((cl_xgetbv0() & 0x6u) == 0x6u))
            feats |= CL_CPU_AVX2;
        /* AVX512F + Opmask/ZMM in XCR0 (0xE6) */
        if ((b & (1u << 16)) && osxsave &&
            ((cl_xgetbv0() & 0xe6u) == 0xe6u)) {
            feats |= CL_CPU_AVX512;
            if (c & (1u << 9)) /* VAES */
                feats |= CL_CPU_VAES;
            if (c & (1u << 10)) /* VPCLMULQDQ */
                feats |= CL_CPU_VPCLMUL;
            if (b & (1u << 21)) /* AVX512_IFMA */
                feats |= CL_CPU_AVX512IFMA;
            if (b & (1u << 30)) /* AVX512BW */
                feats |= CL_CPU_AVX512BW;
        }
    }
    return feats;
}

#else

static uint32_t detect_x86(void)
{
    return 0;
}

#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/auxv.h>
#ifndef HWCAP_AES
#define HWCAP_AES (1 << 3)
#endif
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1 << 4)
#endif
#ifndef HWCAP_SHA1
#define HWCAP_SHA1 (1 << 5)
#endif
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1 << 6)
#endif
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1 << 7)
#endif
#ifndef HWCAP_ASIMD
#define HWCAP_ASIMD (1 << 1)
#endif
#endif

static uint32_t detect_arm(void)
{
    uint32_t feats = 0;
#if defined(__linux__) || defined(__ANDROID__)
    unsigned long hwcap = getauxval(AT_HWCAP);

    if (hwcap & HWCAP_ASIMD)
        feats |= CL_CPU_ARM_ASIMD;
    if (hwcap & HWCAP_AES)
        feats |= CL_CPU_ARM_AES;
    if (hwcap & HWCAP_PMULL)
        feats |= CL_CPU_ARM_PMULL;
    if (hwcap & HWCAP_SHA1)
        feats |= CL_CPU_ARM_SHA1;
    if (hwcap & HWCAP_SHA2)
        feats |= CL_CPU_ARM_SHA2;
    if (hwcap & HWCAP_CRC32)
        feats |= CL_CPU_ARM_CRC32;
#endif
    return feats;
}
#else
static uint32_t detect_arm(void)
{
    return 0;
}
#endif

uint32_t cl_cpu_features_native(void)
{
    if (!g_features_ready) {
        g_features = detect_x86() | detect_arm();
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

int cl_cpu_soft_forced(void)
{
    return g_override_enabled && g_override_features == 0u;
}
