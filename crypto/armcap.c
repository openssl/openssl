/*
 * Copyright 2011-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <crypto/aarch64_dit.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#else
#include <setjmp.h>
#include <signal.h>
#endif
#include "internal/cryptlib.h"
#ifdef _WIN32
#include "internal/e_os.h"
#else
#include <unistd.h>
#endif
#include "arch/arm_arch.h"
#ifdef __aarch64__
#include <stdint.h>
#endif

unsigned int OPENSSL_armcap_P = 0;
unsigned int OPENSSL_arm_midr = 0;
unsigned int OPENSSL_armv8_rsa_neonized = 0;

#ifdef __aarch64__
uint64_t _armv8_sve_get_vl_bytes(void);
#endif

#ifdef _WIN32
void OPENSSL_cpuid_setup(void)
{
    OPENSSL_armcap_P |= ARMV7_NEON;
    OPENSSL_armv8_rsa_neonized = 1;
    if (IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)) {
        /* These are all covered by one call in Windows */
        OPENSSL_armcap_P |= ARMV8_AES;
        OPENSSL_armcap_P |= ARMV8_PMULL;
        OPENSSL_armcap_P |= ARMV8_SHA1;
        OPENSSL_armcap_P |= ARMV8_SHA256;
    }
}

uint32_t OPENSSL_rdtsc(void)
{
    return 0;
}
#elif __ARM_MAX_ARCH__ < 7
void OPENSSL_cpuid_setup(void)
{
}

uint32_t OPENSSL_rdtsc(void)
{
    return 0;
}
#else /* !_WIN32 && __ARM_MAX_ARCH__ >= 7 */

/* 3 ways of handling things here: __APPLE__,  getauxval() or SIGILL detect */

/* First determine if getauxval() is available (OSSL_IMPLEMENT_GETAUXVAL) */

#if defined(__GNUC__)
void OPENSSL_cpuid_setup(void) __attribute__((constructor));
#endif

#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 16)
#include <sys/auxv.h>
#define OSSL_IMPLEMENT_GETAUXVAL
#endif
#elif defined(__ANDROID_API__)
/* see https://developer.android.google.cn/ndk/guides/cpu-features */
#if __ANDROID_API__ >= 18
#include <sys/auxv.h>
#define OSSL_IMPLEMENT_GETAUXVAL
#endif
#endif
#if defined(__FreeBSD__) || defined(__OpenBSD__)
#include <sys/param.h>
#if (defined(__FreeBSD__) && __FreeBSD_version >= 1104000) || (defined(__OpenBSD__) && OpenBSD >= 202409)
#include <sys/auxv.h>
#define OSSL_IMPLEMENT_GETAUXVAL

static unsigned long getauxval(unsigned long key)
{
    unsigned long val = 0ul;

    if (elf_aux_info((int)key, &val, sizeof(val)) != 0)
        return 0ul;

    return val;
}
#endif
#endif

/*
 * Android: according to https://developer.android.com/ndk/guides/cpu-features,
 * getauxval is supported starting with API level 18
 */
#if defined(__ANDROID__) && defined(__ANDROID_API__) && __ANDROID_API__ >= 18
#include <sys/auxv.h>
#define OSSL_IMPLEMENT_GETAUXVAL
#endif

/*
 * ARM puts the feature bits for Crypto Extensions in AT_HWCAP2, whereas
 * AArch64 used AT_HWCAP.
 */
#ifndef AT_HWCAP
#define AT_HWCAP 16
#endif
#ifndef AT_HWCAP2
#define AT_HWCAP2 26
#endif
#if defined(__arm__) || defined(__arm)
#define OSSL_HWCAP AT_HWCAP
#define OSSL_HWCAP_NEON (1 << 12)

#define OSSL_HWCAP_CE AT_HWCAP2
#define OSSL_HWCAP_CE_AES (1 << 0)
#define OSSL_HWCAP_CE_PMULL (1 << 1)
#define OSSL_HWCAP_CE_SHA1 (1 << 2)
#define OSSL_HWCAP_CE_SHA256 (1 << 3)
#elif defined(__aarch64__)
#define OSSL_HWCAP AT_HWCAP
#define OSSL_HWCAP_NEON (1 << 1)

#define OSSL_HWCAP_CE AT_HWCAP
#define OSSL_HWCAP_CE_AES (1 << 3)
#define OSSL_HWCAP_CE_PMULL (1 << 4)
#define OSSL_HWCAP_CE_SHA1 (1 << 5)
#define OSSL_HWCAP_CE_SHA256 (1 << 6)
#define OSSL_HWCAP_CPUID (1 << 11)
#define OSSL_HWCAP_SHA3 (1 << 17)
#define OSSL_HWCAP_CE_SM3 (1 << 18)
#define OSSL_HWCAP_CE_SM4 (1 << 19)
#define OSSL_HWCAP_CE_SHA512 (1 << 21)
#define OSSL_HWCAP_SVE (1 << 22)
#define OSSL_HWCAP_DIT (1 << 24)
#define OSSL_HWCAP_SB (1 << 29)
/* AT_HWCAP2 */
#define OSSL_HWCAP2 26
#define OSSL_HWCAP2_SVE2 (1 << 1)
#define OSSL_HWCAP2_RNG (1 << 16)
#endif

uint32_t _armv7_tick(void);

uint32_t OPENSSL_rdtsc(void)
{
    if (OPENSSL_armcap_P & ARMV7_TICK)
        return _armv7_tick();
    else
        return 0;
}

#ifdef __aarch64__
size_t OPENSSL_rndr_asm(unsigned char *buf, size_t len);
size_t OPENSSL_rndrrs_asm(unsigned char *buf, size_t len);

size_t OPENSSL_rndr_bytes(unsigned char *buf, size_t len);
size_t OPENSSL_rndrrs_bytes(unsigned char *buf, size_t len);

static size_t OPENSSL_rndr_wrapper(size_t (*func)(unsigned char *, size_t), unsigned char *buf, size_t len)
{
    size_t buffer_size = 0;
    int i;

    for (i = 0; i < 8; i++) {
        buffer_size = func(buf, len);
        if (buffer_size == len)
            break;
        usleep(5000); /* 5000 microseconds (5 milliseconds) */
    }
    return buffer_size;
}

size_t OPENSSL_rndr_bytes(unsigned char *buf, size_t len)
{
    return OPENSSL_rndr_wrapper(OPENSSL_rndr_asm, buf, len);
}

size_t OPENSSL_rndrrs_bytes(unsigned char *buf, size_t len)
{
    return OPENSSL_rndr_wrapper(OPENSSL_rndrrs_asm, buf, len);
}
#endif

#if !defined(__APPLE__) && !defined(OSSL_IMPLEMENT_GETAUXVAL)
static sigset_t all_masked;

static sigjmp_buf ill_jmp;
static void ill_handler(int sig)
{
    siglongjmp(ill_jmp, sig);
}

/*
 * Following subroutines could have been inlined, but not all
 * ARM compilers support inline assembler, and we'd then have to
 * worry about the compiler optimising out the detection code...
 */
void _armv7_neon_probe(void);
void _armv8_aes_probe(void);
void _armv8_sha1_probe(void);
void _armv8_sha256_probe(void);
void _armv8_pmull_probe(void);
#ifdef __aarch64__
void _armv8_sm3_probe(void);
void _armv8_sm4_probe(void);
void _armv8_sha512_probe(void);
void _armv8_eor3_probe(void);
void _armv8_sve_probe(void);
void _armv8_sve2_probe(void);
void _armv8_rng_probe(void);
void _armv8_dit_probe(void);
void _armv8_sb_probe(void);
#endif
#endif /* !__APPLE__ && !OSSL_IMPLEMENT_GETAUXVAL */

/* We only call _armv8_cpuid_probe() if (OPENSSL_armcap_P & ARMV8_CPUID) != 0 */
unsigned int _armv8_cpuid_probe(void);

#if defined(__APPLE__)
/*
 * Checks the specified integer sysctl, returning `value` if it's 1, otherwise returning 0.
 */
static unsigned int sysctl_query(const char *name, unsigned int value)
{
    unsigned int sys_value = 0;
    size_t len = sizeof(sys_value);

    return (sysctlbyname(name, &sys_value, &len, NULL, 0) == 0 && sys_value == 1) ? value : 0;
}
#elif !defined(OSSL_IMPLEMENT_GETAUXVAL)
/*
 * Calls a provided probe function, which may SIGILL. If it doesn't, return `value`, otherwise return 0.
 */
static unsigned int arm_probe_for(void (*probe)(void), volatile unsigned int value)
{
    if (sigsetjmp(ill_jmp, 1) == 0) {
        probe();
        return value;
    } else {
        /* The probe function gave us SIGILL */
        return 0;
    }
}
#endif

#ifdef __aarch64__
static inline void arm64_setup_rsa_neonized(void)
{
    if (OPENSSL_armcap_P & ARMV8_CPUID)
        OPENSSL_arm_midr = _armv8_cpuid_probe();

    if ((OPENSSL_armcap_P & ARMV7_NEON)
        && (MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_CORTEX_A72)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_CORTEX_A76)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_N1)))
        OPENSSL_armv8_rsa_neonized = 1;
}
#endif

void OPENSSL_cpuid_setup(void)
{
    const char *e;
#if !defined(__APPLE__) && !defined(OSSL_IMPLEMENT_GETAUXVAL)
    struct sigaction ill_oact, ill_act;
    sigset_t oset;
#endif
    static int trigger = 0;

    if (trigger)
        return;
    trigger = 1;

    OPENSSL_armcap_P = 0;

    if ((e = getenv("OPENSSL_armcap"))) {
        OPENSSL_armcap_P = (unsigned int)strtoul(e, NULL, 0);

#ifdef __aarch64__
        arm64_setup_rsa_neonized();
#endif

        return;
    }

#if defined(__APPLE__)
#if !defined(__aarch64__)
    /*
     * Capability probing by catching SIGILL appears to be problematic
     * on iOS. But since Apple universe is "monocultural", it's actually
     * possible to simply set pre-defined processor capability mask.
     */
    if (1) {
        OPENSSL_armcap_P = ARMV7_NEON;
        return;
    }
#else
    {
        /*
         * From
         * https://github.com/llvm/llvm-project/blob/412237dcd07e5a2afbb1767858262a5f037149a3/llvm/lib/Target/AArch64/AArch64.td#L719
         * all of these have been available on 64-bit Apple Silicon from the
         * beginning (the A7).
         */
        OPENSSL_armcap_P |= ARMV7_NEON | ARMV8_PMULL | ARMV8_AES | ARMV8_SHA1 | ARMV8_SHA256;

        /* More recent extensions are indicated by sysctls */
        OPENSSL_armcap_P |= sysctl_query("hw.optional.armv8_2_sha512", ARMV8_SHA512);
        OPENSSL_armcap_P |= sysctl_query("hw.optional.armv8_2_sha3", ARMV8_SHA3);
        OPENSSL_armcap_P |= sysctl_query("hw.optional.arm.FEAT_DIT", ARMV8_DIT);
        OPENSSL_armcap_P |= sysctl_query("hw.optional.arm.FEAT_SB", ARMV8_SB);

        if (OPENSSL_armcap_P & ARMV8_SHA3) {
            char uarch[64];

            size_t len = sizeof(uarch);
            if ((sysctlbyname("machdep.cpu.brand_string", uarch, &len, NULL, 0) == 0) && ((strncmp(uarch, "Apple M1", 8) == 0) || (strncmp(uarch, "Apple M2", 8) == 0) || (strncmp(uarch, "Apple M3", 8) == 0) || (strncmp(uarch, "Apple M4", 8) == 0) || (strncmp(uarch, "Apple M5", 8) == 0))) {
                OPENSSL_armcap_P |= ARMV8_UNROLL8_EOR3;
                OPENSSL_armcap_P |= ARMV8_HAVE_SHA3_AND_WORTH_USING;
            }
        }
    }
#endif /* __aarch64__ */

#elif defined(OSSL_IMPLEMENT_GETAUXVAL)

    if (getauxval(OSSL_HWCAP) & OSSL_HWCAP_NEON) {
        unsigned long hwcap = getauxval(OSSL_HWCAP_CE);

        OPENSSL_armcap_P |= ARMV7_NEON;

        if (hwcap & OSSL_HWCAP_CE_AES)
            OPENSSL_armcap_P |= ARMV8_AES;

        if (hwcap & OSSL_HWCAP_CE_PMULL)
            OPENSSL_armcap_P |= ARMV8_PMULL;

        if (hwcap & OSSL_HWCAP_CE_SHA1)
            OPENSSL_armcap_P |= ARMV8_SHA1;

        if (hwcap & OSSL_HWCAP_CE_SHA256)
            OPENSSL_armcap_P |= ARMV8_SHA256;

#ifdef __aarch64__
        if (hwcap & OSSL_HWCAP_CE_SM4)
            OPENSSL_armcap_P |= ARMV8_SM4;

        if (hwcap & OSSL_HWCAP_CE_SHA512)
            OPENSSL_armcap_P |= ARMV8_SHA512;

        if (hwcap & OSSL_HWCAP_CPUID)
            OPENSSL_armcap_P |= ARMV8_CPUID;

        if (hwcap & OSSL_HWCAP_CE_SM3)
            OPENSSL_armcap_P |= ARMV8_SM3;
        if (hwcap & OSSL_HWCAP_SHA3)
            OPENSSL_armcap_P |= ARMV8_SHA3;
#endif
    }
#ifdef __aarch64__
    if (getauxval(OSSL_HWCAP) & OSSL_HWCAP_SVE)
        OPENSSL_armcap_P |= ARMV8_SVE;

    if (getauxval(OSSL_HWCAP) & OSSL_HWCAP_DIT)
        OPENSSL_armcap_P |= ARMV8_DIT;

    if (getauxval(OSSL_HWCAP) & OSSL_HWCAP_SB)
        OPENSSL_armcap_P |= ARMV8_SB;

    if (getauxval(OSSL_HWCAP2) & OSSL_HWCAP2_SVE2)
        OPENSSL_armcap_P |= ARMV9_SVE2;

    if (getauxval(OSSL_HWCAP2) & OSSL_HWCAP2_RNG)
        OPENSSL_armcap_P |= ARMV8_RNG;
#endif

#else /* !__APPLE__ && !OSSL_IMPLEMENT_GETAUXVAL */

    /* If all else fails, do brute force SIGILL-based feature detection */

    sigfillset(&all_masked);
    sigdelset(&all_masked, SIGILL);
    sigdelset(&all_masked, SIGTRAP);
    sigdelset(&all_masked, SIGFPE);
    sigdelset(&all_masked, SIGBUS);
    sigdelset(&all_masked, SIGSEGV);

    memset(&ill_act, 0, sizeof(ill_act));
    ill_act.sa_handler = ill_handler;
    ill_act.sa_mask = all_masked;

    sigprocmask(SIG_SETMASK, &ill_act.sa_mask, &oset);
    sigaction(SIGILL, &ill_act, &ill_oact);

    OPENSSL_armcap_P |= arm_probe_for(_armv7_neon_probe, ARMV7_NEON);

    if (OPENSSL_armcap_P & ARMV7_NEON) {

        OPENSSL_armcap_P |= arm_probe_for(_armv8_pmull_probe, ARMV8_PMULL | ARMV8_AES);
        if (!(OPENSSL_armcap_P & ARMV8_AES)) {
            OPENSSL_armcap_P |= arm_probe_for(_armv8_aes_probe, ARMV8_AES);
        }

        OPENSSL_armcap_P |= arm_probe_for(_armv8_sha1_probe, ARMV8_SHA1);
        OPENSSL_armcap_P |= arm_probe_for(_armv8_sha256_probe, ARMV8_SHA256);

#if defined(__aarch64__)
        OPENSSL_armcap_P |= arm_probe_for(_armv8_sm3_probe, ARMV8_SM3);
        OPENSSL_armcap_P |= arm_probe_for(_armv8_sm4_probe, ARMV8_SM4);
        OPENSSL_armcap_P |= arm_probe_for(_armv8_sha512_probe, ARMV8_SHA512);
        OPENSSL_armcap_P |= arm_probe_for(_armv8_eor3_probe, ARMV8_SHA3);
#endif
    }
#ifdef __aarch64__
    OPENSSL_armcap_P |= arm_probe_for(_armv8_sve_probe, ARMV8_SVE);
    OPENSSL_armcap_P |= arm_probe_for(_armv8_sve2_probe, ARMV9_SVE2);
    OPENSSL_armcap_P |= arm_probe_for(_armv8_rng_probe, ARMV8_RNG);
    OPENSSL_armcap_P |= arm_probe_for(_armv8_dit_probe, ARMV8_DIT);
    OPENSSL_armcap_P |= arm_probe_for(_armv8_sb_probe, ARMV8_SB);
#endif

    /*
     * Probing for ARMV7_TICK is known to produce unreliable results,
     * so we only use the feature when the user explicitly enables it
     * with OPENSSL_armcap.
     */

    sigaction(SIGILL, &ill_oact, NULL);
    sigprocmask(SIG_SETMASK, &oset, NULL);

#endif /* __APPLE__, OSSL_IMPLEMENT_GETAUXVAL */

#ifdef __aarch64__
    arm64_setup_rsa_neonized();

    if ((OPENSSL_armcap_P & ARMV8_SHA3)
        && (MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V1)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_N2)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_QCOMM, QCOM_CPU_PART_ORYON_X1)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_MICROSOFT, MICROSOFT_CPU_PART_COBALT_100)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V2)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_N3)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V3_AE)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V3)
            || MIDR_IMPLEMENTER(OPENSSL_arm_midr) == ARM_CPU_IMP_AMPERE
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_NVIDIA, NVIDIA_CPU_PART_OLYMPUS)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_NVIDIA, NVIDIA_CPU_PART_RIGEL)))
        OPENSSL_armcap_P |= ARMV8_UNROLL8_EOR3;

    if ((OPENSSL_armcap_P & ARMV8_SHA3)
        && (MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V1)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V2)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V3_AE)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V3)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_N2)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_N3)
            || MIDR_IMPLEMENTER(OPENSSL_arm_midr) == ARM_CPU_IMP_AMPERE
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_NVIDIA, NVIDIA_CPU_PART_OLYMPUS)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_NVIDIA, NVIDIA_CPU_PART_RIGEL)))
        OPENSSL_armcap_P |= ARMV8_UNROLL12_EOR3;

    if ((OPENSSL_armcap_P & ARMV8_SHA3)
        && (MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M1_FIRESTORM)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M1_ICESTORM)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M1_FIRESTORM_PRO)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M1_ICESTORM_PRO)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M1_FIRESTORM_MAX)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M1_ICESTORM_MAX)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M2_AVALANCHE)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M2_BLIZZARD)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M2_AVALANCHE_PRO)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M2_BLIZZARD_PRO)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M2_AVALANCHE_MAX)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_APPLE, APPLE_CPU_PART_M2_BLIZZARD_MAX)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_QCOMM, QCOM_CPU_PART_ORYON_X1)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_NVIDIA, NVIDIA_CPU_PART_OLYMPUS)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_NVIDIA, NVIDIA_CPU_PART_RIGEL)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_N3)
            || MIDR_IS_CPU_MODEL(OPENSSL_arm_midr, ARM_CPU_IMP_ARM, ARM_CPU_PART_V3)))
        OPENSSL_armcap_P |= ARMV8_HAVE_SHA3_AND_WORTH_USING;

    /*
     * _armv8_sve_get_vl_bytes() executes an SVE instruction. Some kernels and
     * hypervisors report SVE2 without SVE (e.g. guests on Apple M4, which has
     * SME but no SVE), so require both before probing the vector length.
     */
    if ((OPENSSL_armcap_P & ARMV8_SVE) && (OPENSSL_armcap_P & ARMV9_SVE2)) {
        uint64_t vl_bytes = _armv8_sve_get_vl_bytes();

        if (vl_bytes > 16 && (vl_bytes & (vl_bytes - 1)) == 0) {
            /*
             * This implementation faster if vector length > 128 bits
             * But vector length must be a power of 2 (e.g. 256, 512 bits)
             */
            OPENSSL_armcap_P |= ARMV9_SVE2_POLY1305;
        }
    }
#endif
}
#endif /* _WIN32, __ARM_MAX_ARCH__ >= 7 */

#if defined(__aarch64__) && defined(OSSL_DIT)

/* For PSTATE.DIT */

/**
 * @brief                   Gets the current value of the DIT flag.
 *
 * @note                    MUST NOT be called unless OPENSSL_armcap_P has ARMV8_DIT set.
 *
 * @return                  Current value of DIT flag: 0 for off, 1 for on.
 */
static ossl_inline uint64_t ossl_get_dit_internal(void)
{
    uint64_t val = 0;

    /* In case we're used with an older assembler that doesn't understand DIT */
    __asm__ volatile("mrs %0, s3_3_c4_c2_5" : "=r"(val));

    return (val >> 24) & 1;
}

/**
 * @brief                   Get the current DIT state. We allow the caller to supply the "on" value
 *                          returned so that bit flags can be supported more easily.
 *
 * @param value_for_on      Value to be returned if DIT is on.
 *
 * @return                  DIT state: 0 for off, value given for on.
 */
int ossl_get_dit(int value_for_on)
{
    if ((OPENSSL_armcap_P & ARMV8_DIT)) {
        if (ossl_get_dit_internal()) {
            return value_for_on;
        }
    }

    return 0;
}

#if defined(__APPLE__)
/**
 * @brief                   Inserts a speculation barrier into the code.
 *
 * @note                    MUST NOT be called unless OPENSSL_armcap_P has ARMV8_SB set.
 */
static ossl_inline void ossl_speculation_barrier(void)
{
    __asm__ volatile(".inst 0xd50330ff" ::: "memory"); /* sb */
}

/**
 * @brief                   Function to use in the case where OPENSSL_armcap_P does not have the
 *                          ARMV8_SB bit set - i.e. speculation barriers are not enabled.
 */
static ossl_inline void ossl_speculation_barrier_unsupported(void)
{
    __asm__ __volatile__("dsb nsh" ::: "memory");
    __asm__ __volatile__("isb sy" ::: "memory");
}
#endif

/**
 * @brief                   Sets DIT on.
 *
 * @note                    MUST NOT be called unless OPENSSL_armcap_P has ARMV8_DIT set.
 */
static ossl_inline void ossl_set_dit_on(void)
{
#if defined(__APPLE__)
    void (*sb_func)(void) = NULL;

    if (OPENSSL_armcap_P & ARMV8_SB) {
        sb_func = ossl_speculation_barrier;
    } else {
        sb_func = ossl_speculation_barrier_unsupported;
    }
#endif

    __asm__ volatile(".inst 0xD503415F"); /* msr dit, #1 */

#if defined(__APPLE__)
    /* Apple documentation recommends a speculation barrier after enabling DIT. See
     * https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms
     * specifically the section on enabling DIT for constant-time cryptographic operations. */
    sb_func();
#endif
}

/**
 * @brief                   Sets DIT off.
 *
 * @note                    MUST NOT be called unless OPENSSL_armcap_P has ARMV8_DIT set.
 */
static ossl_inline void ossl_set_dit_off(void)
{
    __asm__ volatile(".inst 0xD503405F"); /* msr dit, #0 */
}

/**
 * @brief                   If DIT is supported but currently off, this function sets DIT on and
 *                          returns the value specified to indicate that DIT state changed. We allow
 *                          the caller to supply the "changed" value returned so that bit flags can
 *                          be supported more easily.
 *
 * @note                    This function is designed only to be used as part of the macro
 *                          OSSL_ENABLE_DIT_FOR_SCOPE in conjunction with
 *                          ossl_restore_original_dit().
 *
 * @param value_if_changed  Value to be returned if DIT state changes as a result of calling this
 *                          function.
 *
 * @return                  Whether or not DIT state changed: 0 for no change, value given if
 *                          DIT state changed.
 */
int ossl_ensure_dit_on(int value_for_changed)
{
    if ((OPENSSL_armcap_P & ARMV8_DIT) && !ossl_get_dit_internal()) {
        ossl_set_dit_on();
        return value_for_changed;
    }

    return 0;
}

/**
 * @brief                   Ensure DIT is on (if dit_val is non-zero) or off, and return the
 *                          previous DIT state so that we can restore it later. We allow the caller
 *                          to supply the "on" value returned so that bit flags can be supported
 *                          more easily.
 *
 * @param dit_val           Value to set for DIT: zero for off, non-zero for on.
 *
 * @param value_for_on      Value to be returned if DIT was on prior to calling this function.
 *
 * @return                  Previous DIT state: 0 for off, value given for on.
 */
int ossl_set_dit(const int dit_val, const int value_for_on)
{
    if ((OPENSSL_armcap_P & ARMV8_DIT)) {
        uint64_t dit_prev = ossl_get_dit_internal();

        if (dit_val) {
            if (!dit_prev) {
                ossl_set_dit_on();
            }
        } else if (dit_prev) {
            ossl_set_dit_off();
        }

        if (dit_prev) {
            return value_for_on;
        }
    }

    return 0;
}

/**
 * @brief                   If ossl_ensure_dit_on() changed the DIT state to turn it on, restore DIT
 *                          state to off.
 *
 * @note                    This function is designed only to be used as part of the macro
 *                          OSSL_ENABLE_DIT_FOR_SCOPE in conjunction with ossl_ensure_dit_on().
 *
 * @param dit_changed       Value to indicate if ossl_ensure_dit_on() changed the DIT state to turn
 *                          it on: Non-zero if it did, zero if no change occurred.
 */
void ossl_restore_original_dit(volatile int *dit_changed)
{
    /* Note, no need to check if DIT is supported here, as it will only have been turned on (and
     * 'changed' set if it was enabled and supported. */
    if (*dit_changed) {
        ossl_set_dit_off();
    }
}

#endif /* defined(__aarch64__) && defined(OSSL_DIT) */
