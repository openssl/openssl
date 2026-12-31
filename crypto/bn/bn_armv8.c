/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "bn_local.h"
#ifdef _WIN32
#include <malloc.h>
#define BN_ALLOCA _alloca
#elif defined(__GNUC__)
#define BN_ALLOCA __builtin_alloca
#else
#include <alloca.h>
#define BN_ALLOCA alloca
#endif

int ossl_bn_mul_mont_scalar(BN_ULONG *rp, const BN_ULONG *ap,
    const BN_ULONG *bp, const BN_ULONG *np, const BN_ULONG *n0, int num);

/* The ARMv8 scalar path uses its fixed frame for short operands. */
int ossl_bn_mul_mont_scalar(BN_ULONG *rp, const BN_ULONG *ap,
    const BN_ULONG *bp, const BN_ULONG *np, const BN_ULONG *n0, int num)
{
    int ossl_bn_mul_mont_scalar_asm(BN_ULONG *rp, const BN_ULONG *ap,
        const BN_ULONG *bp, const BN_ULONG *np, const BN_ULONG *n0, int num,
        BN_ULONG *scratch);
    BN_ULONG *scratch;

    /*
     * The scalar loop needs one scratch word per modulus word and wipes
     * them while copying the result. Keep the allocation bound visible
     * here as well as in bn_mul_mont_fixed_top().
     */
    if (num < 2 || num > BN_SOFT_LIMIT)
        return 0;
    scratch = BN_ALLOCA(sizeof(*scratch) * (size_t)num);
    return ossl_bn_mul_mont_scalar_asm(rp, ap, bp, np, n0, num, scratch);
}
