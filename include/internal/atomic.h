/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_ATOMIC_H
#define OSSL_INTERNAL_ATOMIC_H
#pragma once

#include <openssl/crypto.h>
#include "internal/threads_common.h"

/* Add |amount| to |*val|, the sum in |*ret|. 1 on success. Acquire-release. */
static ossl_unused ossl_inline int
ossl_atomic_add_int_fast(int *val, int amount, int *ret, CRYPTO_RWLOCK *lock)
{
#if defined(OSSL_USE_GCC_ATOMICS) && __GCC_ATOMIC_INT_LOCK_FREE == 2
    (void)lock;
    *ret = __atomic_add_fetch(val, amount, __ATOMIC_ACQ_REL);
    return 1;
#else
    return CRYPTO_atomic_add(val, amount, ret, lock);
#endif
}

/* Load |*val| into |*ret|. 1 on success. Acquire. */
static ossl_unused ossl_inline int
ossl_atomic_load_int_fast(int *val, int *ret, CRYPTO_RWLOCK *lock)
{
#if defined(OSSL_USE_GCC_ATOMICS) && __GCC_ATOMIC_INT_LOCK_FREE == 2
    (void)lock;
    *ret = __atomic_load_n(val, __ATOMIC_ACQUIRE);
    return 1;
#else
    return CRYPTO_atomic_load_int(val, ret, lock);
#endif
}

/* Load |*ptr| into |*ret|. 1 on success. Acquire. */
static ossl_unused ossl_inline int
ossl_atomic_load_ptr_fast(void **ptr, void **ret, CRYPTO_RWLOCK *lock)
{
#if defined(OSSL_USE_GCC_ATOMICS) && __GCC_ATOMIC_POINTER_LOCK_FREE == 2
    (void)lock;
    *ret = __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
    return 1;
#else
    return CRYPTO_atomic_load_ptr(ptr, ret, lock);
#endif
}

/*
 * Replace |*ptr| with |desire| if it is |*expect|. 1 if it was replaced; 0,
 * with the current value in |*expect|, if it was not. Acquire-release when
 * it was replaced, acquire when not. Without the builtins, |*lock_failed|
 * (if not NULL) is set if |lock| could not be taken, and 0 returned.
 */
static ossl_unused ossl_inline int
ossl_atomic_cmp_exch_ptr_fast(void **ptr, void **expect, void *desire,
    CRYPTO_RWLOCK *lock, int *lock_failed)
{
#if defined(OSSL_USE_GCC_ATOMICS) && __GCC_ATOMIC_POINTER_LOCK_FREE == 2
    (void)lock;
    if (lock_failed != NULL)
        *lock_failed = 0;
    return __atomic_compare_exchange_n(ptr, expect, desire, 0,
               __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)
        ? 1
        : 0;
#else
    return CRYPTO_atomic_cmp_exch_ptr(ptr, expect, desire, lock, lock_failed);
#endif
}

#endif /* OSSL_INTERNAL_ATOMIC_H */
