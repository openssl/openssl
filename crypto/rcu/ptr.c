/*
 * Copyright 2016-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/e_os.h"
#include <openssl/crypto.h>
#include "internal/threads_common.h"
#include "internal/rcu.h"
#include "internal/rcu/ptr.h"

#if !defined(OPENSSL_THREADS) || defined(CRYPTO_TDEBUG)

/* There is no other thread to order anything against */

void *ossl_rcu_uptr_deref(void **p)
{
    return *p;
}

void *ossl_rcu_load(void **p, ossl_unused int order)
{
    return *p;
}

void ossl_rcu_assign_uptr(void **p, void **v)
{
    *p = *v;
}

#elif defined(OSSL_USE_GCC_ATOMICS)

void *ossl_rcu_uptr_deref(void **p)
{
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

/*
 * Each load names its order as a constant. An order that the compiler does
 * not know when it compiles the load is taken for the strongest one.
 */
void *ossl_rcu_load(void **p, int order)
{
    if (order == OSSL_RCU_CONSUME)
        return __atomic_load_n(p, __ATOMIC_CONSUME);
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

void ossl_rcu_assign_uptr(void **p, void **v)
{
    __atomic_store(p, v, __ATOMIC_RELEASE);
}

#elif defined(OPENSSL_SYS_WINDOWS)

/*
 * Windows without the compiler's atomic builtins. The loads and the store
 * are inline in internal/rcu/ptr.h.
 */

void *ossl_rcu_uptr_deref(void **p)
{
    return ossl_rcu_load_win_(p, OSSL_RCU_CONSUME);
}

void *ossl_rcu_load(void **p, int order)
{
    return ossl_rcu_load_win_(p, order);
}

void ossl_rcu_assign_uptr(void **p, void **v)
{
    ossl_rcu_store_win_(p, *v);
}

#else

/*
 * The lock and the unlock order the accesses, both ways. <openssl/crypto.h>
 * has included the header of the threads, which is not <pthread.h> on every
 * platform.
 */
static pthread_mutex_t rcu_ptr_lock = PTHREAD_MUTEX_INITIALIZER;

void *ossl_rcu_uptr_deref(void **p)
{
    void *ret;

    pthread_mutex_lock(&rcu_ptr_lock);
    ret = *p;
    pthread_mutex_unlock(&rcu_ptr_lock);
    return ret;
}

void *ossl_rcu_load(void **p, ossl_unused int order)
{
    return ossl_rcu_uptr_deref(p);
}

void ossl_rcu_assign_uptr(void **p, void **v)
{
    pthread_mutex_lock(&rcu_ptr_lock);
    *p = *v;
    pthread_mutex_unlock(&rcu_ptr_lock);
}

#endif /* !defined(OPENSSL_THREADS) || defined(CRYPTO_TDEBUG) */
