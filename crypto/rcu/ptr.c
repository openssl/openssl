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

#elif defined(OPENSSL_SYS_WINDOWS)

void *ossl_rcu_uptr_deref(void **p)
{
    return *p;
}

/*
 * OSSL_RCU_CONSUME asks for what ossl_rcu_uptr_deref() gives and gets the
 * same plain read. Any other order gets an acquire: the caller sees
 * everything that the thread which stored the pointer wrote before the
 * store, and not only what the pointer leads to. A plain read does not give
 * that. The processor is free to reorder the loads on ARM, and nothing keeps
 * the compiler from doing it anywhere.
 */
void *ossl_rcu_load(void **p, int order)
{
    void *ret;

    if (order == OSSL_RCU_CONSUME)
        return ossl_rcu_uptr_deref(p);
#if defined(OSSL_USE_GCC_ATOMICS)
    ret = __atomic_load_n(p, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER) && defined(ReadLongPtrAcquire)
    /* ReadPointerAcquire is inline in SDKs that define ReadLongPtrAcquire */
    ret = ReadPointerAcquire(p);
#if defined(_M_IX86) || defined(_M_X64)
    /* Keep the SDK's volatile load ordered even with /volatile:iso */
    _ReadWriteBarrier();
#endif /* defined(_M_IX86) || defined(_M_X64) */
#else
    ret = *(void *volatile *)p;
    /* Whatever is read after this is read after |ret| was */
    MemoryBarrier();
#endif /* defined(OSSL_USE_GCC_ATOMICS) */
    return ret;
}

void ossl_rcu_assign_uptr(void **p, void **v)
{
    InterlockedExchangePointer((void *volatile *)p, *v);
}

#elif defined(OSSL_USE_GCC_ATOMICS)

void *ossl_rcu_uptr_deref(void **p)
{
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

/* An acquire for either order: the compiler has no weaker consume */
void *ossl_rcu_load(void **p, ossl_unused int order)
{
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

void ossl_rcu_assign_uptr(void **p, void **v)
{
    __atomic_store(p, v, __ATOMIC_RELEASE);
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
