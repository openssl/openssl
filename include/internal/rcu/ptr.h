/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_INTERNAL_RCU_PTR_H)
#define OSSL_INTERNAL_RCU_PTR_H

#include "internal/e_os.h" /* <windows.h>, for the loads and stores below */
#include <openssl/crypto.h>
#include "internal/threads_common.h"
#include "internal/rcu.h"

/*
 * The load and the store of a pointer that libcrypto, libssl and the FIPS
 * provider can all use: the building blocks for lists and tables that
 * readers walk without a lock.
 *
 * Each published pointer slot must be read and written through the library or
 * provider that owns it. On the pthread mutex fallback in a shared build,
 * libcrypto, libssl and the FIPS provider each link their own copy of
 * crypto/rcu/ptr.c with its own rcu_ptr_lock, so a store in one and a load in
 * another would take different mutexes.
 *
 * Only what the FIPS provider can use belongs here: code that is built into
 * the provider includes this header, which makes it one of the provider's
 * sources. The RCU lock for the read side and the grace period is in
 * internal/rcu/lock.h, which the provider cannot use.
 */

/**
 * @def OSSL_RCU_FAST_NO_THREADS_
 * @brief Defined where there are no threads, by the condition of
 * crypto/threads_none.c and crypto/rcu/ptr.c.
 */
#if !defined(OPENSSL_THREADS) || defined(CRYPTO_TDEBUG)
#define OSSL_RCU_FAST_NO_THREADS_
#endif /* !defined(OPENSSL_THREADS) || defined(CRYPTO_TDEBUG) */

/**
 * @def OSSL_RCU_FAST_BUILTINS_
 * @brief Defined where the compiler's atomic builtins are used inline.
 *
 * That is only where the compiler says that an atomic the size of a pointer
 * is always lock-free (__GCC_ATOMIC_POINTER_LOCK_FREE == 2). Elsewhere the
 * compiler would call the __atomic_ functions of libatomic, which not every
 * platform has.
 */
#if !defined(OSSL_RCU_FAST_NO_THREADS_) && defined(OSSL_USE_GCC_ATOMICS) \
    && __GCC_ATOMIC_POINTER_LOCK_FREE == 2
#define OSSL_RCU_FAST_BUILTINS_
#endif /* !defined(OSSL_RCU_FAST_NO_THREADS_) && defined(OSSL_USE_GCC_ATOMICS) && __GCC_ATOMIC_POINTER_LOCK_FREE == 2 */

/**
 * @def OSSL_RCU_FAST_WINDOWS_
 * @brief Defined on Windows where the compiler has no atomic builtins, as
 * with MSVC: the loads and the store are then those of Windows, inline.
 *
 * With the builtins a build for Windows uses them, as any other does, for
 * the store and for the loads of both orders.
 */
#if defined(OPENSSL_SYS_WINDOWS) && !defined(OSSL_RCU_FAST_NO_THREADS_) \
    && !defined(OSSL_USE_GCC_ATOMICS)
#define OSSL_RCU_FAST_WINDOWS_
#endif /* defined(OPENSSL_SYS_WINDOWS) && !defined(OSSL_RCU_FAST_NO_THREADS_) && !defined(OSSL_USE_GCC_ATOMICS) */

#if defined(OSSL_RCU_FAST_WINDOWS_)

/**
 * @brief Load a pointer with the memory order |order|, on Windows without
 * the compiler's atomic builtins: what ossl_rcu_load() and
 * ossl_rcu_uptr_deref() are there.
 *
 * Either order gets an acquire: the caller sees everything that the thread
 * which stored the pointer wrote before the store. Windows has no load that
 * orders only what depends on the pointer, which OSSL_RCU_CONSUME asks for,
 * and a plain read orders nothing. The compiler may read the pointer twice
 * or reach the object without it, and the processor is free to reorder the
 * loads on ARM.
 *
 * @param p the address of the pointer
 * @param order OSSL_RCU_CONSUME or OSSL_RCU_ACQUIRE: the load is the same
 * @returns the pointer
 */
static ossl_unused ossl_inline void *
ossl_rcu_load_win_(void **p, ossl_unused int order)
{
    void *ret;

#if defined(_MSC_VER) && defined(ReadLongPtrAcquire)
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
#endif /* defined(_MSC_VER) && defined(ReadLongPtrAcquire) */
    return ret;
}

/**
 * @brief Store the pointer |v| at |p|, on Windows without the compiler's
 * atomic builtins: what ossl_rcu_assign_uptr() is there.
 * @param p the address of the pointer
 * @param v the pointer to store
 */
static ossl_unused ossl_inline void ossl_rcu_store_win_(void **p, void *v)
{
    InterlockedExchangePointer((void *volatile *)p, v);
}

#endif /* defined(OSSL_RCU_FAST_WINDOWS_) */

/**
 * @def ossl_rcu_load_fast(pp, order)
 * @brief Load the pointer at |pp| with the memory order |order|, as
 * ossl_rcu_load() does.
 *
 * Inline without threads, where the compiler's atomic builtins are used
 * (OSSL_RCU_FAST_BUILTINS_) and on Windows without them
 * (OSSL_RCU_FAST_WINDOWS_), and ossl_rcu_load() otherwise.
 * It gives a void * every way, so that what compiles with the builtins
 * compiles without them as well.
 *
 * @param pp the address of the pointer
 * @param order OSSL_RCU_CONSUME or OSSL_RCU_ACQUIRE; internal/rcu.h says
 *        which a reader needs. Anything else is taken for the latter.
 * @returns the pointer, as a void *
 */

/**
 * @def ossl_rcu_store_fast(pp, v)
 * @brief Store the pointer |v| at |pp|, for ossl_rcu_load_fast() to load.
 *
 * The store is a release, or stronger: a reader that loads |v| sees what
 * was written to the object before the store. It takes the pointer to
 * store, not its address as ossl_rcu_assign_uptr() does.
 *
 * @param pp the address of the pointer
 * @param v the pointer to store
 */
#if defined(OSSL_RCU_FAST_NO_THREADS_)
#define ossl_rcu_load_fast(pp, order) ((void)(order), (void *)*(pp))
#define ossl_rcu_store_fast(pp, v) ((void)(*(pp) = (v)))
#elif defined(OSSL_RCU_FAST_BUILTINS_)
/* Two loads, each with a constant order, as in crypto/rcu/ptr.c */
#define ossl_rcu_load_fast(pp, order)                 \
    ((void *)((order) == OSSL_RCU_CONSUME             \
            ? __atomic_load_n((pp), __ATOMIC_CONSUME) \
            : __atomic_load_n((pp), __ATOMIC_ACQUIRE)))
#define ossl_rcu_store_fast(pp, v) __atomic_store_n((pp), (v), __ATOMIC_RELEASE)
#elif defined(OSSL_RCU_FAST_WINDOWS_)
#define ossl_rcu_load_fast(pp, order) \
    ossl_rcu_load_win_((void **)(pp), (order))
#define ossl_rcu_store_fast(pp, v) \
    ossl_rcu_store_win_((void **)(pp), (void *)(v))
#else
#define ossl_rcu_load_fast(pp, order) ossl_rcu_load((void **)(pp), (order))
/* ossl_rcu_assign_uptr() wants the address of the pointer to store */
#define ossl_rcu_store_fast(pp, v) \
    ossl_rcu_assign_uptr((void **)(pp), &(void *) { (void *)(v) })
#endif /* defined(OSSL_RCU_FAST_NO_THREADS_) */

/**
 * @def ossl_rcu_deref_fast(pp)
 * @brief Load the pointer at |pp| as ossl_rcu_deref() does: the form of it
 * that libssl can use as well.
 *
 * It is what ossl_rcu_uptr_deref() of crypto/rcu/ptr.c is, inline wherever
 * ossl_rcu_load_fast() is: an acquire in every build with threads. The
 * caller sees everything that the thread which stored the pointer wrote
 * before the store.
 *
 * @param pp the address of the pointer
 * @returns the pointer, as a void *
 */
#define ossl_rcu_deref_fast(pp) ossl_rcu_load_fast((pp), OSSL_RCU_ACQUIRE)

#endif /* !defined(OSSL_INTERNAL_RCU_PTR_H) */
