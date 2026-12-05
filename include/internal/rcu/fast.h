/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_RCU_FAST_H
#define OSSL_INTERNAL_RCU_FAST_H
#pragma once

#include <stdint.h>
#include <openssl/crypto.h>
#include "internal/common.h"
#include "internal/threads_common.h"
#include "internal/rcu.h"

/*
 * The RCU primitives that both libcrypto and libssl can use: a load and a
 * store of a pointer, and an RCU lock for the read side and the grace
 * period: the building blocks for lists and tables that readers walk
 * without a lock.
 *
 * In a build without threads they are plain code: there is no other thread
 * to order anything against, and nothing is asked of the compiler or the
 * platform. With threads and the compiler's atomic builtins they are inline
 * code, the same in both libraries, and call nothing. Without the builtins
 * the load and the store are calls of ossl_rcu_load() and
 * ossl_rcu_assign_uptr() of internal/rcu.h. libcrypto does not export those,
 * so a shared libssl builds crypto/rcu_ptr.c, where they are, into a copy of
 * its own. A pointer is therefore loaded and stored by the code of one
 * library only: where the copies take a lock, they do not take the same one.
 *
 * The RCU lock below calls public CRYPTO_atomic_ functions without the
 * builtins in both libraries: those are libcrypto's implementation of the
 * operations, not wrappers of it.
 */

/* No threads, by the condition of crypto/threads_none.c and rcu_ptr.c */
#if !defined(OPENSSL_THREADS) || defined(CRYPTO_TDEBUG)
#define OSSL_RCU_FAST_NO_THREADS_
#endif

/*
 * The load and the store:
 *
 *     ossl_rcu_load_fast(pp, order)    the pointer at |pp|
 *     ossl_rcu_store_fast(pp, v)       store the pointer |v| there
 *
 * The load has the memory order |order|, OSSL_RCU_CONSUME or
 * OSSL_RCU_ACQUIRE, as ossl_rcu_load() does; internal/rcu.h says which a
 * reader needs. The store is a release, or stronger.
 *
 * Without threads the two are a plain load and a plain store, whatever the
 * order. With the builtins the compiler makes an acquire of a consume as
 * well. Without them the two are ossl_rcu_load() and ossl_rcu_assign_uptr().
 * The call costs more than the memory order of the load does: in hash table
 * lookups on one ARM64 machine, up to about 20% of a lookup in a table that
 * is not in the cache, where an acquire in place of a plain load cost about
 * 5%.
 *
 * ossl_rcu_load_fast() gives a void * either way, so that what compiles
 * with the builtins compiles without them as well. ossl_rcu_store_fast()
 * takes the pointer to store, not its address.
 */
#if defined(OSSL_RCU_FAST_NO_THREADS_)
#define ossl_rcu_load_fast(pp, order) ((void)(order), (void *)*(pp))
#define ossl_rcu_store_fast(pp, v) ((void)(*(pp) = (v)))
#elif defined(OSSL_USE_GCC_ATOMICS)
#define ossl_rcu_load_fast(pp, order) \
    ((void *)__atomic_load_n((pp),    \
        (order) == OSSL_RCU_CONSUME ? __ATOMIC_CONSUME : __ATOMIC_ACQUIRE))
#define ossl_rcu_store_fast(pp, v) __atomic_store_n((pp), (v), __ATOMIC_RELEASE)
#else
#define ossl_rcu_load_fast(pp, order) ossl_rcu_load((void **)(pp), (order))
/* ossl_rcu_assign_uptr() wants the address of the pointer to store */
#define ossl_rcu_store_fast(pp, v) \
    ossl_rcu_assign_uptr((void **)(pp), &(void *) { (void *)(v) })
#endif

/*
 * The RCU lock, for the read side and the grace period that a removal
 * needs. It is what libssl has in place of the CRYPTO_RCU_LOCK of
 * internal/rcu.h.
 *
 *     OSSL_RCU_LOCK_FAST lock;
 *     unsigned int token;
 *
 *     if (!ossl_rcu_lock_init_fast(&lock))        once
 *         there is no such lock in this build
 *
 *     reader:
 *         ossl_rcu_read_lock_fast(&lock, &token);
 *         load pointers and use what they lead to
 *         ossl_rcu_read_unlock_fast(&lock, token);
 *     writer, under the writers' own lock:
 *         take an object out
 *         ossl_synchronize_rcu_fast(&lock);
 *         free the object, or change it
 *
 * ossl_rcu_lock_init_fast() returns 0 in a build with threads where the
 * atomic operations that the lock is made of do not make one:
 *
 * - they would have to take a lock themselves, and could then fail: the
 *   build has neither the builtins nor atomic operations of the platform;
 * - they are those of Solaris, atomic_ops(3C), which are not promised to
 *   order anything but the variable they update. See below.
 *
 * That depends on the build only, not on |lock|: it returns
 * OSSL_RCU_HAVE_LOCK_FAST, which is 1 or 0 for the preprocessor as well. The
 * caller then keeps its readers out by a lock of its own, as it would
 * without RCU, and calls none of the other functions: they would count no
 * reader and wait for none. A build with assertions stops a caller that
 * does. Where it returns 1 nothing here can fail, and there is nothing to
 * free.
 *
 * When ossl_synchronize_rcu_fast() returns, every reader that was on the
 * read side when it was called has left it, and a reader that enters the
 * read side afterwards sees everything the writer wrote before the call.
 *
 * What it does not do, compared to the CRYPTO_RCU_LOCK:
 *
 * - It has no write side. The writers serialise among themselves by a lock
 *   of their own, and one of them at a time calls
 *   ossl_synchronize_rcu_fast().
 * - It has no callbacks: the writer waits and then frees.
 * - It keeps nothing per thread. The reader carries |token| from the lock to
 *   the unlock instead, and may hand both to another thread.
 *
 * A reader never waits for a writer. The read side must be short: a writer
 * waits for it by spinning, as ossl_synchronize_rcu() does.
 *
 * How it works. A reader counts itself in on one of two counters, the one
 * that |idx| names, and then looks at |idx| again; if that has changed it
 * counts itself out and starts over. The writer changes |idx| and then waits
 * for the counter it has turned away from to read zero. Both store before
 * they load and all of it is sequentially consistent, so one of the two sees
 * the other: either the writer finds the reader counted in and waits for it,
 * or the reader finds |idx| changed and so is a reader that came after the
 * writer. New readers use the other counter, which is why the writer's wait
 * ends however many readers keep coming.
 *
 * The lock asks one more thing of the three operations it is made of: they
 * must order the reader's and the writer's accesses to what the lock
 * protects as well, which are not atomic. The reader's last read of an
 * object must come before the writer can see its count gone, and what the
 * writer does to the object afterwards must come after that. The builtins
 * give this: a sequentially consistent store or update is also a release of
 * what its thread did before it, and a load or update an acquire for what
 * its thread does next.
 *
 * Without the builtins the three operations are calls of the public
 * CRYPTO_atomic_add64(), which also serves as the load by adding zero, and
 * CRYPTO_atomic_store(), with no lock to fall back on. Where
 * ossl_rcu_lock_init_fast() returns 1 they need none: they are the
 * Interlocked functions of Windows, each of which is a full memory barrier.
 * The atomic operations of Solaris are not among them. They make the update
 * visible to every processor, but where the processor may reorder stores,
 * atomic_ops(3C) leaves the order of the accesses to other variables to
 * membar_ops(3C), so nothing would keep the reader's last read ahead of its
 * count.
 *
 * Without threads the three are plain code, and the builtins are not used
 * even where the compiler has them: a reader and a writer are then the same
 * thread, one after the other.
 */

/*
 * Whether this build has the lock: what ossl_rcu_lock_init_fast() returns.
 * The CRYPTO_atomic_ functions do without a lock, and are not those of
 * Solaris, which do not order enough; or there are no threads. The builtins
 * are among the lockless.
 */
#if defined(OSSL_RCU_FAST_NO_THREADS_) \
    || (defined(OSSL_ATOMICS_LOCKLESS) && !defined(OSSL_USE_SOLARIS_ATOMICS))
#define OSSL_RCU_HAVE_LOCK_FAST 1
#else
#define OSSL_RCU_HAVE_LOCK_FAST 0
#endif

/*
 * The type of the counters. With the builtins it is a word the size of a
 * pointer, which the processor updates atomically wherever the builtins load
 * pointers inline: a uint64_t is not that on every 32-bit target, and the
 * compiler then calls __atomic_ functions of libatomic, which not every
 * platform has (i386, as DJGPP builds it). Without threads it is the same
 * word. Otherwise it is what CRYPTO_atomic_add64() takes.
 */
#if defined(OSSL_RCU_FAST_NO_THREADS_) || defined(OSSL_USE_GCC_ATOMICS)
typedef size_t ossl_rcu_lock_word_;
#else
typedef uint64_t ossl_rcu_lock_word_;
#endif

typedef struct ossl_rcu_lock_fast_st {
    /* The readers on the read side, by the |idx| they found */
    ossl_rcu_lock_word_ users[2];
    /* The counter for new readers: 0 or 1. Written by the writer only. */
    ossl_rcu_lock_word_ idx;
} OSSL_RCU_LOCK_FAST;

/*
 * The three operations: add to a counter, load and store. Without the
 * builtins the calls cannot fail where ossl_rcu_lock_init_fast() returned 1,
 * and no other caller gets here: the functions of the lock assert that.
 */
static ossl_unused ossl_inline void
ossl_rcu_lock_add_(ossl_rcu_lock_word_ *p, ossl_rcu_lock_word_ v)
{
#if defined(OSSL_RCU_FAST_NO_THREADS_)
    *p += v;
#elif defined(OSSL_USE_GCC_ATOMICS)
    (void)__atomic_add_fetch(p, v, __ATOMIC_SEQ_CST);
#else
    uint64_t ret;

    (void)CRYPTO_atomic_add64(p, v, &ret, NULL);
#endif
}

static ossl_unused ossl_inline ossl_rcu_lock_word_
ossl_rcu_lock_get_(ossl_rcu_lock_word_ *p)
{
#if defined(OSSL_RCU_FAST_NO_THREADS_)
    return *p;
#elif defined(OSSL_USE_GCC_ATOMICS)
    return __atomic_load_n(p, __ATOMIC_SEQ_CST);
#else
    uint64_t ret = 0;

    /*
     * An add of zero, not CRYPTO_atomic_load(): the load is then an atomic
     * update as the other two are, whatever the platform makes of a load,
     * and the three are ordered among themselves.
     */
    (void)CRYPTO_atomic_add64(p, 0, &ret, NULL);
    return ret;
#endif
}

static ossl_unused ossl_inline void
ossl_rcu_lock_set_(ossl_rcu_lock_word_ *p, ossl_rcu_lock_word_ v)
{
#if defined(OSSL_RCU_FAST_NO_THREADS_)
    *p = v;
#elif defined(OSSL_USE_GCC_ATOMICS)
    __atomic_store_n(p, v, __ATOMIC_SEQ_CST);
#else
    (void)CRYPTO_atomic_store(p, v, NULL);
#endif
}

/*
 * For the tests only: what a reader runs between its look at |idx| and its
 * count. A writer has to get in there for the reader to start over, and
 * nothing gets a writer in there on demand: the two are a few instructions
 * apart. A test defines this before it includes this file, and runs a grace
 * period from it. Otherwise it is nothing.
 */
#ifndef OSSL_RCU_LOCK_FAST_READER_HOOK_
#define OSSL_RCU_LOCK_FAST_READER_HOOK_(lock) ((void)0)
#endif

static ossl_unused ossl_inline int
ossl_rcu_lock_init_fast(OSSL_RCU_LOCK_FAST *lock)
{
    lock->users[0] = lock->users[1] = 0;
    lock->idx = 0;
    return OSSL_RCU_HAVE_LOCK_FAST;
}

static ossl_unused ossl_inline void
ossl_rcu_read_lock_fast(OSSL_RCU_LOCK_FAST *lock, unsigned int *token)
{
    ossl_rcu_lock_word_ idx;

    /* There is no lock where ossl_rcu_lock_init_fast() returned 0 */
    if (!ossl_assert(OSSL_RCU_HAVE_LOCK_FAST)) {
        *token = 0;
        return;
    }
    for (;;) {
        idx = ossl_rcu_lock_get_(&lock->idx);
        OSSL_RCU_LOCK_FAST_READER_HOOK_(lock);
        ossl_rcu_lock_add_(&lock->users[idx], 1);
        if (ossl_rcu_lock_get_(&lock->idx) == idx)
            break;
        /* A writer got in between: count out again */
        ossl_rcu_lock_add_(&lock->users[idx], (ossl_rcu_lock_word_)-1);
    }
    *token = (unsigned int)idx;
}

static ossl_unused ossl_inline void
ossl_rcu_read_unlock_fast(OSSL_RCU_LOCK_FAST *lock, unsigned int token)
{
    if (!ossl_assert(OSSL_RCU_HAVE_LOCK_FAST))
        return;
    ossl_rcu_lock_add_(&lock->users[token], (ossl_rcu_lock_word_)-1);
}

static ossl_unused ossl_inline void
ossl_synchronize_rcu_fast(OSSL_RCU_LOCK_FAST *lock)
{
    ossl_rcu_lock_word_ old;

    if (!ossl_assert(OSSL_RCU_HAVE_LOCK_FAST))
        return;
    /*
     * Only the serialised writers write |idx|, but without the builtins the
     * readers' load of it is an add of zero, so it is loaded as they do.
     */
    old = ossl_rcu_lock_get_(&lock->idx);
    ossl_rcu_lock_set_(&lock->idx, old ^ 1);
    while (ossl_rcu_lock_get_(&lock->users[old]) != 0)
        continue;
}

#endif /* OSSL_INTERNAL_RCU_FAST_H */
