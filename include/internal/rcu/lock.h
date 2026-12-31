/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_INTERNAL_RCU_LOCK_H)
#define OSSL_INTERNAL_RCU_LOCK_H

#include <stdint.h>
#include <openssl/crypto.h>
#include "internal/common.h"
#include "internal/threads_common.h"
#include "internal/rcu.h"
#include "internal/rcu/ptr.h"

/**
 * @def OSSL_RCU_LOCK_FAST_POLLS_COUNT
 * @brief How many times ossl_synchronize_rcu_fast() polls a counter of
 * readers before it sleeps between the polls.
 *
 * The polls are for the readers that are about to leave the read side: a
 * writer that waits for those returns without a sleep. A reader that is
 * still there after this many polls is most likely not running, and to poll
 * on would keep a processor busy until it is scheduled again. A higher count
 * has the writer spin for longer before it gives the processor up. A lower
 * one has it sleep, for OSSL_RCU_LOCK_FAST_SLEEP_MS at least, for readers
 * that were about to leave.
 */
#define OSSL_RCU_LOCK_FAST_POLLS_COUNT 10000

/**
 * @def OSSL_RCU_LOCK_FAST_SLEEP_MS
 * @brief How long ossl_synchronize_rcu_fast() sleeps between two polls, in
 * milliseconds, once it has polled OSSL_RCU_LOCK_FAST_POLLS_COUNT times.
 *
 * The shortest sleep that OSSL_sleep() has. It is the step in which a writer
 * finds out that a reader which was not running has left: a longer sleep
 * wakes the writer less often and delays it by more.
 */
#define OSSL_RCU_LOCK_FAST_SLEEP_MS 1

/*
 * The RCU lock, for the read side and the grace period that a removal
 * needs: what libssl has in place of the CRYPTO_RCU_LOCK of internal/rcu.h.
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
 * The rules:
 *
 * - ossl_rcu_lock_init_fast() returns 0 where the build has no such lock.
 *   The other three functions must not be called then: they end the process
 *   with OPENSSL_assert(), in every build. To go on would be worse: no
 *   reader would be counted and none waited for, and a writer would free
 *   what a reader still uses.
 * - The lock does not serialise writers. Only one thread at a time may be in
 *   ossl_synchronize_rcu_fast(), so callers hold a lock of their own for it.
 * - ossl_synchronize_rcu_fast() returns when every reader that was on the
 *   read side at the call has left. It can sleep. It must not be called from
 *   the read side, where it would wait for its own caller.
 * - Readers never wait, and may nest. Each unlock takes the token that its
 *   lock gave.
 * - No code that is built into the FIPS provider includes this header. The
 *   provider has no OSSL_sleep() for ossl_synchronize_rcu_fast(), and the
 *   header would become one of the provider's sources. The pointer loads and
 *   stores are in internal/rcu/ptr.h for that reason.
 */

/**
 * @def OSSL_RCU_HAVE_LOCK_FAST
 * @brief Whether this build has the lock, 1 or 0: what
 * ossl_rcu_lock_init_fast() returns.
 *
 * There are no threads, or the builtins are used inline, or Windows has
 * the 64-bit Interlocked functions (OSSL_USE_INTERLOCKEDOR64). No other
 * build has an add, a load and a store that this header can use inline and
 * that are sequentially consistent, which the lock needs of them.
 */
#if defined(OSSL_RCU_FAST_NO_THREADS_) || defined(OSSL_RCU_FAST_BUILTINS_) \
    || defined(OSSL_USE_INTERLOCKEDOR64)
#define OSSL_RCU_HAVE_LOCK_FAST 1
#else
#define OSSL_RCU_HAVE_LOCK_FAST 0
#endif /* defined(OSSL_RCU_FAST_NO_THREADS_) || defined(OSSL_RCU_FAST_BUILTINS_) || defined(OSSL_USE_INTERLOCKEDOR64) */

/**
 * @typedef ossl_rcu_lock_word_
 * @brief The type of the counters of an OSSL_RCU_LOCK_FAST.
 *
 * With the builtins inline it is a word the size of a pointer, which the
 * processor updates atomically wherever they load pointers inline: a uint64_t
 * is not that on every 32-bit target, and the compiler then calls __atomic_
 * functions of libatomic, which not every platform has (i386, as DJGPP
 * builds it). Without threads it is the same word. Otherwise it is what
 * the 64-bit Interlocked functions take.
 */
#if defined(OSSL_RCU_FAST_NO_THREADS_) || defined(OSSL_RCU_FAST_BUILTINS_)
typedef size_t ossl_rcu_lock_word_;
#else
typedef uint64_t ossl_rcu_lock_word_;
#endif /* defined(OSSL_RCU_FAST_NO_THREADS_) || defined(OSSL_RCU_FAST_BUILTINS_) */

/**
 * @struct ossl_rcu_lock_fast_st
 * @brief The RCU lock that libssl can use: two counters of readers, and
 * which of the two the new readers count on.
 *
 * Set up with ossl_rcu_lock_init_fast(). It owns nothing, so there is
 * nothing to free. The comment above has how it is used, and the rules.
 */
typedef struct ossl_rcu_lock_fast_st {
    /** The readers on the read side, by the |idx| they found */
    ossl_rcu_lock_word_ users[2];
    /** The counter for new readers: 0 or 1. Written by the writer only. */
    ossl_rcu_lock_word_ idx;
} OSSL_RCU_LOCK_FAST;

/*
 * The three operations: add to a counter, load and store. All three are
 * sequentially consistent, here and not by way of another file. The lock
 * needs one order of a reader's count and its next load of |idx| against a
 * writer's store of |idx| and its next load of the count: an acquire and a
 * release do not give that. Where the build has no lock the three do
 * nothing, and are not reached: the functions of the lock end the process
 * first, with OPENSSL_assert().
 */

/**
 * @brief Add to a counter of an OSSL_RCU_LOCK_FAST, atomically.
 * @param p the counter
 * @param v what to add: 1 for a reader that comes, and
 *        (ossl_rcu_lock_word_)-1 for one that leaves
 */
static ossl_unused ossl_inline void
ossl_rcu_lock_add_(ossl_rcu_lock_word_ *p, ossl_rcu_lock_word_ v)
{
#if defined(OSSL_RCU_FAST_NO_THREADS_)
    *p += v;
#elif defined(OSSL_RCU_FAST_BUILTINS_)
    (void)__atomic_add_fetch(p, v, __ATOMIC_SEQ_CST);
#elif defined(OSSL_USE_INTERLOCKEDOR64)
    (void)InterlockedAdd64((LONG64 volatile *)p, (LONG64)v);
#else
    (void)p;
    (void)v;
#endif /* defined(OSSL_RCU_FAST_NO_THREADS_) */
}

/**
 * @brief Load a counter of an OSSL_RCU_LOCK_FAST, atomically.
 * @param p the counter
 * @returns its value
 */
static ossl_unused ossl_inline ossl_rcu_lock_word_
ossl_rcu_lock_get_(ossl_rcu_lock_word_ *p)
{
#if defined(OSSL_RCU_FAST_NO_THREADS_)
    return *p;
#elif defined(OSSL_RCU_FAST_BUILTINS_)
    return __atomic_load_n(p, __ATOMIC_SEQ_CST);
#elif defined(OSSL_USE_INTERLOCKEDOR64)
    /*
     * A load that writes nothing wherever there is one that is ordered after
     * the interlocked update before it: readers then do not write to |idx|,
     * and a writer that polls does not write to a counter.
     */
#if (defined(_M_X64) || defined(__x86_64__)) \
    && !defined(_M_ARM64EC) && !defined(__arm64ec__)
    /* Every interlocked update is a full barrier on x86-64 */
    ossl_rcu_lock_word_ ret = *(ossl_rcu_lock_word_ volatile *)p;

#if defined(_MSC_VER)
    /* Keep the load ordered as an acquire even with /volatile:iso */
    _ReadWriteBarrier();
#elif defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" ::: "memory");
#else
    MemoryBarrier();
#endif /* defined(_MSC_VER) */
    return ret;
#elif defined(_WIN64)
    /*
     * Order both sides of the load on ARM64 / ARM64EC without writing to the
     * cache line: the leading barrier orders after a prior interlocked update,
     * and the trailing barrier gives the acquire needed by the caller.
     */
    ossl_rcu_lock_word_ ret;

    MemoryBarrier();
    ret = *(ossl_rcu_lock_word_ volatile *)p;
    MemoryBarrier();
    return ret;
#else
    /* A 64-bit load is two loads on a 32-bit processor: an or of zero */
    return (ossl_rcu_lock_word_)InterlockedOr64((LONG64 volatile *)p, 0);
#endif /* (defined(_M_X64) || defined(__x86_64__)) && !defined(_M_ARM64EC) && !defined(__arm64ec__) */
#else
    (void)p;
    return 0;
#endif /* defined(OSSL_RCU_FAST_NO_THREADS_) */
}

/**
 * @brief Store to a counter of an OSSL_RCU_LOCK_FAST, atomically.
 * @param p the counter
 * @param v the value to store
 */
static ossl_unused ossl_inline void
ossl_rcu_lock_set_(ossl_rcu_lock_word_ *p, ossl_rcu_lock_word_ v)
{
#if defined(OSSL_RCU_FAST_NO_THREADS_)
    *p = v;
#elif defined(OSSL_RCU_FAST_BUILTINS_)
    __atomic_store_n(p, v, __ATOMIC_SEQ_CST);
#elif defined(OSSL_USE_INTERLOCKEDOR64)
    (void)InterlockedExchange64((LONG64 volatile *)p, (LONG64)v);
#else
    (void)p;
    (void)v;
#endif /* defined(OSSL_RCU_FAST_NO_THREADS_) */
}

/**
 * @brief Set up an RCU lock, with no reader on it.
 *
 * Nothing is allocated and nothing can fail. The result says whether the
 * build has such a lock at all, so the caller must look at it.
 *
 * @param lock the lock to set up
 * @returns 1 if this build has the lock and 0 if it has not, which is
 *          OSSL_RCU_HAVE_LOCK_FAST. After 0 the other functions of the lock
 *          must not be called, and the caller needs a lock of another kind.
 */
__owur static ossl_unused ossl_inline int
ossl_rcu_lock_init_fast(OSSL_RCU_LOCK_FAST *lock)
{
    lock->users[0] = lock->users[1] = 0;
    lock->idx = 0;
    return OSSL_RCU_HAVE_LOCK_FAST;
}

/**
 * @brief Enter the read side of an RCU lock.
 *
 * Never waits, and may nest. What the caller loads with ossl_rcu_load_fast()
 * from here to the matching ossl_rcu_read_unlock_fast() is not freed or
 * changed meanwhile by a writer that waits with ossl_synchronize_rcu_fast()
 * first. Where ossl_rcu_lock_init_fast() returned 0 this ends the process
 * with OPENSSL_assert(), in every build.
 *
 * @param lock the lock
 * @param token where to store the token that the matching
 *        ossl_rcu_read_unlock_fast() takes
 */
static ossl_unused ossl_inline void
ossl_rcu_read_lock_fast(OSSL_RCU_LOCK_FAST *lock, unsigned int *token)
{
    ossl_rcu_lock_word_ idx;

    /*
     * There is no lock where ossl_rcu_lock_init_fast() returned 0, and a
     * reader that went on would be protected by nothing.
     */
    OPENSSL_assert(OSSL_RCU_HAVE_LOCK_FAST);
    for (;;) {
        idx = ossl_rcu_lock_get_(&lock->idx);
        ossl_rcu_lock_add_(&lock->users[idx], 1);
        if (ossl_rcu_lock_get_(&lock->idx) == idx)
            break;
        /* A writer got in between: count out again */
        ossl_rcu_lock_add_(&lock->users[idx], (ossl_rcu_lock_word_)-1);
    }
    *token = (unsigned int)idx;
}

/**
 * @brief Leave the read side of an RCU lock.
 *
 * Never waits. Where ossl_rcu_lock_init_fast() returned 0 this ends the
 * process with OPENSSL_assert(), in every build.
 *
 * @param lock the lock
 * @param token the token that the matching ossl_rcu_read_lock_fast() stored
 */
static ossl_unused ossl_inline void
ossl_rcu_read_unlock_fast(OSSL_RCU_LOCK_FAST *lock, unsigned int token)
{
    OPENSSL_assert(OSSL_RCU_HAVE_LOCK_FAST);
    ossl_rcu_lock_add_(&lock->users[token], (ossl_rcu_lock_word_)-1);
}

/**
 * @brief Wait for a grace period: until every reader that was on the read
 * side of an RCU lock at the call has left it.
 *
 * For a writer that has taken an object out of what the readers walk, before
 * it frees the object or changes it. The readers that come after the call
 * count on the other counter and are not waited for.
 *
 * It polls the counter OSSL_RCU_LOCK_FAST_POLLS_COUNT times and then sleeps
 * for OSSL_RCU_LOCK_FAST_SLEEP_MS between the polls, so it can sleep. Only
 * one thread at a time may be in it, so callers hold a lock of their own.
 * It must not be called from the read side, where it would wait for its own
 * caller. Where ossl_rcu_lock_init_fast() returned 0 this ends the process
 * with OPENSSL_assert(), in every build: to return without having waited
 * would let the caller free what a reader still uses.
 *
 * @param lock the lock
 */
static ossl_unused ossl_inline void
ossl_synchronize_rcu_fast(OSSL_RCU_LOCK_FAST *lock)
{
    ossl_rcu_lock_word_ old;
    unsigned int polls = 0;

    OPENSSL_assert(OSSL_RCU_HAVE_LOCK_FAST);
    /* Only the serialised writers write |idx|; it is loaded as readers do */
    old = ossl_rcu_lock_get_(&lock->idx);
    ossl_rcu_lock_set_(&lock->idx, old ^ 1);
    while (ossl_rcu_lock_get_(&lock->users[old]) != 0) {
        if (polls < OSSL_RCU_LOCK_FAST_POLLS_COUNT)
            polls++;
        else
            OSSL_sleep(OSSL_RCU_LOCK_FAST_SLEEP_MS);
    }
}

#endif /* !defined(OSSL_INTERNAL_RCU_LOCK_H) */
