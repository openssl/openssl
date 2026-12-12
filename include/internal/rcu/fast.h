/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_INTERNAL_RCU_FAST_H)
#define OSSL_INTERNAL_RCU_FAST_H

#include <stdint.h>
#include <openssl/crypto.h>
#include "internal/common.h"
#include "internal/threads_common.h"
#include "internal/rcu.h"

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
 * The RCU primitives that both libcrypto and libssl can use: a load and a
 * store of a pointer, and an RCU lock for the read side and the grace
 * period: the building blocks for lists and tables that readers walk
 * without a lock.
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
 * @def ossl_rcu_load_fast(pp, order)
 * @brief Load the pointer at |pp| with the memory order |order|, as
 * ossl_rcu_load() does.
 *
 * Inline without threads and where the compiler's atomic builtins are used
 * (OSSL_RCU_FAST_BUILTINS_), and ossl_rcu_load() otherwise. It gives a
 * void * either way, so that what compiles with the builtins compiles
 * without them as well.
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
#define ossl_rcu_load_fast(pp, order) \
    ((void *)__atomic_load_n((pp),    \
        (order) == OSSL_RCU_CONSUME ? __ATOMIC_CONSUME : __ATOMIC_ACQUIRE))
#define ossl_rcu_store_fast(pp, v) __atomic_store_n((pp), (v), __ATOMIC_RELEASE)
#else
#define ossl_rcu_load_fast(pp, order) ossl_rcu_load((void **)(pp), (order))
/* ossl_rcu_assign_uptr() wants the address of the pointer to store */
#define ossl_rcu_store_fast(pp, v) \
    ossl_rcu_assign_uptr((void **)(pp), &(void *) { (void *)(v) })
#endif /* defined(OSSL_RCU_FAST_NO_THREADS_) */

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
 */

/**
 * @def OSSL_RCU_HAVE_LOCK_FAST
 * @brief Whether this build has the lock, 1 or 0: what
 * ossl_rcu_lock_init_fast() returns.
 *
 * There are no threads, or the builtins are used inline, or the
 * CRYPTO_atomic_ functions do without a lock, which is so with the 64-bit
 * Interlocked functions of Windows. Those of Solaris do not order enough.
 * With the builtins but no always lock-free pointer, CRYPTO_atomic_add64()
 * needs a lock for a uint64_t as well, and there is none to give it.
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
 * CRYPTO_atomic_add64() takes.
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
 * The three operations: add to a counter, load and store. Without the
 * builtins the calls cannot fail where ossl_rcu_lock_init_fast() returned 1,
 * and no other caller gets here: the functions of the lock see to that with
 * OPENSSL_assert().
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
#else
    uint64_t ret;

    (void)CRYPTO_atomic_add64(p, v, &ret, NULL);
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
#else
    uint64_t ret = 0;

    /*
     * An add of zero, not CRYPTO_atomic_load(): the load is then an atomic
     * update as the other two are, whatever the platform makes of a load,
     * and the three are ordered among themselves.
     */
    (void)CRYPTO_atomic_add64(p, 0, &ret, NULL);
    return ret;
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
#else
    (void)CRYPTO_atomic_store(p, v, NULL);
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
    /*
     * Only the serialised writers write |idx|, but without the builtins the
     * readers' load of it is an add of zero, so it is loaded as they do.
     */
    old = ossl_rcu_lock_get_(&lock->idx);
    ossl_rcu_lock_set_(&lock->idx, old ^ 1);
    while (ossl_rcu_lock_get_(&lock->users[old]) != 0) {
        if (polls < OSSL_RCU_LOCK_FAST_POLLS_COUNT)
            polls++;
        else
            OSSL_sleep(OSSL_RCU_LOCK_FAST_SLEEP_MS);
    }
}

#endif /* !defined(OSSL_INTERNAL_RCU_FAST_H) */
