/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/e_os.h"
#include "internal/dgram_demux.h"
#include "internal/thread_arch.h"
#include "internal/common.h"
#include "internal/atomic.h"
#include <openssl/err.h>
#include <string.h>

#if !defined(OPENSSL_NO_QUIC) || !defined(OPENSSL_NO_DTLS)

/* URXE_DEMUX_STATE_* are defined in dgram_demux.h */

#define DEMUX_DEFAULT_MTU 1500
#define DEMUX_MIN_INITIAL_DGRAM_LEN 1200
/* No UDP datagram is longer, so no receive buffer needs to be. */
#define DEMUX_MAX_MTU 65535

struct dgram_demux_st {
    /*
     * The underlying transport BIO with datagram semantics. Protected by
     * recv_mutex, as are the three fields that follow it.
     */
    BIO *net_bio;

    /*
     * Our current understanding of the upper bound on an incoming datagram size
     * in bytes.
     */
    size_t mtu;

    /* The datagram_id to use for the next datagram we receive. */
    uint64_t next_datagram_id;

    /* Whether to use local address support. */
    char use_local_addr;

    /* Time retrieval callback. */
    OSSL_TIME (*now)(void *arg);
    void *now_arg;

    /* The default packet handler, if any. */
    ossl_dgram_demux_cb_fn *default_cb;
    ossl_dgram_demux_route_fn *route_cb;
    void *default_cb_arg;

    /*
     * The receive reserve: the URXEs the next network read receives into, at
     * most one batch of them. A read moves the ones it filled to the pending
     * list, or straight to the batch being dispatched, and the next read tops
     * the reserve up again from the free list. Only the receive path touches
     * it, so a URXE is returned to the free list without waiting for a read
     * in progress. Protected by recv_mutex.
     *
     * A URXE's peer and local addresses are cleared when it enters the
     * reserve (dgram_demux_rx_add()), not before each read. A read writes
     * the addresses of the datagrams it returns and of no other, and those
     * URXEs leave the reserve, so what stays behind is still clear.
     */
    DGRAM_URXE_LIST urx_rx;

    /*
     * List of URXEs which are filled with received encrypted data. These are
     * removed from this list as we invoke the callbacks for each of them. They
     * are then not on any list managed by us; we forget about them until our
     * user calls ossl_dgram_demux_release_urxe to return the URXE to us, at
     * which point we add it to the free list. Protected by pend_mutex.
     */
    DGRAM_URXE_LIST urx_pending;

    /* Whether internal locking is required */
    char require_mutex;

    /* Maximum URXEs cached on the free list; 0 means unbounded. */
    size_t max_free_urxe;

    /*
     * Used only if require_mutex is set.
     *
     * recv_mutex serialises the receive path: the network read itself, which
     * a BIO need not support from two threads at once, and the state it works
     * on. It is held across the read, a system call, and never while a
     * handler is called. Apart from the receive path only the calls that
     * change what it works on take it: setting the BIO or the MTU, and
     * injecting a datagram.
     *
     * pend_mutex protects the pending list. It is held for a few list
     * operations at a time: never across a network read or a handler, and
     * never together with recv_mutex.
     *
     * Returning a URXE takes no lock, so it never waits for a network read,
     * whoever is making one. free_lock is only what the ossl_atomic_*_fast()
     * functions (internal/atomic.h) fall back to on a platform without the
     * compiler's atomic builtins; with them they are inline.
     */
    CRYPTO_MUTEX *recv_mutex;
    CRYPTO_MUTEX *pend_mutex;
    CRYPTO_RWLOCK *free_lock;

    /*
     * The four counts below are read without a lock, so always through the
     * ossl_atomic_*_fast() functions.
     *
     * num_pending is the length of the pending list, for a thread that only
     * asks whether it is empty. Written under pend_mutex.
     */
    int num_pending;

    /*
     * rx_others is the number of threads that hold recv_mutex, or wait for
     * it, for something other than a network read. rx_others_gen counts the
     * times a thread has added itself to rx_others and never goes down. Such
     * a thread adds itself to both before it takes the lock, which lets a
     * pump that finds the lock taken tell whether the holder is reading the
     * network (demux_lock_recv_to_read()).
     */
    int rx_others;
    int rx_others_gen;

    /*
     * rx_skips counts the pumps that have left the network to the thread
     * that was reading it, and never goes down. A reader that finds it
     * changed since it took recv_mutex reads again, for a datagram that came
     * in too late for its own read. It is only compared for equality, so it
     * may wrap.
     */
    int rx_skips;

    /*
     * The free list: URXEs which are not currently in use (i.e., not filled
     * with unconsumed data), the ones our user has returned to us. They
     * refill the receive reserve.
     *
     * It is a stack, linked through the next pointer of the URXE's list
     * member, and it has no lock. Any thread pushes, with a compare-and-swap
     * of urx_free. Only the receive path takes URXEs off it, under
     * recv_mutex, so there is one taker at a time: a URXE it has seen on the
     * stack stays there, on top of the same URXEs, until the taker removes it
     * itself. A compare-and-swap that finds the head unchanged has therefore
     * missed nothing (no ABA problem).
     *
     * num_free counts the URXEs on the stack and those about to be pushed. A
     * thread adds to it before it pushes, and does not push what would take
     * it past max_free_urxe, so the limit holds at any moment.
     */
    void *urx_free;
    int num_free;
};

/*
 * The datagrams of one network read while a thread routes them. Its owner
 * alone touches it: the thread that pumped it, and the route handler that
 * thread calls. |yielded| is set when the handler gave the rest of it back.
 */
struct dgram_demux_batch_st {
    DGRAM_URXE_LIST urxes;
    int yielded;
};

/*
 * Take recv_mutex if it is free; 1 if taken. A build without threads has no
 * mutex to take, and nobody to wait for.
 */
static ossl_inline int demux_try_lock_recv(DGRAM_DEMUX *demux)
{
    return demux->recv_mutex == NULL
        || ossl_crypto_mutex_try_lock(demux->recv_mutex);
}

/*
 * Take recv_mutex for something other than a network read, counted in
 * rx_others, and then in rx_others_gen, before that. Returns whether it was
 * counted in rx_others, for the unlock.
 */
static ossl_inline int demux_lock_recv_other(DGRAM_DEMUX *demux)
{
    int val, counted;

    if (!demux->require_mutex)
        return 0;

    counted = ossl_atomic_add_int_fast(&demux->rx_others, 1, &val,
        demux->free_lock);
    (void)ossl_atomic_add_int_fast(&demux->rx_others_gen, 1, &val,
        demux->free_lock);
    ossl_crypto_mutex_lock(demux->recv_mutex);
    return counted;
}

static ossl_inline void demux_unlock_recv_other(DGRAM_DEMUX *demux,
    int counted)
{
    int val;

    if (!demux->require_mutex)
        return;

    ossl_crypto_mutex_unlock(demux->recv_mutex);
    if (counted)
        (void)ossl_atomic_add_int_fast(&demux->rx_others, -1, &val,
            demux->free_lock);
}

/*
 * Take recv_mutex to read the network. Returns 1 with the lock held and 0,
 * without it, if the network is left to the thread that holds the lock: that
 * thread is reading it, and has been told to read again when it is done.
 *
 * Is the holder reading? One that is not has added itself to rx_others, and
 * to rx_others_gen after that, before it took the lock. If it did so before
 * we read the two, rx_others was not zero, as it leaves only after it
 * unlocks. If it did so later, rx_others_gen has moved by the time the
 * try-lock has failed. We wait for such a holder, which is done in a moment.
 *
 * A holder that reads may be past its read already, and what has come in
 * since is ours to read, or the caller is told that nothing is available
 * while a datagram waits with no thread about to read it. So we add
 * ourselves to rx_skips and try the lock once more. If it is still taken by
 * a reader, that reader either took it after we were called, and its read is
 * as late as ours would be, or it has held it since before we added
 * ourselves, and finds rx_skips changed when it unlocks.
 *
 * A count that cannot be read or written has us wait for the lock.
 */
static int demux_lock_recv_to_read(DGRAM_DEMUX *demux)
{
    int gen, gen2, others, val, counted = 0;

    for (;;) {
        if (!ossl_atomic_load_int_fast(&demux->rx_others_gen, &gen,
                demux->free_lock)
            || !ossl_atomic_load_int_fast(&demux->rx_others, &others,
                demux->free_lock))
            break;
        if (demux_try_lock_recv(demux))
            return 1;
        if (others != 0
            || !ossl_atomic_load_int_fast(&demux->rx_others_gen, &gen2,
                demux->free_lock))
            break;
        if (gen2 != gen)
            continue;

        /* The holder is reading */
        if (counted)
            return 0;
        if (!ossl_atomic_add_int_fast(&demux->rx_skips, 1, &val,
                demux->free_lock))
            break;
        counted = 1;
    }

    ossl_crypto_mutex_lock(demux->recv_mutex);
    return 1;
}

/*
 * The current value of rx_skips in |*skips|. Returns 0 if it cannot be read,
 * in which case no pump has added itself to it either.
 */
static ossl_inline int demux_rx_skips(DGRAM_DEMUX *demux, int *skips)
{
    return ossl_atomic_load_int_fast(&demux->rx_skips, skips,
        demux->free_lock);
}

static ossl_inline void demux_lock_pend(DGRAM_DEMUX *demux)
{
    if (demux->require_mutex)
        ossl_crypto_mutex_lock(demux->pend_mutex);
}

static ossl_inline void demux_unlock_pend(DGRAM_DEMUX *demux)
{
    if (demux->require_mutex)
        ossl_crypto_mutex_unlock(demux->pend_mutex);
}

/*
 * Count |n| URXEs put on the pending list, or taken off it if negative.
 * Caller holds pend_mutex.
 */
static ossl_inline void demux_count_pending(DGRAM_DEMUX *demux, int n)
{
    int val;

    if (demux->require_mutex)
        (void)ossl_atomic_add_int_fast(&demux->num_pending, n, &val,
            demux->free_lock);
}

/*
 * Is the pending list not empty? Called without pend_mutex. A failure to
 * find out reads as yes, which has the caller look under the lock.
 */
static ossl_inline int demux_any_pending(DGRAM_DEMUX *demux)
{
    int val;

    if (!demux->require_mutex)
        return ossl_list_urxe_head(&demux->urx_pending) != NULL;

    return !ossl_atomic_load_int_fast(&demux->num_pending, &val,
               demux->free_lock)
        || val != 0;
}

/*
 * Replace the head of the free list with |head| if it is still |*expect|.
 * Returns 1 if it was replaced and 0, with the current head in |*expect|, if
 * it was not; -1 if ossl_atomic_cmp_exch_ptr_fast() could not take its lock.
 */
static ossl_inline int demux_free_swap_head(DGRAM_DEMUX *demux, void **expect,
    void *head)
{
    int lock_failed;

    if (!demux->require_mutex) {
        if (demux->urx_free != *expect) {
            *expect = demux->urx_free;
            return 0;
        }
        demux->urx_free = head;
        return 1;
    }

    if (ossl_atomic_cmp_exch_ptr_fast(&demux->urx_free, expect, head,
            demux->free_lock, &lock_failed))
        return 1;

    return lock_failed ? -1 : 0;
}

/* Add |n| to the count of free URXEs. Returns 0 on failure to take a lock. */
static ossl_inline int demux_free_count(DGRAM_DEMUX *demux, int n, int *num)
{
    if (demux->require_mutex)
        return ossl_atomic_add_int_fast(&demux->num_free, n, num,
            demux->free_lock);

    *num = demux->num_free += n;
    return 1;
}

/* List management helpers */
void ossl_dgram_urxe_remove(DGRAM_URXE_LIST *l, DGRAM_URXE *e)
{
    ossl_list_urxe_remove(l, e);
}

void ossl_dgram_urxe_insert_head(DGRAM_URXE_LIST *l, DGRAM_URXE *e)
{
    ossl_list_urxe_insert_head(l, e);
}

void ossl_dgram_urxe_insert_tail(DGRAM_URXE_LIST *l, DGRAM_URXE *e)
{
    ossl_list_urxe_insert_tail(l, e);
}

DGRAM_DEMUX *ossl_dgram_demux_new(BIO *net_bio,
    int threadsafe,
    OSSL_TIME (*now)(void *arg),
    void *now_arg)
{
    DGRAM_DEMUX *demux;

    demux = OPENSSL_zalloc(sizeof(DGRAM_DEMUX));
    if (demux == NULL)
        return NULL;

    if (threadsafe) {
        demux->require_mutex = 1;
        demux->recv_mutex = ossl_crypto_mutex_new();
        demux->pend_mutex = ossl_crypto_mutex_new();
        demux->free_lock = CRYPTO_THREAD_lock_new();
#ifdef OPENSSL_THREADS
        if (demux->recv_mutex == NULL || demux->pend_mutex == NULL)
            goto err;
#endif
        if (demux->free_lock == NULL)
            goto err;
    }

    /* We update this if possible when we get a BIO. */
    demux->mtu = DEMUX_DEFAULT_MTU;
    demux->now = now;
    demux->now_arg = now_arg;

    ossl_dgram_demux_set_bio(demux, net_bio);

    return demux;

err:
    ERR_raise(ERR_LIB_SSL, ERR_R_CRYPTO_LIB);
    ossl_crypto_mutex_free(&demux->recv_mutex);
    ossl_crypto_mutex_free(&demux->pend_mutex);
    CRYPTO_THREAD_lock_free(demux->free_lock);
    OPENSSL_free(demux);
    return NULL;
}

static void dgram_demux_free_urxl(DGRAM_URXE_LIST *l)
{
    DGRAM_URXE *e, *enext;

    for (e = ossl_list_urxe_head(l); e != NULL; e = enext) {
        enext = ossl_list_urxe_next(e);
        ossl_list_urxe_remove(l, e);
        OPENSSL_free(e);
    }
}

void ossl_dgram_demux_free(DGRAM_DEMUX *demux)
{
    DGRAM_URXE *e, *enext;

    if (demux == NULL)
        return;

    /* Free all URXEs we are holding. */
    for (e = demux->urx_free; e != NULL; e = enext) {
        enext = e->ossl_list_urxe.next;
        OPENSSL_free(e);
    }
    dgram_demux_free_urxl(&demux->urx_rx);
    dgram_demux_free_urxl(&demux->urx_pending);

    if (demux->require_mutex) {
        ossl_crypto_mutex_free(&demux->recv_mutex);
        ossl_crypto_mutex_free(&demux->pend_mutex);
        CRYPTO_THREAD_lock_free(demux->free_lock);
    }

    OPENSSL_free(demux);
}

void ossl_dgram_demux_set_bio(DGRAM_DEMUX *demux, BIO *net_bio)
{
    long mtu = 0;
    int use_local_addr = 0, counted;

    if (net_bio != NULL) {
        /*
         * Try to determine our MTU if possible. The BIO is not required to
         * support this, in which case we remain at the last known MTU, or our
         * initial default.
         *
         * BIO_ctrl() returns zero or a negative value for a control the BIO
         * does not implement, so the result is examined as the long it is.
         * Converted to unsigned, -1 or -2 would pass for an MTU of about
         * 4 GiB, and every receive buffer is allocated at the MTU.
         */
        mtu = BIO_ctrl(net_bio, BIO_CTRL_DGRAM_GET_MTU, 0, NULL);
        if (mtu > DEMUX_MAX_MTU)
            mtu = DEMUX_MAX_MTU;

        use_local_addr = BIO_dgram_get_local_addr_cap(net_bio) > 0
            && BIO_dgram_set_local_addr_enable(net_bio, 1) > 0;
    }

    /* The receive path reads all three under its lock. */
    counted = demux_lock_recv_other(demux);
    demux->net_bio = net_bio;
    if (mtu >= DEMUX_MIN_INITIAL_DGRAM_LEN)
        demux->mtu = (size_t)mtu;
    if (use_local_addr)
        demux->use_local_addr = 1;
    demux_unlock_recv_other(demux, counted);
}

int ossl_dgram_demux_set_mtu(DGRAM_DEMUX *demux, unsigned int mtu)
{
    int counted;

    if (mtu < DEMUX_MIN_INITIAL_DGRAM_LEN)
        return 0;

    /* mtu is read under recv_mutex by the receive path. */
    counted = demux_lock_recv_other(demux);
    demux->mtu = mtu;
    demux_unlock_recv_other(demux, counted);
    return 1;
}

size_t ossl_dgram_demux_get_mtu(DGRAM_DEMUX *demux)
{
    size_t mtu;
    int counted;

    /* mtu is written under recv_mutex. */
    counted = demux_lock_recv_other(demux);
    mtu = demux->mtu;
    demux_unlock_recv_other(demux, counted);
    return mtu;
}

void ossl_dgram_demux_set_max_free_urxe(DGRAM_DEMUX *demux, size_t max_free)
{
    /* Read without a lock by whoever returns a URXE: set it before sharing. */
    demux->max_free_urxe = max_free;
}

size_t ossl_dgram_demux_get_free_list_len(DGRAM_DEMUX *demux)
{
    int n;

    if (!demux->require_mutex)
        return (size_t)demux->num_free;

    if (!ossl_atomic_load_int_fast(&demux->num_free, &n, demux->free_lock))
        return 0;

    /* A thread at the limit counts its URXE in before it counts it out. */
    if (demux->max_free_urxe != 0 && (size_t)n > demux->max_free_urxe)
        return demux->max_free_urxe;

    return (size_t)n;
}

void ossl_dgram_demux_set_default_handler(DGRAM_DEMUX *demux,
    ossl_dgram_demux_cb_fn *cb,
    void *cb_arg)
{
    demux->default_cb = cb;
    demux->route_cb = NULL;
    demux->default_cb_arg = cb_arg;
}

void ossl_dgram_demux_set_route_handler(DGRAM_DEMUX *demux,
    ossl_dgram_demux_route_fn *cb,
    void *cb_arg)
{
    demux->default_cb = NULL;
    demux->route_cb = cb;
    demux->default_cb_arg = cb_arg;
}

/*
 * Take back |num| URXEs that are on no list, chained from |first| to |last|
 * through their next pointers: cache them on the free list, or free those
 * that would take it past its limit. Takes no lock, and pushes the whole
 * chain with one compare-and-swap.
 */
static void dgram_demux_return_urxes(DGRAM_DEMUX *demux, DGRAM_URXE *first,
    DGRAM_URXE *last, int num)
{
    DGRAM_URXE *e;
    void *head;
    int total, ret, excess = num;

    /* Count them in first: what is counted has room on the list. */
    if (demux_free_count(demux, num, &total)) {
        excess = 0;
        if (demux->max_free_urxe != 0
            && (size_t)total > demux->max_free_urxe) {
            excess = (int)((size_t)total - demux->max_free_urxe);
            if (excess > num)
                excess = num;
            (void)demux_free_count(demux, -excess, &total);
        }
    }

    for (; excess > 0; excess--, num--) {
        e = first;
        first = e->ossl_list_urxe.next;
        OPENSSL_free(e);
    }

    if (num == 0)
        return;

    /* The head is only compared, never followed: a relaxed load would do. */
    if (!demux->require_mutex)
        head = demux->urx_free;
    else if (!ossl_atomic_load_ptr_fast(&demux->urx_free, &head,
                 demux->free_lock))
        goto err;

    do {
        last->ossl_list_urxe.next = head;
    } while ((ret = demux_free_swap_head(demux, &head, first)) == 0);

    if (ret > 0)
        return;

err:
    /* No lock to be had where there are no atomics: do not cache them. */
    (void)demux_free_count(demux, -num, &total);
    last->ossl_list_urxe.next = NULL;
    for (; first != NULL; first = e) {
        e = first->ossl_list_urxe.next;
        OPENSSL_free(first);
    }
}

/* Take back a single URXE that is on no list. */
static ossl_inline void dgram_demux_return_urxe(DGRAM_DEMUX *demux,
    DGRAM_URXE *e)
{
    e->demux_state = URXE_DEMUX_STATE_FREE;
    dgram_demux_return_urxes(demux, e, e, 1);
}

/*
 * Add a URXE to the tail of the receive reserve, with the addresses its last
 * datagram left in it cleared. This is done here, once for each use of the
 * URXE, because a read is offered the whole reserve and seldom fills it:
 * clearing before every read rewrote the addresses of a batch of URXEs under
 * recv_mutex to receive one datagram, or none. Caller holds recv_mutex.
 */
static void dgram_demux_rx_add(DGRAM_DEMUX *demux, DGRAM_URXE *e)
{
    BIO_ADDR_clear(&e->peer);
    BIO_ADDR_clear(&e->local);
    ossl_list_urxe_insert_tail(&demux->urx_rx, e);
}

/*
 * Move up to |num| URXEs from the free list to the tail of the receive
 * reserve and return how many there were. Caller holds recv_mutex, which
 * makes it the only taker.
 */
static size_t dgram_demux_take_free(DGRAM_DEMUX *demux, size_t num)
{
    DGRAM_URXE *e, *enext, *last;
    void *head = NULL, *rest = NULL;
    size_t n = 0, i;
    int ret, total;

    /*
     * The first swap succeeds on an empty stack, replacing nothing with
     * nothing, and fails on any other, which tells us its head. A later one
     * detaches the URXEs walked from that head, unless a thread has pushed
     * more on top meanwhile; then the walk starts again from the new head.
     * The walk reads URXEs that only the taker removes and nobody writes to.
     */
    while ((ret = demux_free_swap_head(demux, &head, rest)) == 0) {
        last = head;
        for (n = 1; n < num && last->ossl_list_urxe.next != NULL; n++)
            last = last->ossl_list_urxe.next;
        rest = last->ossl_list_urxe.next;
    }

    if (ret < 0 || n == 0)
        return 0;

    (void)demux_free_count(demux, -(int)n, &total);
    for (i = 0, e = head; i < n; i++, e = enext) {
        enext = e->ossl_list_urxe.next;
        dgram_demux_rx_add(demux, e);
    }

    return n;
}

/*
 * Hand an issued URXE, which is on no list, to the handler. Returns 1 if the
 * handler took it, 0 if it is still the demux's to return to the free list:
 * a route handler declined it, or there is no handler. Called without
 * pend_mutex: a handler takes it if it reinjects a URXE or yields |batch|,
 * the caller's own batch that |e| came off, or NULL if it has none.
 */
static int dgram_demux_dispatch_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e,
    DGRAM_DEMUX_BATCH *batch)
{
    if (demux->route_cb != NULL)
        return demux->route_cb(e, batch, demux->default_cb_arg);

    if (demux->default_cb != NULL) {
        demux->default_cb(e, demux->default_cb_arg);
        return 1;
    }

    return 0;
}

static DGRAM_URXE *dgram_demux_alloc_urxe(size_t alloc_len)
{
    DGRAM_URXE *e;

    if (alloc_len >= SIZE_MAX - sizeof(DGRAM_URXE))
        return NULL;

    e = OPENSSL_zalloc(sizeof(DGRAM_URXE) + alloc_len);
    if (e == NULL)
        return NULL;

    ossl_list_urxe_init_elem(e);
    e->alloc_len = alloc_len;
    e->data_len = 0;
    return e;
}

/* Resize a URXE of the receive reserve in place. Caller holds recv_mutex. */
static DGRAM_URXE *dgram_demux_resize_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e,
    size_t new_alloc_len)
{
    DGRAM_URXE *e2, *prev;

    if (!ossl_assert(e->demux_state == URXE_DEMUX_STATE_FREE))
        /* Never attempt to resize a URXE which the demux does not hold. */
        return NULL;

    prev = ossl_list_urxe_prev(e);
    ossl_list_urxe_remove(&demux->urx_rx, e);

    if (new_alloc_len >= SIZE_MAX - sizeof(DGRAM_URXE))
        goto rollback;

    e2 = OPENSSL_realloc(e, sizeof(DGRAM_URXE) + new_alloc_len);

    /* Failed to resize, abort. */
    if (e2 == NULL)
        goto rollback;

    if (prev == NULL)
        ossl_list_urxe_insert_head(&demux->urx_rx, e2);
    else
        ossl_list_urxe_insert_after(&demux->urx_rx, prev, e2);

    e2->alloc_len = new_alloc_len;
    return e2;

rollback:
    /* Reinsert e back into the list on failures */
    if (prev == NULL)
        ossl_list_urxe_insert_head(&demux->urx_rx, e);
    else
        ossl_list_urxe_insert_after(&demux->urx_rx, prev, e);

    return NULL;
}

static DGRAM_URXE *dgram_demux_reserve_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e,
    size_t alloc_len)
{
    return e->alloc_len < alloc_len
        ? dgram_demux_resize_urxe(demux, e, alloc_len)
        : e;
}

/*
 * Top the receive reserve up to |num| URXEs: from the free list as far as it
 * goes, then by allocating. A reserve that is full already, as it is after a
 * read that received nothing, does not touch the free list at all. Caller
 * holds recv_mutex.
 */
static int dgram_demux_refill_rx(DGRAM_DEMUX *demux, size_t num)
{
    DGRAM_URXE *e;
    size_t have = ossl_list_urxe_num(&demux->urx_rx);

    if (have >= num)
        return 1;

    have += dgram_demux_take_free(demux, num - have);

    /* Allocate the rest. */
    for (; have < num; have++) {
        e = dgram_demux_alloc_urxe(demux->mtu);
        if (e == NULL)
            return 0;

        dgram_demux_rx_add(demux, e);
        e->demux_state = URXE_DEMUX_STATE_FREE;
    }

    return 1;
}

/*
 * Receive datagrams from network, placing them into URXEs of the receive
 * reserve. The ones received are moved to the tail of |out| in |state|:
 * the pending list, or the caller's own batch of issued URXEs.
 *
 * Returns DGRAM_DEMUX_PUMP_RES_* value.
 *
 * Precondition: the receive reserve holds at least one URXE
 * Precondition: there are no pending URXEs, in a demux without locking
 * Precondition: Caller holds recv_mutex
 */
static int dgram_demux_recv(DGRAM_DEMUX *demux, DGRAM_URXE_LIST *out,
    char state)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;
    BIO_MSG msg[DEMUX_MAX_MSGS_PER_CALL];
    size_t rd, i;
    DGRAM_URXE *urxe = ossl_list_urxe_head(&demux->urx_rx), *unext;
    OSSL_TIME now;

    /*
     * A demux without locking reads only when it has no pending URXE. One
     * with locking may, and its pending list is not ours to look at here.
     */
    assert(demux->require_mutex
        || ossl_list_urxe_head(&demux->urx_pending) == NULL);
    assert(urxe->demux_state == URXE_DEMUX_STATE_FREE);

    if (demux->net_bio == NULL)
        /*
         * If no BIO is plugged in, treat this as no datagram being available.
         */
        return DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL;

    /*
     * Opportunistically receive as many messages as possible in a single
     * syscall, determined by how many URXEs the reserve holds.
     */
    for (i = 0; i < (ossl_ssize_t)OSSL_NELEM(msg);
        ++i, urxe = ossl_list_urxe_next(urxe)) {
        if (urxe == NULL) {
            /* We need at least one URXE to receive into. */
            if (!ossl_assert(i > 0))
                return DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL;

            break;
        }

        /* Ensure the URXE is big enough. */
        urxe = dgram_demux_reserve_urxe(demux, urxe, demux->mtu);
        if (urxe == NULL)
            /* Allocation error, fail. */
            return DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL;

        /* Ensure we zero any fields added to BIO_MSG at a later date. */
        memset(&msg[i], 0, sizeof(BIO_MSG));
        msg[i].data = ossl_dgram_urxe_data(urxe);
        msg[i].data_len = urxe->alloc_len;
        /*
         * Both addresses were cleared when the URXE entered the reserve, so
         * one the BIO does not provide reads as unspecified.
         */
        msg[i].peer = &urxe->peer;
        if (demux->use_local_addr)
            msg[i].local = &urxe->local;
    }

    ERR_HANDLE_set_mark(&hdl);
    if (!BIO_recvmmsg(demux->net_bio, msg, sizeof(BIO_MSG), i, 0, &rd)) {
        if (BIO_err_is_non_fatal(ERR_peek_last_error())) {
            /* Transient error, clear the error and stop. */
            ERR_HANDLE_pop_to_mark(&hdl);
            return DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL;
        } else {
            /* Non-transient error, do not clear the error. */
            ERR_HANDLE_clear_last_mark(&hdl);
            return DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL;
        }
    }

    ERR_HANDLE_clear_last_mark(&hdl);
    now = demux->now != NULL ? demux->now(demux->now_arg) : ossl_time_zero();

    urxe = ossl_list_urxe_head(&demux->urx_rx);
    for (i = 0; i < rd; ++i, urxe = unext) {
        unext = ossl_list_urxe_next(urxe);
        /* Set URXE with actual length of received datagram. */
        urxe->data_len = msg[i].data_len;
        /* Time we received datagram. */
        urxe->time = now;
        urxe->datagram_id = demux->next_datagram_id++;
        /* Move from the reserve to the caller's list. */
        ossl_list_urxe_remove(&demux->urx_rx, urxe);
        ossl_list_urxe_insert_tail(out, urxe);
        urxe->demux_state = state;
    }

    return DGRAM_DEMUX_PUMP_RES_OK;
}

/*
 * Process a single pending URXE.
 * Returning 1 on success, 0 on failure.
 *
 * Precondition: Caller holds pend_mutex
 * Note: Lock is released before callback and reacquired after.
 */
static int dgram_demux_process_pending_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e)
{

    /* The next URXE we process should be at the head of the pending list. */
    if (!ossl_assert(e == ossl_list_urxe_head(&demux->urx_pending)))
        return 0;

    assert(e->demux_state == URXE_DEMUX_STATE_PENDING);

    ossl_list_urxe_remove(&demux->urx_pending, e);
    demux_count_pending(demux, -1);
    e->demux_state = URXE_DEMUX_STATE_ISSUED;

    /*
     * Pass to the handler for routing. Release the lock around it to avoid a
     * deadlock if it calls release_urxe or reinject_urxe.
     */
    demux_unlock_pend(demux);
    /*
     * Not taken: back to the free list. The URXEs behind this one are on the
     * pending list, which any thread takes them from: there is no batch.
     */
    if (!dgram_demux_dispatch_urxe(demux, e, NULL))
        dgram_demux_return_urxe(demux, e);
    demux_lock_pend(demux);

    return 1; /* keep processing pending URXEs */
}

/*
 * Process pending URXEs to generate callbacks.
 * Precondition: Caller holds pend_mutex
 */
static int dgram_demux_process_pending_urxl(DGRAM_DEMUX *demux)
{
    DGRAM_URXE *e;
    int ret;

    while ((e = ossl_list_urxe_head(&demux->urx_pending)) != NULL)
        if ((ret = dgram_demux_process_pending_urxe(demux, e)) <= 0)
            return ret;

    return 1;
}

/*
 * Move the pending URXEs to the tail of |batch|, issued, in the order they
 * are pending. Caller holds pend_mutex.
 */
static void dgram_demux_take_pending(DGRAM_DEMUX *demux,
    DGRAM_DEMUX_BATCH *batch)
{
    DGRAM_URXE *e;
    int n = 0;

    while ((e = ossl_list_urxe_head(&demux->urx_pending)) != NULL) {
        ossl_list_urxe_remove(&demux->urx_pending, e);
        ossl_list_urxe_insert_tail(&batch->urxes, e);
        e->demux_state = URXE_DEMUX_STATE_ISSUED;
        n++;
    }
    if (n > 0)
        demux_count_pending(demux, -n);
}

/*
 * Thread-safe pump: receive a batch under recv_mutex, straight into a list of
 * our own, and make its callbacks without the lock, so that other threads
 * read and route the next batch meanwhile instead of taking datagrams of this
 * one one at a time. A thread returning a URXE takes no lock, so it does not
 * wait for the network read either. URXEs the route handler declines are
 * chained up and returned to the free list together, once for the whole
 * batch. A reinjected URXE goes on the shared pending list, for this or
 * another thread's next pump, which takes it in place of a network read.
 *
 * The rest of the batch waits for each callback to return, and no other
 * thread can get at it. A handler that is about to take its time therefore
 * gives it back first, with ossl_dgram_demux_yield_batch(): the datagrams go
 * on the pending list, for any thread to pump while the handler is busy.
 * What is still there when the handler returns is routed here after all, as
 * nothing else says that it will be: the network read that brought the
 * datagrams in has left nothing behind to wake another thread for them.
 *
 * A thread that finds recv_mutex taken by a thread which is reading the
 * network does not wait for it, and reports that nothing is available.
 * Waiting would only have it read the network once the holder is done with
 * it, and find it drained: the holder takes whatever there is and routes it,
 * the datagrams for this thread included, after it drops the lock. A datagram
 * that is on its way to a connection but not in its queue yet is nothing new
 * to the callers either, since it is what a thread that takes the lock just
 * after the holder's read sees too. The DTLS listener deals with it: a thread
 * about to block registers with the listener and then looks at its queue
 * again, while the route handler queues the datagram and then wakes the
 * registered threads, so one of the two sees the other.
 *
 * What must not happen is that nothing is reported available while a
 * datagram waits on the network with no thread about to read it: a caller
 * that is told of readable data only once would not come back for it. So a
 * network read always starts after a pump that reports this was called,
 * which demux_lock_recv_to_read() sees to in two ways. A holder that is not
 * reading at all, because it sets the BIO or the MTU or injects a datagram,
 * is waited for. A holder that is reading is told that the network was left
 * to it, and reads once more when it has routed its batch if it had the lock
 * before that was said: its own read may have returned before the datagram
 * came in. That read is of the network even if URXEs are pending by then,
 * and is repeated for as long as other threads leave the network to this
 * one.
 *
 * |net_only| asks for that read: the pending list is left alone. |*reread|
 * is set if another one is due.
 */
static int dgram_demux_pump_batch_once(DGRAM_DEMUX *demux, int net_only,
    int *reread)
{
    DGRAM_DEMUX_BATCH batch;
    DGRAM_URXE *e, *declined = NULL, *declined_last = NULL;
    int ret, skips, skips2, have_skips, num_declined = 0;

    ossl_list_urxe_init(&batch.urxes);
    batch.yielded = 0;
    *reread = 0;

    if (!net_only && demux_any_pending(demux)) {
        demux_lock_pend(demux);
        dgram_demux_take_pending(demux, &batch);
        demux_unlock_pend(demux);
    }
    if (ossl_list_urxe_head(&batch.urxes) == NULL) {
        if (!demux_lock_recv_to_read(demux))
            return DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL;
        have_skips = demux_rx_skips(demux, &skips);
        ret = dgram_demux_refill_rx(demux, DEMUX_MAX_MSGS_PER_CALL)
            ? dgram_demux_recv(demux, &batch.urxes, URXE_DEMUX_STATE_ISSUED)
            : DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL;
        ossl_crypto_mutex_unlock(demux->recv_mutex);
        /* A pump that left the network to us did so before we unlocked */
        *reread = have_skips && demux_rx_skips(demux, &skips2)
            && skips2 != skips;
        if (ret != DGRAM_DEMUX_PUMP_RES_OK)
            return ret;
    }

    for (;;) {
        while ((e = ossl_list_urxe_head(&batch.urxes)) != NULL) {
            /* The callee gets the URXE on no list. */
            ossl_list_urxe_remove(&batch.urxes, e);
            if (dgram_demux_dispatch_urxe(demux, e, &batch))
                continue;

            /* Declined: chain it to what the batch returns. */
            e->demux_state = URXE_DEMUX_STATE_FREE;
            e->ossl_list_urxe.next = declined;
            if (declined == NULL)
                declined_last = e;
            declined = e;
            num_declined++;
        }

        if (!batch.yielded)
            break;

        /* Yielded, and the handler is back: take what nobody else took. */
        batch.yielded = 0;
        demux_lock_pend(demux);
        dgram_demux_take_pending(demux, &batch);
        demux_unlock_pend(demux);
    }

    if (declined != NULL)
        dgram_demux_return_urxes(demux, declined, declined_last, num_declined);

    return DGRAM_DEMUX_PUMP_RES_OK;
}

static int dgram_demux_pump_batch(DGRAM_DEMUX *demux)
{
    int ret, ret2, reread;

    ret = dgram_demux_pump_batch_once(demux, 0, &reread);
    /* A later read that succeeds does not undo it */
    if (ret == DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL)
        return ret;

    /* What these reads route counts for the caller as well */
    while (reread) {
        ret2 = dgram_demux_pump_batch_once(demux, 1, &reread);
        if (ret2 == DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL)
            return ret2;
        if (ret2 == DGRAM_DEMUX_PUMP_RES_OK)
            ret = ret2;
    }

    return ret;
}

/*
 * Drain the pending URXE list, processing any pending URXEs by making their
 * callbacks. If no URXEs are pending, a network read is attempted first.
 */
int ossl_dgram_demux_pump(DGRAM_DEMUX *demux)
{
    int ret;

    if (demux->require_mutex)
        return dgram_demux_pump_batch(demux);

    /* Not thread-safe, so there is no lock to take from here on. */
    if (ossl_list_urxe_head(&demux->urx_pending) == NULL) {
        if (!dgram_demux_refill_rx(demux, DEMUX_MAX_MSGS_PER_CALL))
            return DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL;

        ret = dgram_demux_recv(demux, &demux->urx_pending,
            URXE_DEMUX_STATE_PENDING);
        if (ret != DGRAM_DEMUX_PUMP_RES_OK)
            return ret;

        /*
         * If dgram_demux_recv returned successfully, we should always have
         * something.
         */
        assert(ossl_list_urxe_head(&demux->urx_pending) != NULL);
    }

    if (dgram_demux_process_pending_urxl(demux) <= 0)
        return DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL;

    return DGRAM_DEMUX_PUMP_RES_OK;
}

/* Artificially inject a packet into the demuxer for testing purposes. */
int ossl_dgram_demux_inject(DGRAM_DEMUX *demux,
    const unsigned char *buf,
    size_t buf_len,
    const BIO_ADDR *peer,
    const BIO_ADDR *local)
{
    int ret = 0, counted;
    DGRAM_URXE *urxe;

    counted = demux_lock_recv_other(demux);

    if (!dgram_demux_refill_rx(demux, 1))
        goto err;

    urxe = ossl_list_urxe_head(&demux->urx_rx);

    assert(urxe->demux_state == URXE_DEMUX_STATE_FREE);

    urxe = dgram_demux_reserve_urxe(demux, urxe, buf_len);
    if (urxe == NULL)
        goto err;

    memcpy(ossl_dgram_urxe_data(urxe), buf, buf_len);
    urxe->data_len = buf_len;

    if (peer != NULL)
        BIO_ADDR_copy(&urxe->peer, peer);
    else
        BIO_ADDR_clear(&urxe->peer);

    if (local != NULL)
        BIO_ADDR_copy(&urxe->local, local);
    else
        BIO_ADDR_clear(&urxe->local);

    urxe->time
        = demux->now != NULL ? demux->now(demux->now_arg) : ossl_time_zero();

    /* Move from the receive reserve to the pending list. */
    ossl_list_urxe_remove(&demux->urx_rx, urxe);
    urxe->datagram_id = demux->next_datagram_id++;
    demux_unlock_recv_other(demux, counted);

    demux_lock_pend(demux);
    ossl_list_urxe_insert_tail(&demux->urx_pending, urxe);
    demux_count_pending(demux, 1);
    urxe->demux_state = URXE_DEMUX_STATE_PENDING;

    ret = dgram_demux_process_pending_urxl(demux) > 0;
    demux_unlock_pend(demux);
    return ret;

err:
    demux_unlock_recv_other(demux, counted);
    return 0;
}

/*
 * Called by our user to return a URXE to the free list. If the free list
 * is already at its limit the URXE is freed instead of being cached;
 * callers must not reference a URXE after releasing it, so freeing here
 * is safe even inside the routing callback.
 */
void ossl_dgram_demux_release_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e)
{
    assert(ossl_list_urxe_prev(e) == NULL && ossl_list_urxe_next(e) == NULL);
    assert(e->demux_state == URXE_DEMUX_STATE_ISSUED);

    dgram_demux_return_urxe(demux, e);
}

void ossl_dgram_demux_reinject_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e)
{
    assert(ossl_list_urxe_prev(e) == NULL && ossl_list_urxe_next(e) == NULL);
    assert(e->demux_state == URXE_DEMUX_STATE_ISSUED);

    demux_lock_pend(demux);
    ossl_list_urxe_insert_head(&demux->urx_pending, e);
    demux_count_pending(demux, 1);
    e->demux_state = URXE_DEMUX_STATE_PENDING;
    demux_unlock_pend(demux);
}

size_t ossl_dgram_demux_yield_batch(DGRAM_DEMUX *demux,
    DGRAM_DEMUX_BATCH *batch)
{
    DGRAM_URXE *e;
    size_t num = 0;

    /* The batch is the calling thread's own: no lock to look at it. */
    if (batch == NULL || ossl_list_urxe_head(&batch->urxes) == NULL)
        return 0;

    /* Last one first, each to the head: they keep the order received. */
    demux_lock_pend(demux);
    while ((e = ossl_list_urxe_tail(&batch->urxes)) != NULL) {
        ossl_list_urxe_remove(&batch->urxes, e);
        ossl_list_urxe_insert_head(&demux->urx_pending, e);
        e->demux_state = URXE_DEMUX_STATE_PENDING;
        num++;
    }
    demux_count_pending(demux, (int)num);
    demux_unlock_pend(demux);

    /* The pump that owns the batch looks again when its handler returns. */
    batch->yielded = 1;
    return num;
}

int ossl_dgram_demux_has_pending(DGRAM_DEMUX *demux)
{
    return demux_any_pending(demux);
}

#endif /* !OPENSSL_NO_QUIC || !OPENSSL_NO_DTLS */
