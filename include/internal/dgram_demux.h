/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_DGRAM_DEMUX_H
#define OSSL_DGRAM_DEMUX_H
#pragma once

#include <openssl/ssl.h>
#include "internal/bio_addr.h"
#include "internal/time.h"
#include "internal/list.h"

#if !defined(OPENSSL_NO_QUIC) || !defined(OPENSSL_NO_DTLS)

/*
 * Generic Datagram Demuxer
 *
 * The datagram demuxer is responsible for receiving datagrams from the network
 * via a datagram BIO. It maintains a pool of Unprocessed RX Entries (URXEs)
 * for efficient batch receiving via BIO_recvmmsg().
 *
 * The demuxer is protocol-agnostic. It receives datagrams and invokes a
 * callback for each one. The callback is responsible for routing the datagram
 * to the appropriate connection (e.g., by DCID for QUIC, or by peer address
 * for DTLS).
 */

/* Forward declarations */
typedef struct dgram_demux_st DGRAM_DEMUX;
typedef struct dgram_urxe_st DGRAM_URXE;
/* The datagrams one thread is routing: ossl_dgram_demux_yield_batch(). */
typedef struct dgram_demux_batch_st DGRAM_DEMUX_BATCH;

/*
 * URXE (Unprocessed RX Entry) structure.
 *
 * This structure is exposed so that callers can manage URXEs in their own
 * queues when needed. The data buffer follows immediately after this structure.
 *
 * This structure includes fields used by QUIC (processed, hpr_removed, deferred)
 * which are unused by DTLS. This allows QUIC_URXE to be a simple typedef to
 * DGRAM_URXE, enabling QUIC_DEMUX to wrap DGRAM_DEMUX without list type issues.
 */
struct dgram_urxe_st {
    OSSL_LIST_MEMBER(urxe, DGRAM_URXE);

    /*
     * The URXE data starts after this structure so we don't need a pointer.
     * data_len stores the current length (i.e., the length of the received
     * datagram) and alloc_len stores the allocation length. The URXE will be
     * reallocated if we need a larger allocation than is available, though this
     * should not be common as we will have a good idea of worst-case MTUs up
     * front.
     */
    size_t data_len, alloc_len;

    /*
     * Bitfields per packet. processed indicates the packet has been processed
     * and must not be processed again, hpr_removed indicates header protection
     * has already been removed. Used by QUIC QRX only; not used by the demuxer
     * or DTLS.
     */
    uint64_t processed, hpr_removed;

    /*
     * This monotonically increases with each datagram received. It is used for
     * diagnostic purposes only.
     */
    uint64_t datagram_id;

    /*
     * Address of peer we received the datagram from, and the local interface
     * address we received it on. If local address support is not enabled, local
     * is zeroed.
     */
    BIO_ADDR peer, local;

    /*
     * Time at which datagram was received (or ossl_time_zero()) if a now
     * function was not provided).
     */
    OSSL_TIME time;

    /*
     * Used by the QUIC QRX to mark whether a datagram has been deferred.
     * Not used by the demuxer or DTLS.
     */
    char deferred;

    /*
     * Used by the DEMUX to track if a URXE has been handed out. Used primarily
     * for debugging purposes.
     */
    char demux_state;
};

/* Values for demux_state field */
#define URXE_DEMUX_STATE_FREE 0 /* held by the demux, to receive into */
#define URXE_DEMUX_STATE_PENDING 1 /* on urx_pending list */
#define URXE_DEMUX_STATE_ISSUED 2 /* on neither list */

/* Maximum number of datagrams received in a single call (one batch). */
#define DEMUX_MAX_MSGS_PER_CALL 32

/*
 * Free-list limit used by the DTLS listener: two receive batches, so one
 * full batch can always be cached. Enforced whenever a URXE comes back to
 * the free list, released by its holder or declined by a route handler,
 * once set with ossl_dgram_demux_set_max_free_urxe(); the default 0 is
 * unbounded. The demuxer holds up to one more batch besides, which is not on
 * the free list: the URXEs its next network read receives into.
 */
#define DEMUX_MAX_FREE_URXE (2 * DEMUX_MAX_MSGS_PER_CALL)

/*
 * The most network reads one pump of a thread-safe demuxer makes after its
 * own, for the pumps of other threads that left the network to it. They may
 * go on leaving it to this one for as long as it reads, so without a limit a
 * thread could be kept in the pump while its caller waits. No pump leaves the
 * network to the last of these reads: it waits for the reader to be done, and
 * reads for itself. That wait is what a small limit costs, so the limit is
 * one that few pumps reach.
 */
#define DEMUX_MAX_REREADS_PER_PUMP 8

/* List structure tracking a queue of URXEs. */
DEFINE_LIST_OF(urxe, DGRAM_URXE);
typedef OSSL_LIST(urxe) DGRAM_URXE_LIST;

/*
 * List management helpers. These are used by the demuxer but can also be used
 * by users of the demuxer to manage URXEs.
 */
void ossl_dgram_urxe_remove(DGRAM_URXE_LIST *l, DGRAM_URXE *e);
void ossl_dgram_urxe_insert_head(DGRAM_URXE_LIST *l, DGRAM_URXE *e);
void ossl_dgram_urxe_insert_tail(DGRAM_URXE_LIST *l, DGRAM_URXE *e);

/*
 * Callback function type for datagram routing.
 *
 * Called when a datagram is received. e is a URXE containing the datagram
 * payload. It is permissible for the callee to mutate this buffer; once the
 * demuxer calls this callback, it will never read the buffer again.
 *
 * The callee must arrange for ossl_dgram_demux_release_urxe or
 * ossl_dgram_demux_reinject_urxe to be called on the URXE at some point in the
 * future (this need not be before the callback returns).
 *
 * At the time the callback is made, the URXE will not be in any queue,
 * therefore the callee can use the prev and next fields as it wishes.
 */
typedef void(ossl_dgram_demux_cb_fn)(DGRAM_URXE *e, void *arg);

/*
 * As ossl_dgram_demux_cb_fn, but the callee may decline the URXE: a return of
 * 0 means it kept no reference and the demuxer takes the URXE back itself, so
 * the callee need not call ossl_dgram_demux_release_urxe(). On a thread-safe
 * demuxer the declined URXEs of a batch are returned to the free list
 * together, without a lock. A return of 1 transfers ownership as with
 * ossl_dgram_demux_cb_fn.
 *
 * A thread-safe demuxer hands a thread the datagrams of one network read to
 * route by itself, so the ones behind |e| wait for the callee to return.
 * |batch| is what the callee yields them with if it is about to take its
 * time, see ossl_dgram_demux_yield_batch(). It is good until the callee
 * returns, and NULL if nothing waits for it that another thread cannot take.
 */
typedef int(ossl_dgram_demux_route_fn)(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch,
    void *arg);

/*
 * Called on a thread-safe demuxer with all the datagrams a thread is about to
 * route, before the route handler gets them one by one, so that the callee can
 * do for all of them at once what costs the same as for one. It walks them, in
 * the order received, from ossl_dgram_demux_batch_first() by
 * ossl_list_urxe_next(), and for each may
 *
 *   - take it with ossl_dgram_demux_batch_take(), which transfers ownership
 *     as a return of 1 from the route handler does,
 *   - decline it with ossl_dgram_demux_batch_decline(), as a return of 0
 *     does, or
 *   - leave it, for the route handler.
 *
 * Either of the first two takes the URXE off the batch, so the callee finds
 * the next one first. Not called for a single datagram, nor for those that
 * were yielded and are taken back: the route handler has to do without it.
 */
typedef void(ossl_dgram_demux_batch_fn)(DGRAM_DEMUX_BATCH *batch, void *arg);

/**
 * @brief Get the first datagram of a batch.
 *
 * Only for use in an ossl_dgram_demux_batch_fn. The URXE stays the demuxer's
 * until it is taken. ossl_list_urxe_next() gives the ones behind it.
 *
 * @param batch the batch passed to the callback
 * @returns the first URXE in the order received, or NULL if none is left
 */
DGRAM_URXE *ossl_dgram_demux_batch_first(const DGRAM_DEMUX_BATCH *batch);

/**
 * @brief Take a datagram off a batch, and ownership of it.
 *
 * The route handler does not get the URXE, and the caller returns it with
 * ossl_dgram_demux_release_urxe() in the end. It is unlinked, so a caller that
 * walks the batch gets the next one before this call.
 *
 * @param batch the batch passed to the callback
 * @param e     a URXE on |batch|
 */
void ossl_dgram_demux_batch_take(DGRAM_DEMUX_BATCH *batch, DGRAM_URXE *e);

/**
 * @brief Take a datagram off a batch and drop it.
 *
 * The route handler does not get the URXE. It is the demuxer's again, which
 * puts it on its free list, so the caller must not use it afterwards. It is
 * unlinked, so a caller that walks the batch gets the next one before this
 * call.
 *
 * @param batch the batch passed to the callback
 * @param e     a URXE on |batch|
 */
void ossl_dgram_demux_batch_decline(DGRAM_DEMUX_BATCH *batch, DGRAM_URXE *e);

/*
 * Creates a new demuxer. The given BIO is used to receive datagrams from the
 * network using BIO_recvmmsg.
 *
 * threadsafe: If non-zero, enables internal locking for thread safety. Use this
 *             when the demux may be accessed from multiple threads (DTLS
 *             where connections share a demux). Pass 0 if thread safety is
 *             handled at a higher level (QUIC). A lock serialises the network
 *             read only: ossl_dgram_demux_release_urxe() takes none, and so
 *             never waits for a read made by another thread.
 *
 * now is an optional function used to determine the time a datagram was
 * received. now_arg is an opaque argument passed to the function. If now is
 * NULL, ossl_time_zero() is used as the datagram reception time.
 */
DGRAM_DEMUX *ossl_dgram_demux_new(BIO *net_bio,
    int threadsafe,
    OSSL_TIME (*now)(void *arg),
    void *now_arg);

/*
 * Destroy a demuxer. All URXEs must have been released back to the demuxer
 * before calling this. No-op if demux is NULL.
 */
void ossl_dgram_demux_free(DGRAM_DEMUX *demux);

/*
 * Changes the BIO which the demuxer reads from. This also sets the MTU if the
 * BIO supports querying the MTU. An MTU the BIO reports is used only if it is
 * at least the minimum ossl_dgram_demux_set_mtu() accepts, and is limited to
 * the largest UDP datagram, 65535 bytes.
 */
void ossl_dgram_demux_set_bio(DGRAM_DEMUX *demux, BIO *net_bio);

/*
 * Changes the MTU in bytes we use to receive datagrams.
 * Returns 1 on success, 0 if mtu is below minimum.
 */
int ossl_dgram_demux_set_mtu(DGRAM_DEMUX *demux, unsigned int mtu);

/**
 * @brief Get the MTU the demuxer uses to receive datagrams.
 * This is the size at which receive buffers are allocated.
 * @param demux the demuxer to query
 * @returns the MTU in bytes
 */
size_t ossl_dgram_demux_get_mtu(DGRAM_DEMUX *demux);

/*
 * Sets the maximum number of URXEs cached on the free list; 0 (the
 * default) leaves it unbounded. Not thread-safe, like the two handler
 * setters: call it before the demux is shared between threads.
 */
void ossl_dgram_demux_set_max_free_urxe(DGRAM_DEMUX *demux, size_t max_free);

/*
 * Returns the number of URXEs currently cached on the free list. Those the
 * demuxer holds for its next network read are not counted.
 */
size_t ossl_dgram_demux_get_free_list_len(DGRAM_DEMUX *demux);

/*
 * Set the default packet handler. This is called for every incoming datagram.
 * If a default packet handler is not set, received datagrams are silently
 * dropped. A default packet handler may be unset by passing NULL.
 *
 * The handler is responsible for ensuring that ossl_dgram_demux_reinject_urxe
 * or ossl_dgram_demux_release_urxe is called on the passed packet at some
 * point in the future, which may or may not be before the handler returns.
 */
void ossl_dgram_demux_set_default_handler(DGRAM_DEMUX *demux,
    ossl_dgram_demux_cb_fn *cb,
    void *cb_arg);

/**
 * Set a default packet handler which may decline datagrams (see
 * ossl_dgram_demux_route_fn). Replaces any handler set with
 * ossl_dgram_demux_set_default_handler(), and unsets the batch handler.
 *
 * @param demux  the demuxer
 * @param cb     the handler, or NULL to unset it
 * @param cb_arg the argument passed to |cb|
 */
void ossl_dgram_demux_set_route_handler(DGRAM_DEMUX *demux,
    ossl_dgram_demux_route_fn *cb,
    void *cb_arg);

/**
 * Set a handler that sees the datagrams of a batch before the route handler
 * does (see ossl_dgram_demux_batch_fn), and is passed the same argument. Call
 * it after ossl_dgram_demux_set_route_handler(). It has no effect on a
 * demuxer that is not thread-safe, which routes no batches.
 *
 * @param demux the demuxer
 * @param cb    the handler, or NULL to unset it
 */
void ossl_dgram_demux_set_batch_handler(DGRAM_DEMUX *demux,
    ossl_dgram_demux_batch_fn *cb);

/*
 * Releases a URXE back to the demuxer. No reference must be made to the URXE or
 * its buffer after calling this function. The URXE must not be in any queue;
 * that is, its prev and next pointers must be NULL.
 */
void ossl_dgram_demux_release_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e);

/*
 * Reinjects a URXE back into the pending queue. This is useful when a packet
 * needs to be reprocessed. Once this has been called, the caller must not
 * touch the URXE anymore and must not also call ossl_dgram_demux_release_urxe().
 *
 * The URXE is reinjected at the head of the queue, so it will be reprocessed
 * immediately.
 */
void ossl_dgram_demux_reinject_urxe(DGRAM_DEMUX *demux, DGRAM_URXE *e);

/**
 * Give the datagrams of a route handler's batch that are still to be routed
 * back to the demuxer. They go to the front of the pending queue in the order
 * received, where the next pump takes them in place of a network read,
 * whichever thread makes it. A route handler calls this before it does
 * anything slow, such as calling into the application, so that the datagrams
 * received together with the one it was handed do not wait for that. Nothing
 * here wakes a thread to pump: that is up to the caller. The pump that
 * called the handler routes whatever is still pending when the handler
 * returns, so yielding leaves no datagram behind.
 *
 * @param demux the demuxer
 * @param b     the batch the route handler was called with; may be NULL
 * @returns the number of datagrams given back
 */
size_t ossl_dgram_demux_yield_batch(DGRAM_DEMUX *demux, DGRAM_DEMUX_BATCH *b);

/*
 * Process any unprocessed RX'd datagrams, by calling registered callbacks,
 * reading more datagrams from the BIO if necessary.
 *
 * Returns one of the following values:
 *
 *     DGRAM_DEMUX_PUMP_RES_OK
 *         At least one incoming datagram was processed.
 *
 *     DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL
 *         No more incoming datagrams are currently available.
 *         Call again later. A thread-safe demuxer also returns this,
 *         without waiting, while another thread is receiving: that thread
 *         routes what it receives. Such a thread receives again for the
 *         callers it did this to, DEMUX_MAX_REREADS_PER_PUMP times at most.
 *
 *     DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL
 *         Either the network read BIO has failed in a non-transient fashion, or
 *         an internal state, assertion or allocation error occurred. The caller
 *         should tear down the connection.
 */
#define DGRAM_DEMUX_PUMP_RES_OK 1
#define DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL (-1)
#define DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL (-2)

int ossl_dgram_demux_pump(DGRAM_DEMUX *demux);

/*
 * Artificially inject a packet into the demuxer for testing purposes. The
 * buffer must not exceed the URXE size being used by the demuxer.
 *
 * If peer or local are NULL, their respective fields are zeroed in the injected
 * URXE.
 *
 * Returns 1 on success or 0 on failure.
 */
int ossl_dgram_demux_inject(DGRAM_DEMUX *demux,
    const unsigned char *buf,
    size_t buf_len,
    const BIO_ADDR *peer,
    const BIO_ADDR *local);

/**
 * @brief Test whether any URXE is pending.
 *
 * On a thread-safe demuxer this reads the count of pending URXEs atomically,
 * without the lock the pending list is protected by, so it may be called
 * while other threads pump, and from a route handler. The answer is that of
 * the moment: a thread pumping the demux can change it before the caller
 * acts on it. Where the count could not be read, the answer is 1.
 *
 * @param demux the demuxer
 * @returns 1 if there are any pending URXEs, 0 otherwise
 */
int ossl_dgram_demux_has_pending(DGRAM_DEMUX *demux);

/*
 * Accessor for URXE data buffer. This returns a pointer to the data buffer
 * that follows the URXE structure.
 */
static ossl_inline unsigned char *
ossl_dgram_urxe_data(const DGRAM_URXE *e)
{
    return (unsigned char *)&e[1];
}

static ossl_inline unsigned char *
ossl_dgram_urxe_data_end(const DGRAM_URXE *e)
{
    return ossl_dgram_urxe_data(e) + e->data_len;
}

#endif /* !OPENSSL_NO_QUIC || !OPENSSL_NO_DTLS */
#endif /* OSSL_DGRAM_DEMUX_H */
