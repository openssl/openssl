/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/quic_stream_map.h"
#include "internal/quic_reactor.h"
#include "internal/quic_reactor_wait_ctx.h"
#include "internal/quic_channel.h"
#include "internal/quic_ssl.h"
#include "internal/time.h"
#include "../../ssl/rio/poll_builder.h"
#include "internal/quic_record_tx.h"
#include "../../ssl/quic/quic_channel_local.h"
#include "../../ssl/quic/quic_port_local.h"

#if defined(_AIX)
/*
 * Some versions of AIX define macros for events and revents for use when
 * accessing pollfd structures (see Github issue #24236). That interferes
 * with our use of these names here. We simply undef them.
 */
#undef revents
#undef events
#endif

/*
 * Test Scripts
 * ============================================================================
 */

DEF_FUNC(check_rejected)
{
    QUIC_CHANNEL *ch;
    SSL *ssl, *stream;
    QUIC_STREAM *qs;
    uint64_t stream_id;
    int ok = 0;

    REQUIRE_SSL_2(ssl, stream);
    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_ptr(ch))
        goto err;

    stream_id = SSL_get_stream_id(stream);
    qs = ossl_quic_stream_map_get_by_id(ossl_quic_channel_get_qsm(ch), stream_id);
    if (!TEST_ptr(qs))
        goto err;

    if (qs->peer_stop_sending)
        ok = 1;
    else
        F_SPIN_AGAIN();

err:

    return ok;
}

DEF_FUNC(check_want_read)
{
    int ok = 0;
    SSL *ssl;

    REQUIRE_SSL(ssl);
    if (!TEST_int_eq(SSL_get_error(ssl, 0), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_want(ssl), SSL_READING))
        goto err;

    ok = 1;
err:
    return ok;
}

/*
 * Multi-stream test
 */
DEF_SCRIPT(multi_stream, "multi stream test")
{
    OP_SIMPLE_PAIR_CONN();
    OP_WRITE_B(C, "apple");
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_SET_INCOMING_STREAM_POLICY(C, SSL_INCOMING_STREAM_POLICY_ACCEPT, 42 /* error code */);
    OP_SET_INCOMING_STREAM_POLICY(S, SSL_INCOMING_STREAM_POLICY_ACCEPT, 42 /* error code */);
    OP_READ_EXPECT_B(S, "apple");
    OP_WRITE_B(S, "orange");
    OP_READ_EXPECT_B(C, "orange");

    OP_NEW_STREAM(C, C0, 0 /* bidirectional stream */);
    OP_WRITE_B(C0, "flamingo");
    OP_ACCEPT_STREAM_WAIT(S, S0, 0 /* bidirectional stream */);
    OP_READ_EXPECT_B(S0, "flamingo");
    OP_CONCLUDE(C0);
    OP_EXPECT_FIN(S0);
    OP_WRITE_B(S0, "gargoyle");
    OP_READ_EXPECT_B(C0, "gargoyle");
    OP_CONCLUDE(S0);
    OP_EXPECT_FIN(C0);

    OP_NEW_STREAM(C, C1, SSL_STREAM_FLAG_UNI);
    OP_WRITE_B(C1, "elephant");
    OP_ACCEPT_STREAM_WAIT(S, S1, SSL_STREAM_FLAG_UNI);
    OP_READ_EXPECT_B(S1, "elephant");
    OP_CONCLUDE(C1);
    OP_EXPECT_FIN(S1);
    OP_READ_FAIL(S1);
    OP_WRITE_FAIL(S1);

    OP_ACCEPT_STREAM_NONE(C, SSL_STREAM_FLAG_UNI);

    OP_NEW_STREAM(S, S2, 0 /* bidirectional stream */);
    OP_WRITE_B(S2, "frog");
    OP_ACCEPT_STREAM_WAIT(C, C2, 0 /* bidirectional stream */);
    OP_READ_EXPECT_B(C2, "frog");
    OP_CONCLUDE(S2);
    OP_EXPECT_FIN(C2);

    OP_ACCEPT_STREAM_NONE(C, 0);

    OP_NEW_STREAM(S, S3, 0 /* bidirectional stream */);
    OP_WRITE_B(S3, "mixture");
    OP_CONCLUDE(S3);

    OP_ACCEPT_STREAM_WAIT(C, C3, 0 /* bidirectional stream */);
    OP_READ_EXPECT_B(C3, "mixture");
    OP_EXPECT_FIN(C3);
    OP_WRITE_B(C3, "ramble");
    OP_READ_EXPECT_B(S3, "ramble");
    OP_CONCLUDE(C3);
    OP_EXPECT_FIN(S3);

    OP_NEW_STREAM(S, S4, SSL_STREAM_FLAG_UNI);
    OP_WRITE_B(S4, "yonder");
    OP_CONCLUDE(S4);
    OP_ACCEPT_STREAM_WAIT(C, C4, SSL_STREAM_FLAG_UNI);
    OP_ACCEPT_STREAM_NONE(C, SSL_STREAM_FLAG_UNI);
    OP_READ_EXPECT_B(C4, "yonder");
    OP_EXPECT_FIN(C4);
    OP_WRITE_FAIL(C4);

    OP_SET_INCOMING_STREAM_POLICY(C, SSL_INCOMING_STREAM_POLICY_REJECT, 42 /* application error code */);
    OP_NEW_STREAM(S, S5, 0 /* bidirectional stream */);
    OP_WRITE_B(S5, "unseen");
    OP_ACCEPT_STREAM_NONE(C, 0);
    OP_SELECT_SSL(0, S);
    OP_SELECT_SSL(1, S5);
    /*
     * Stream S5 is rejected because of reject policy on client side.
     */
    OP_FUNC(check_rejected);

    OP_SET_INCOMING_STREAM_POLICY(C, SSL_INCOMING_STREAM_POLICY_AUTO, 0 /* app. error code */);
    OP_NEW_STREAM(S, S6, 0 /* bidirectional stream */);
    OP_WRITE_B(S6, "UNSEEN");
    OP_ACCEPT_STREAM_NONE(C, 0);
    OP_SELECT_SSL(0, S);
    OP_SELECT_SSL(1, S6);
    /*
     * Remember the client `C` and server `S` got created by
     * OP_SIMPLE_PAIR_CON() which creates QUIC connection objects switched to
     * default (implicit) stream mode (see SSL_set_default_stream_mode(3ossl)).
     * The stream policy on client `C` is AUTO now which in combination with
     * default stream mode makes `C` to reject incoming stream `S6`
     * (see SSL_set_incoming_stream_policy(3ossl) for details).
     */
    OP_FUNC(check_rejected);
}

/*
 * Reject an incoming stream before a default stream has been established.
 */
DEF_SCRIPT(reject_before_default_stream, "reject before default stream")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_SET_INCOMING_STREAM_POLICY(C, SSL_INCOMING_STREAM_POLICY_REJECT, 42);
    OP_WRITE_B(S, "unseen");
    OP_SLEEP(100);
    OP_READ_FAIL(C);
    OP_FUNC(check_want_read);
}

/*
 * Simple single-stream test
 */
DEF_SCRIPT(simple_stream, "single stream test")
{
    OP_SIMPLE_PAIR_CONN();
    OP_WRITE_B(C, "apple");
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_CONCLUDE(C);
    OP_READ_EXPECT_B(S, "apple");
    OP_EXPECT_FIN(S);
    OP_WRITE_B(S, "orange");
    OP_READ_EXPECT_B(C, "orange");
    OP_CONCLUDE(S);
    OP_EXPECT_FIN(C);
}

/*
 * Test: simple_conn
 * -----------------
 */
DEF_SCRIPT(simple_conn, "simple connection to server")
{
    size_t i;

    for (i = 0; i < 2; ++i) {
        if (i == 0) {
            OP_SIMPLE_PAIR_CONN_D();
        } else {
            OP_CLEAR();
            OP_SIMPLE_PAIR_CONN();
        }

        OP_WRITE_B(C, "apple");

        OP_ACCEPT_CONN_WAIT(L, La, 0);
        OP_ACCEPT_CONN_NONE(L);

        OP_READ_EXPECT_B(La, "apple");
        OP_WRITE_B(La, "orange");
        OP_READ_EXPECT_B(C, "orange");
    }
}

DEF_SCRIPT(simple_thread_child,
    "test that RADIX multithreading is working (child)")
{
}

/*
 * Test: simple_thread
 * -------------------
 */
DEF_SCRIPT(simple_thread,
    "test that RADIX multithreading is working")
{
    size_t i;

    for (i = 0; i < 2; ++i)
        OP_SPAWN_THREAD(simple_thread_child);
}

/*
 * Test: ssl_poll
 * --------------
 */
DEF_SCRIPT(ssl_poll_child,
    "test that SSL_poll is working (child)")
{
    OP_SLEEP(100);
    OP_WRITE_B(C0, "extra");
}

DEF_FUNC(ssl_poll_check)
{
    int ok = 0;
    SSL *La, *Lax[4];
    SSL_POLL_ITEM items[6] = { 0 }, expected_items[6] = { 0 };
    size_t result_count = 0, i;
    const struct timeval z_timeout = { 0 }, *p_timeout = &z_timeout;
    struct timeval timeout = { 0 };
    uint64_t mode;
    size_t expected_result_count;
    OSSL_TIME time_before, time_after;

    F_POP(mode);
    REQUIRE_SSL_5(La, Lax[0], Lax[1], Lax[2], Lax[3]);

    items[0].desc = SSL_as_poll_descriptor(La);
    items[0].events = 0;
    items[0].revents = 0;

    for (i = 0; i < 4; ++i) {
        items[i + 1].desc = SSL_as_poll_descriptor(Lax[i]);
        items[i + 1].events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_I;
        items[i + 1].revents = 0;
    }

    items[5].desc = SSL_as_poll_descriptor(SSL_get0_listener(La));

    switch (mode) {
    case 0: /* Nothing ready */
    case 2:
        expected_result_count = 0;
        break;
    case 1: /* Various events reported correctly */
        expected_result_count = 5;
        items[0].events = SSL_POLL_EVENT_OS;
        expected_items[0].revents = SSL_POLL_EVENT_OS;

        expected_items[1].revents = SSL_POLL_EVENT_R;

        for (i = 0; i < 4; ++i) {
            items[i + 1].events |= SSL_POLL_EVENT_W;
            expected_items[i + 1].revents |= SSL_POLL_EVENT_W;
        }

        break;
    case 3: /* Blocking test */
        expected_result_count = 1;
        expected_items[1].revents = SSL_POLL_EVENT_R;

        p_timeout = &timeout;
        timeout.tv_sec = 10;
        timeout.tv_usec = 0;
        break;
    case 4: /* Listener test */
        expected_result_count = 1;
        items[5].events = SSL_POLL_EVENT_IC;
        expected_items[5].revents = SSL_POLL_EVENT_IC;
        break;
    default:
        goto err;
    }

    /* Zero-timeout call. */
    result_count = SIZE_MAX;
    time_before = ossl_time_now();
    if (!TEST_true(SSL_poll(items, OSSL_NELEM(items), sizeof(SSL_POLL_ITEM),
            p_timeout, 0, &result_count)))
        goto err;

    time_after = ossl_time_now();
    if (!TEST_size_t_eq(result_count, expected_result_count))
        goto err;

    for (i = 0; i < OSSL_NELEM(items); ++i)
        if (!TEST_uint64_t_eq(items[i].revents, expected_items[i].revents))
            goto err;

    /*
     * The SSL_poll call for the blocking test definitely shouldn't have
     * returned sooner than in 100ms.
     */
    if (i == 3 && !TEST_uint64_t_ge(ossl_time2ms(ossl_time_subtract(time_after, time_before)), 100))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(ssl_poll,
    "test that SSL_poll is working")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();

    /* Setup streams */
    OP_NEW_STREAM(C, C0, 0);
    OP_WRITE_B(C0, "apple");

    OP_NEW_STREAM(C, C1, 0);
    OP_WRITE_B(C1, "orange");

    OP_NEW_STREAM(C, C2, 0);
    OP_WRITE_B(C2, "Strawberry");

    OP_NEW_STREAM(C, C3, 0);
    OP_WRITE_B(C3, "sync");

    OP_ACCEPT_CONN_WAIT1_ND(L, La, 0);

    OP_ACCEPT_STREAM_WAIT(La, La0, 0);
    OP_READ_EXPECT_B(La0, "apple");

    OP_ACCEPT_STREAM_WAIT(La, La1, 0);
    OP_READ_EXPECT_B(La1, "orange");

    OP_ACCEPT_STREAM_WAIT(La, La2, 0);
    OP_READ_EXPECT_B(La2, "Strawberry");

    OP_ACCEPT_STREAM_WAIT(La, La3, 0);
    OP_READ_EXPECT_B(La3, "sync");

    for (i = 0; i <= 4; ++i) {
        /* 0: Check nothing ready */
        /* 1: Check that various events are reported correctly */
        /* 2: Check nothing ready */
        /* 3: Blocking call unblocked from child thread */
        /* 4: Listener test */

        if (i == 1) {
            OP_WRITE_B(C0, "orange");
            OP_WRITE_B(C3, "sync");
            OP_READ_EXPECT_B(La3, "sync");
        } else if (i == 2) {
            OP_READ_EXPECT_B(La0, "orange");
        } else if (i == 3) {
            OP_SPAWN_THREAD(ssl_poll_child);
        } else if (i == 4) {
            OP_NEW_SSL_C(Cb);
            OP_SET_PEER_ADDR_FROM(Cb, L);
            OP_CONNECT_WAIT(Cb);
        }

        OP_SELECT_SSL(0, La);
        OP_SELECT_SSL(1, La0);
        OP_SELECT_SSL(2, La1);
        OP_SELECT_SSL(3, La2);
        OP_SELECT_SSL(4, La3);
        OP_PUSH_U64(i);
        OP_FUNC(ssl_poll_check);

        if (i == 3)
            OP_READ_EXPECT_B(La0, "extra");

        if (i == 4) {
            OP_ACCEPT_CONN_WAIT1_ND(L, Lb, 0);
            OP_NEW_STREAM(Lb, Lb0, 0);
            OP_WRITE_B(Lb0, "foo");
            OP_READ_EXPECT_B(Cb, "foo");
        }
    }
}

/*
 * Test: poll_abort_blocking
 * -------------------------
 *
 * SSL_poll(), when it has to block, registers each item's QUIC connection
 * for cross-thread notification one item at a time (poll_translate() in
 * ssl/rio/poll_immediate.c). If an item turns out to already be ready right
 * as it is being registered, translation is aborted so the readout loop can
 * retry instead of actually blocking. This exercises that abort path and
 * checks that:
 *
 *   - SSL_poll() reports success rather than spuriously failing, and
 *   - any items already registered before the abort have their blocking
 *     section correctly left (i.e. no leak in the QUIC reactor's blocking
 *     waiter count).
 *
 * The race between an item being registered and becoming ready is normally
 * vanishingly narrow, so we use ossl_quic_poll_translate_test_step_cb (test
 * instrumentation only, see ssl/rio/poll_builder.h) to deterministically
 * make the second item ready immediately before poll_translate() processes
 * it, while the first item is still mid-registration.
 */
struct poll_abort_test_ctx {
    SSL *peer_writer; /* write here to make target ready */
    SSL *target;
    uint64_t target_events;
    size_t trigger_idx;
    int made_ready; /* set by poll_abort_test_step_cb() on success */
};

static void poll_abort_test_step_cb(size_t idx, void *arg)
{
    struct poll_abort_test_ctx *ctx = arg;
    uint64_t revents = 0;
    int i;

    if (idx != ctx->trigger_idx)
        return;

    if (SSL_write(ctx->peer_writer, "x", 1) != 1)
        return;

    /* Force the data through synchronously so target is ready by the time we return. */
    for (i = 0; i < 1000; ++i) {
        if (!ossl_quic_conn_poll_events(ctx->target, ctx->target_events,
                /* do_tick = */ 1, &revents))
            return;

        if (revents != 0) {
            ctx->made_ready = 1;
            return;
        }

        OSSL_sleep(1);
    }
}

DEF_FUNC(check_poll_abort_blocking)
{
    int ok = 0;
    SSL *C, *C0, *Cb0, *Lb0;
    QUIC_CHANNEL *ch0;
    QUIC_REACTOR *rtor0;
    SSL_POLL_ITEM items[2] = { 0 };
    size_t result_count = SIZE_MAX, waiters_before, waiters_after;
    struct poll_abort_test_ctx ctx;
    const struct timeval z_timeout = { 0 };

    /*
     * C0 and Cb0 are streams of two independent client connections, and so
     * belong to two independent QUIC_REACTORs. poll_abort_test_step_cb() below
     * forces Cb0 ready by ticking its reactor directly, on this thread, while
     * C0's blocking section is still open. Ticking a reactor with a nonzero
     * cur_blocking_waiters calls rtor_notify_other_threads(), which waits for
     * another thread to clear the notifier signal.
     */
    REQUIRE_SSL_4(C, C0, Cb0, Lb0);

    items[0].desc = SSL_as_poll_descriptor(C0);
    items[0].events = SSL_POLL_EVENT_R;
    items[1].desc = SSL_as_poll_descriptor(Cb0);
    items[1].events = SSL_POLL_EVENT_R;

    /* Sanity check: nothing ready yet, so SSL_poll() will need to block. */
    if (!TEST_true(SSL_poll(items, OSSL_NELEM(items), sizeof(SSL_POLL_ITEM),
            &z_timeout, 0, &result_count))
        || !TEST_size_t_eq(result_count, 0))
        goto err;

    if (!TEST_ptr(ch0 = ossl_quic_conn_get_channel(C)))
        goto err;
    rtor0 = ossl_quic_channel_get_reactor(ch0);
    waiters_before = rtor0->cur_blocking_waiters;

    ctx.peer_writer = Lb0;
    ctx.target = Cb0;
    ctx.target_events = items[1].events;
    ctx.trigger_idx = 1;
    ctx.made_ready = 0;

    ossl_quic_poll_translate_test_step_cb_arg = &ctx;
    ossl_quic_poll_translate_test_step_cb = poll_abort_test_step_cb;

    result_count = SIZE_MAX;
    /*
     * No timeout: if the abort_blocking case were instead to actually block,
     * this call would hang forever rather than fail fast.
     */
    ok = TEST_true(SSL_poll(items, OSSL_NELEM(items), sizeof(SSL_POLL_ITEM),
        NULL, 0, &result_count));

    ossl_quic_poll_translate_test_step_cb = NULL;
    ossl_quic_poll_translate_test_step_cb_arg = NULL;

    if (!ok)
        goto err;

    ok = 0;
    if (!TEST_true(ctx.made_ready)
        || !TEST_size_t_ge(result_count, 1)
        || !TEST_true((items[1].revents & SSL_POLL_EVENT_R) != 0))
        goto err;

    /* The first item's blocking-section entry must have been balanced. */
    waiters_after = rtor0->cur_blocking_waiters;
    if (!TEST_size_t_eq(waiters_after, waiters_before))
        goto err;

    ok = 1;
err:
    ossl_quic_poll_translate_test_step_cb = NULL;
    ossl_quic_poll_translate_test_step_cb_arg = NULL;
    return ok;
}

DEF_SCRIPT(poll_abort_blocking,
    "test that SSL_poll() correctly handles an item becoming ready while blocking is being set up")
{
    OP_SIMPLE_PAIR_CONN_ND();

    OP_NEW_STREAM(C, C0, 0);
    OP_WRITE_B(C0, "probe0");

    OP_ACCEPT_CONN_WAIT1_ND(L, La, 0);
    OP_ACCEPT_STREAM_WAIT(La, La0, 0);
    OP_READ_EXPECT_B(La0, "probe0");

    /* A second, independent client connection to the same listener. */
    OP_NEW_SSL_C(Cb);
    OP_SET_PEER_ADDR_FROM(Cb, L);
    OP_CONNECT_WAIT(Cb);
    OP_SET_DEFAULT_STREAM_MODE(Cb, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_NEW_STREAM(Cb, Cb0, 0);
    OP_WRITE_B(Cb0, "probe1");

    OP_ACCEPT_CONN_WAIT1_ND(L, Lb, 0);
    OP_ACCEPT_STREAM_WAIT(Lb, Lb0, 0);
    OP_READ_EXPECT_B(Lb0, "probe1");

    OP_SELECT_SSL(0, C);
    OP_SELECT_SSL(1, C0);
    OP_SELECT_SSL(2, Cb0);
    OP_SELECT_SSL(3, Lb0);
    OP_FUNC(check_poll_abort_blocking);
}

/*
 * Test: poll_multi_reactor_cleanup
 * --------------------------------
 *
 * Exercise normal and translation-abort cleanup with two workers, each
 * polling two notifier-enabled reactors. Repeated items also check that
 * registrations are aggregated by reactor within each call.
 *
 * The fourth item's translation hook is a barrier. In the normal case it is
 * a NULL sentinel, reached after both reactors have been registered in
 * opposite orders. In the abort case only the first reactor is registered
 * at the barrier; the coordinator changes the fourth item's event mask to
 * writable so its registration on the other reactor takes the abort path.
 * Both variants must finish with no outstanding waiters or signals.
 */

#if defined(OPENSSL_THREADS)
struct poll_multi_reactor_ctx {
    CRYPTO_MUTEX *mu;
    CRYPTO_CONDVAR *cv;
    int arrived;
    int release;
    int done;
    int abort_blocking;
    int rc[2];
    size_t result_count[2];
};

struct poll_cleanup_thread_ctx {
    SSL *ssl0, *ssl1;
    SSL_POLL_ITEM items[4];
    size_t idx;
    struct poll_multi_reactor_ctx *ctx;
};

static int poll_cleanup_wait(struct poll_multi_reactor_ctx *ctx,
    int *counter, int expected)
{
    OSSL_TIME deadline = ossl_time_add(ossl_time_now(), ossl_seconds2time(10));
    int ok;

    ossl_crypto_mutex_lock(ctx->mu);
    while (*counter < expected
        && ossl_time_compare(ossl_time_now(), deadline) < 0)
        ossl_crypto_condvar_wait_timeout(ctx->cv, ctx->mu, deadline);
    ok = (*counter == expected);
    ossl_crypto_mutex_unlock(ctx->mu);
    return ok;
}

static void poll_cleanup_release(struct poll_multi_reactor_ctx *ctx, int stage)
{
    ossl_crypto_mutex_lock(ctx->mu);
    ctx->release = stage;
    ossl_crypto_condvar_broadcast(ctx->cv);
    ossl_crypto_mutex_unlock(ctx->mu);
}

static void poll_cleanup_join(struct poll_multi_reactor_ctx *ctx,
    CRYPTO_THREAD **threads, size_t num_threads)
{
    size_t i;

    /* Bound error-path cleanup as well as the normal worker completion. */
    if (!poll_cleanup_wait(ctx, &ctx->done, (int)num_threads))
        OPENSSL_die("SSL_poll cleanup workers are wedged", __FILE__, __LINE__);

    for (i = 0; i < num_threads; ++i) {
        ossl_crypto_thread_native_join(threads[i], NULL);
        ossl_crypto_thread_native_clean(threads[i]);
    }
}

/*
 * Arm the notifier exactly as rtor_notify_other_threads() does, but without
 * its condvar wait, so both reactors can be put into the required state
 * deterministically before the workers are released.
 */
static void poll_cleanup_signal_notifier(QUIC_REACTOR *rtor)
{
    ossl_crypto_mutex_lock(rtor->mutex);
    if (rtor->have_notifier && !rtor->signalled_notifier
        && rtor->cur_blocking_waiters > 0) {
        ossl_rio_notifier_signal(&rtor->notifier);
        rtor->signalled_notifier = 1;
    }
    ossl_crypto_mutex_unlock(rtor->mutex);
}

static void poll_cleanup_test_step_cb(size_t idx, void *arg)
{
    struct poll_multi_reactor_ctx *ctx = arg;

    if (idx != 3)
        return;

    ossl_crypto_mutex_lock(ctx->mu);
    if (!ctx->release) {
        ++ctx->arrived;
        ossl_crypto_condvar_broadcast(ctx->cv);
        while (!ctx->release)
            ossl_crypto_condvar_wait(ctx->cv, ctx->mu);
    }
    ossl_crypto_mutex_unlock(ctx->mu);
}

static CRYPTO_THREAD_RETVAL poll_cleanup_thread(void *arg)
{
    struct poll_cleanup_thread_ctx *d = arg;
    struct poll_multi_reactor_ctx *ctx = d->ctx;
    SSL_POLL_ITEM *items = d->items;
    const struct timeval timeout = { 1, 0 };
    size_t result_count = 0, i;
    int rc;

    items[0].desc = SSL_as_poll_descriptor(d->ssl0);
    items[1].desc = SSL_as_poll_descriptor(ctx->abort_blocking ? d->ssl0 : d->ssl1);
    items[2].desc = SSL_as_poll_descriptor(ctx->abort_blocking ? NULL : d->ssl0);
    items[3].desc = SSL_as_poll_descriptor(ctx->abort_blocking ? d->ssl1 : NULL);
    for (i = 0; i < OSSL_NELEM(d->items); ++i)
        items[i].events = SSL_POLL_EVENT_R;

    /* Do not tick while the other worker may be stopped at the test barrier. */
    rc = SSL_poll(items, OSSL_NELEM(d->items), sizeof(SSL_POLL_ITEM),
        &timeout, SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count);

    ossl_crypto_mutex_lock(ctx->mu);
    ctx->rc[d->idx] = rc;
    ctx->result_count[d->idx] = result_count;
    ++ctx->done;
    ossl_crypto_condvar_broadcast(ctx->cv);
    ossl_crypto_mutex_unlock(ctx->mu);
    return 0;
}
#endif

DEF_FUNC(check_poll_multi_reactor_cleanup)
{
    int ok = 0;
    uint64_t abort_blocking;
#if !defined(OPENSSL_THREADS)
    F_POP(abort_blocking);
    TEST_skip("threading not supported, skipping");
    F_SKIP_REST();
err:
    return ok;
#else
    SSL *stream_a0, *stream_a1, *stream_b0, *stream_b1, *conn;
    QUIC_CHANNEL *ch;
    QUIC_REACTOR *rtor[2];
    CRYPTO_THREAD *thread[2] = { NULL, NULL };
    size_t i, started = 0;
    int state_ok;
    struct poll_multi_reactor_ctx ctx = { 0 };
    struct poll_cleanup_thread_ctx worker[2] = { 0 };

    F_POP(abort_blocking);
    REQUIRE_SSL_4(stream_a0, stream_a1, stream_b0, stream_b1);
    ctx.abort_blocking = (abort_blocking != 0);

    for (i = 0; i < 2; ++i)
        if (!TEST_ptr(conn = SSL_get0_connection(i == 0 ? stream_a0
                                                        : stream_b0))
            || !TEST_ptr(ch = ossl_quic_conn_get_channel(conn))
            || !TEST_ptr(rtor[i] = ossl_quic_channel_get_reactor(ch)))
            return 0;

    if (rtor[0] == rtor[1]
        || !rtor[0]->have_notifier
        || !rtor[1]->have_notifier) {
        TEST_skip("test requires two distinct notifier-enabled reactors");
        F_SKIP_REST();
    }

    if ((ctx.mu = ossl_crypto_mutex_new()) == NULL
        || (ctx.cv = ossl_crypto_condvar_new()) == NULL)
        goto err;

    worker[0].ssl0 = stream_a0;
    worker[0].ssl1 = stream_b0;
    worker[1].ssl0 = stream_b1;
    worker[1].ssl1 = stream_a1;
    for (i = 0; i < 2; ++i) {
        worker[i].idx = i;
        worker[i].ctx = &ctx;
    }

    ossl_quic_poll_translate_test_step_cb_arg = &ctx;
    ossl_quic_poll_translate_test_step_cb = poll_cleanup_test_step_cb;

    for (i = 0; i < 2; ++i) {
        if ((thread[i] = ossl_crypto_thread_native_start(poll_cleanup_thread,
                 &worker[i], 1))
            == NULL)
            goto err_join;
        ++started;
    }

    if (!TEST_true(poll_cleanup_wait(&ctx, &ctx.arrived, 2)))
        goto err_join;

    /* The barrier keeps the waiter counts stable until release. */
    state_ok = 1;
    for (i = 0; i < 2; ++i) {
        ossl_crypto_mutex_lock(rtor[i]->mutex);
        if (!TEST_size_t_eq(rtor[i]->cur_blocking_waiters,
                ctx.abort_blocking ? 1 : 2))
            state_ok = 0;
        ossl_crypto_mutex_unlock(rtor[i]->mutex);
    }
    if (!state_ok)
        goto err_join;

    for (i = 0; i < 2; ++i)
        poll_cleanup_signal_notifier(rtor[i]);

    /* The workers are at the barrier and cannot read these items yet. */
    if (ctx.abort_blocking)
        for (i = 0; i < 2; ++i)
            worker[i].items[3].events = SSL_POLL_EVENT_W;

    poll_cleanup_release(&ctx, 1);

    /* Do not let a cleanup regression hang the test process. */
    if (!TEST_true(poll_cleanup_wait(&ctx, &ctx.done, 2)))
        goto err_wedge;

    ossl_crypto_mutex_lock(ctx.mu);
    state_ok = 1;
    for (i = 0; i < 2; ++i)
        if (!TEST_int_eq(ctx.rc[i], 1)
            || !TEST_size_t_eq(ctx.result_count[i], ctx.abort_blocking ? 1 : 0))
            state_ok = 0;
    ossl_crypto_mutex_unlock(ctx.mu);
    if (!state_ok)
        goto err_join;

    state_ok = 1;
    for (i = 0; i < 2; ++i) {
        ossl_crypto_mutex_lock(rtor[i]->mutex);
        if (!TEST_size_t_eq(rtor[i]->cur_blocking_waiters, 0))
            state_ok = 0;
        if (!TEST_int_eq(rtor[i]->signalled_notifier, 0))
            state_ok = 0;
        ossl_crypto_mutex_unlock(rtor[i]->mutex);
    }
    if (!state_ok)
        goto err_join;

    ok = 1;

err_join:
    /* Release any worker stopped at the registration barrier. */
    poll_cleanup_release(&ctx, 1);
    poll_cleanup_join(&ctx, thread, started);
    goto err;

err_wedge:
    /* Normal cleanup would re-enter reactors held by the wedged workers. */
    OPENSSL_die("SSL_poll cleanup workers are wedged", __FILE__, __LINE__);

err:
    ossl_quic_poll_translate_test_step_cb = NULL;
    ossl_quic_poll_translate_test_step_cb_arg = NULL;
    ossl_crypto_condvar_free(&ctx.cv);
    ossl_crypto_mutex_free(&ctx.mu);
    return ok;
#endif
}

DEF_SCRIPT(poll_multi_reactor_cleanup,
    "verify SSL_poll() multi-reactor two-phase cleanup does not deadlock")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();

    OP_NEW_STREAM(C, C0, 0);
    OP_NEW_STREAM(C, C1, 0);

    /* A second, independent client connection (its own reactor). */
    OP_NEW_SSL_C(Cb);
    OP_SET_PEER_ADDR_FROM(Cb, L);
    OP_CONNECT_WAIT(Cb);
    OP_SET_DEFAULT_STREAM_MODE(Cb, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_NEW_STREAM(Cb, Cb0, 0);
    OP_NEW_STREAM(Cb, Cb1, 0);

    OP_SELECT_SSL(0, C0);
    OP_SELECT_SSL(1, C1);
    OP_SELECT_SSL(2, Cb0);
    OP_SELECT_SSL(3, Cb1);
    for (i = 0; i < 2; ++i) {
        OP_PUSH_U64(i);
        OP_FUNC(check_poll_multi_reactor_cleanup);
    }
}

/*
 * Test: poll_notification_generation
 * ---------------------------------
 *
 * Pause a worker after deregistration but before draining its wait context.
 * Complete that notification cycle and start another before letting it drain.
 * The worker must finish while the later cycle is still signalled.
 */
#if defined(OPENSSL_THREADS)
struct poll_generation_thread_ctx {
    QUIC_REACTOR *rtor;
    struct poll_multi_reactor_ctx *ctx;
};

static CRYPTO_THREAD_RETVAL poll_generation_thread(void *arg)
{
    struct poll_generation_thread_ctx *d = arg;
    struct poll_multi_reactor_ctx *ctx = d->ctx;
    QUIC_REACTOR_WAIT_CTX wctx;
    int ok;

    ossl_quic_reactor_wait_ctx_init(&wctx);
    ossl_crypto_mutex_lock(d->rtor->mutex);
    ok = ossl_quic_reactor_wait_ctx_enter(&wctx, d->rtor);
    ossl_crypto_mutex_unlock(d->rtor->mutex);
    if (!ok)
        goto end;

    ossl_crypto_mutex_lock(ctx->mu);
    ctx->arrived = 1;
    ossl_crypto_condvar_broadcast(ctx->cv);
    while (ctx->release < 1)
        ossl_crypto_condvar_wait(ctx->cv, ctx->mu);
    ossl_crypto_mutex_unlock(ctx->mu);

    ossl_crypto_mutex_lock(d->rtor->mutex);
    ossl_quic_reactor_wait_ctx_deregister(&wctx, d->rtor);
    ossl_crypto_mutex_unlock(d->rtor->mutex);

    ossl_crypto_mutex_lock(ctx->mu);
    ctx->arrived = 2;
    ossl_crypto_condvar_broadcast(ctx->cv);
    while (ctx->release < 2)
        ossl_crypto_condvar_wait(ctx->cv, ctx->mu);
    ossl_crypto_mutex_unlock(ctx->mu);

    ossl_quic_reactor_wait_ctx_drain(&wctx);

end:
    ossl_quic_reactor_wait_ctx_cleanup(&wctx);
    ossl_crypto_mutex_lock(ctx->mu);
    ctx->rc[0] = ok;
    ++ctx->done;
    ossl_crypto_condvar_broadcast(ctx->cv);
    ossl_crypto_mutex_unlock(ctx->mu);
    return 0;
}
#endif

DEF_FUNC(check_poll_notification_generation)
{
    int ok = 0;
#if !defined(OPENSSL_THREADS)
    TEST_skip("threading not supported, skipping");
    F_SKIP_REST();
err:
    return ok;
#else
    SSL *conn;
    QUIC_CHANNEL *ch;
    QUIC_REACTOR *rtor;
    CRYPTO_THREAD *thread[1] = { NULL };
    struct poll_multi_reactor_ctx ctx = { 0 };
    struct poll_generation_thread_ctx worker;
    uint64_t generation, cleanup_generation = 0;
    size_t started = 0;
    int registered = 0, need_wait = 0, state_ok;

    REQUIRE_SSL(conn);
    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(conn))
        || !TEST_ptr(rtor = ossl_quic_channel_get_reactor(ch)))
        return 0;

    if (!rtor->have_notifier) {
        TEST_skip("test requires a notifier-enabled reactor");
        F_SKIP_REST();
    }

    if ((ctx.mu = ossl_crypto_mutex_new()) == NULL
        || (ctx.cv = ossl_crypto_condvar_new()) == NULL)
        goto err;

    ossl_crypto_mutex_lock(rtor->mutex);
    state_ok = TEST_size_t_eq(rtor->cur_blocking_waiters, 0)
        && TEST_int_eq(rtor->signalled_notifier, 0);
    generation = rtor->notify_generation;
    if (state_ok) {
        ossl_quic_reactor_enter_blocking_section(rtor);
        registered = 1;
    }
    ossl_crypto_mutex_unlock(rtor->mutex);
    if (!state_ok)
        goto err;

    worker.rtor = rtor;
    worker.ctx = &ctx;
    if (!TEST_ptr(thread[0] = ossl_crypto_thread_native_start(
                      poll_generation_thread, &worker, 1)))
        goto err_join;
    started = 1;

    if (!TEST_true(poll_cleanup_wait(&ctx, &ctx.arrived, 1)))
        goto err_join;

    poll_cleanup_signal_notifier(rtor);
    poll_cleanup_release(&ctx, 1);
    if (!TEST_true(poll_cleanup_wait(&ctx, &ctx.arrived, 2)))
        goto err_join;

    ossl_crypto_mutex_lock(rtor->mutex);
    state_ok = TEST_size_t_eq(rtor->cur_blocking_waiters, 1)
        && TEST_int_eq(rtor->signalled_notifier, 1)
        && TEST_uint64_t_eq(rtor->notify_generation, generation);
    if (state_ok) {
        /* The coordinator is the last registered waiter for this cycle. */
        ossl_quic_reactor_leave_blocking_section(rtor);
        registered = 0;
        state_ok = TEST_uint64_t_eq(rtor->notify_generation, generation + 1);
        if (state_ok) {
            ossl_quic_reactor_enter_blocking_section(rtor);
            registered = 1;
            ossl_rio_notifier_signal(&rtor->notifier);
            rtor->signalled_notifier = 1;
        }
    }
    ossl_crypto_mutex_unlock(rtor->mutex);
    if (!state_ok)
        goto err_join;

    poll_cleanup_release(&ctx, 2);
    if (!TEST_true(poll_cleanup_wait(&ctx, &ctx.done, 1))
        || !TEST_int_eq(ctx.rc[0], 1))
        goto err_join;

    /* Finishing the old wait must not consume the later notification. */
    ossl_crypto_mutex_lock(rtor->mutex);
    ok = TEST_size_t_eq(rtor->cur_blocking_waiters, 1)
        && TEST_int_eq(rtor->signalled_notifier, 1)
        && TEST_uint64_t_eq(rtor->notify_generation, generation + 1);
    ossl_crypto_mutex_unlock(rtor->mutex);

err_join:
    if (registered) {
        ossl_crypto_mutex_lock(rtor->mutex);
        need_wait = ossl_quic_reactor_deregister_blocking_section(rtor,
            &cleanup_generation);
        ossl_crypto_mutex_unlock(rtor->mutex);
    }
    poll_cleanup_release(&ctx, 2);
    poll_cleanup_join(&ctx, thread, started);
    if (need_wait)
        ossl_quic_reactor_wait_for_notifier_clear(rtor, cleanup_generation);

    ossl_crypto_mutex_lock(rtor->mutex);
    if (!TEST_size_t_eq(rtor->cur_blocking_waiters, 0)
        || !TEST_int_eq(rtor->signalled_notifier, 0))
        ok = 0;
    ossl_crypto_mutex_unlock(rtor->mutex);

err:
    ossl_crypto_condvar_free(&ctx.cv);
    ossl_crypto_mutex_free(&ctx.mu);
    return ok;
#endif
}

DEF_SCRIPT(poll_notification_generation,
    "verify a QUIC poll wait completes independently of later notification cycles")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_SELECT_SSL(0, C);
    OP_FUNC(check_poll_notification_generation);
}

DEF_FUNC(check_writeable)
{
    int ok = 0;
    SSL *ssl;
    SSL_POLL_ITEM item;
    size_t result_count = 0;
    uint64_t expect;
    const struct timeval z_timeout = { 0 }, *p_timeout = &z_timeout;

    F_POP(expect);
    REQUIRE_SSL(ssl);

    item.desc = SSL_as_poll_descriptor(ssl);
    item.events = SSL_POLL_EVENT_W;
    item.revents = 0;

    /* Zero-timeout call. */
    result_count = SIZE_MAX;
    if (!TEST_true(SSL_poll(&item, 1, sizeof(SSL_POLL_ITEM),
            p_timeout, 0, &result_count)))
        goto err;

    ok = (!!(item.revents & SSL_POLL_EVENT_W) == expect);

err:
    return ok;
}

DEF_SCRIPT(check_cwm, "check stream obeys cwm")
{
    OP_SIMPLE_PAIR_CONN();

    /* Create the initial stream by writing some data */
    OP_WRITE_RAND(C, 1024);

    /* We should be writeable at the start */
    OP_PUSH_U64(1);
    OP_SELECT_SSL(0, C);
    OP_FUNC(check_writeable);

    /* Default stream cwm is 512k (we already sent 1k). Consume all the rest */
    OP_WRITE_RAND(C, 511 * 1024);

    /* Confirm we are no longer writeable */
    OP_PUSH_U64(0);
    OP_SELECT_SSL(0, C);
    OP_FUNC(check_writeable);

    /* We now expect writes to fail */
    OP_WRITE_FAIL(C);
}

/*
 * Test: conn_max_data_after_read
 * ------------------------------
 *
 * Reading from a stream retires bytes on both the stream-level and the
 * connection-level RXFC. With several streams, the connection-level window can
 * need a MAX_DATA frame while no single stream window needs MAX_STREAM_DATA,
 * so no stream becomes active. The channel must still be ticked so MAX_DATA is
 * sent; otherwise a peer blocked on connection credit stalls until some
 * unrelated timer fires (OpenSSL does not send DATA_BLOCKED).
 *
 * Default windows are 512 KiB per stream and 768 KiB per connection, and a
 * window is bumped once 1/4 of it has been retired. Reading 100 KiB from each
 * of 4 streams retires 400 KiB on the connection (well over 192 KiB) but only
 * 100 KiB per stream (under 128 KiB).
 *
 * All data is received before reading starts, and the reads happen within a
 * single op so fake time does not advance and no timer can tick the channel.
 * The only tick that can send MAX_DATA is the autotick inside SSL_read.
 */
#define FC_TEST_NUM_STREAMS 4
#define FC_TEST_STREAM_BYTES (100 * 1024)

DEF_FUNC(wait_for_pending)
{
    int ok = 0;
    SSL *ssl;
    uint64_t expect;

    F_POP(expect);
    REQUIRE_SSL(ssl);

    if ((uint64_t)SSL_pending(ssl) < expect)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

DEF_FUNC(check_conn_max_data_sent)
{
    int ok = 0;
    SSL *conn, *stream[FC_TEST_NUM_STREAMS];
    QUIC_CHANNEL *ch;
    QUIC_STREAM *qs = NULL;
    QUIC_RXFC *conn_rxfc;
    unsigned char buf[4096];
    size_t i, total, want, bytes_read;

    REQUIRE_SSL_5(conn, stream[0], stream[1], stream[2], stream[3]);

    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(conn)))
        goto err;

    for (i = 0; i < FC_TEST_NUM_STREAMS; ++i) {
        for (total = 0; total < FC_TEST_STREAM_BYTES; total += bytes_read) {
            want = FC_TEST_STREAM_BYTES - total;
            if (want > sizeof(buf))
                want = sizeof(buf);

            if (!TEST_true(SSL_read_ex(stream[i], buf, want, &bytes_read)))
                goto err;
        }

        qs = ossl_quic_stream_map_get_by_id(ossl_quic_channel_get_qsm(ch),
            SSL_get_stream_id(stream[i]));
        if (!TEST_ptr(qs))
            goto err;

        /*
         * Precondition: the stream-level window was not bumped, so this
         * stream did not become active and cannot be what schedules the
         * channel.
         */
        if (!TEST_false(ossl_quic_rxfc_has_cwm_changed(&qs->rxfc, 0)))
            goto err;
    }

    if (!TEST_ptr(conn_rxfc = ossl_quic_rxfc_get_parent(&qs->rxfc)))
        goto err;

    /* Precondition: the connection-level window was bumped. */
    if (!TEST_uint64_t_gt(ossl_quic_rxfc_get_cwm(conn_rxfc), 768 * 1024))
        goto err;

    /*
     * The TX packetiser clears the flag when it sends MAX_DATA. If it is still
     * set, the channel was not ticked after the window was bumped.
     */
    if (!TEST_false(ossl_quic_rxfc_has_cwm_changed(conn_rxfc, 0)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(conn_max_data_after_read,
    "MAX_DATA is sent when only the connection-level window needs updating")
{
    OP_SIMPLE_PAIR_CONN_ND();

    /* Open 4 client streams; the server learns of each when it gets data. */
    OP_NEW_STREAM(C, C0, 0);
    OP_WRITE_B(C0, "s");
    OP_NEW_STREAM(C, C1, 0);
    OP_WRITE_B(C1, "s");
    OP_NEW_STREAM(C, C2, 0);
    OP_WRITE_B(C2, "s");
    OP_NEW_STREAM(C, C3, 0);
    OP_WRITE_B(C3, "s");

    /*
     * Accept order may differ from creation order; this does not matter as
     * every stream carries the same data.
     */
    OP_ACCEPT_CONN_WAIT1_ND(L, La, 0);
    OP_ACCEPT_STREAM_WAIT(La, La0, 0);
    OP_READ_EXPECT_B(La0, "s");
    OP_ACCEPT_STREAM_WAIT(La, La1, 0);
    OP_READ_EXPECT_B(La1, "s");
    OP_ACCEPT_STREAM_WAIT(La, La2, 0);
    OP_READ_EXPECT_B(La2, "s");
    OP_ACCEPT_STREAM_WAIT(La, La3, 0);
    OP_READ_EXPECT_B(La3, "s");

    /* 400 KiB total: fits both the stream and the connection windows. */
    OP_WRITE_RAND(La0, FC_TEST_STREAM_BYTES);
    OP_WRITE_RAND(La1, FC_TEST_STREAM_BYTES);
    OP_WRITE_RAND(La2, FC_TEST_STREAM_BYTES);
    OP_WRITE_RAND(La3, FC_TEST_STREAM_BYTES);

    /* Let everything arrive at the client without reading any of it. */
    OP_SELECT_SSL(0, C0);
    OP_PUSH_U64(FC_TEST_STREAM_BYTES);
    OP_FUNC(wait_for_pending);
    OP_SELECT_SSL(0, C1);
    OP_PUSH_U64(FC_TEST_STREAM_BYTES);
    OP_FUNC(wait_for_pending);
    OP_SELECT_SSL(0, C2);
    OP_PUSH_U64(FC_TEST_STREAM_BYTES);
    OP_FUNC(wait_for_pending);
    OP_SELECT_SSL(0, C3);
    OP_PUSH_U64(FC_TEST_STREAM_BYTES);
    OP_FUNC(wait_for_pending);

    OP_SELECT_SSL(0, C);
    OP_SELECT_SSL(1, C0);
    OP_SELECT_SSL(2, C1);
    OP_SELECT_SSL(3, C2);
    OP_SELECT_SSL(4, C3);
    OP_FUNC(check_conn_max_data_sent);
}

/*
 * Test: max_streams_after_accept
 * ------------------------------
 *
 * Two application actions create work which only a full channel tick can do:
 *
 *   - SSL_accept_stream retires stream credit. The default stream count window
 *     is a fixed 100 and is bumped once 1/4 of it (25 streams) is retired,
 *     at which point MAX_STREAMS must be sent;
 *
 *   - SSL_free on a stream whose receive part is terminal makes it ready for
 *     GC, and GC only runs in a channel tick.
 *
 * Neither marks a stream active, so the channel must be scheduled explicitly.
 * As in conn_max_data_after_read, the checks run within one op, so fake time
 * does not advance and the only tick is the explicit SSL_handle_events call.
 */
#define MS_TEST_NUM_STREAMS 25

DEF_FUNC(open_uni_streams)
{
    int ok = 0;
    SSL *conn, *s;
    size_t i, written;

    REQUIRE_SSL(conn);

    for (i = 0; i < MS_TEST_NUM_STREAMS; ++i) {
        if (!TEST_ptr(s = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI)))
            goto err;

        /* Concluded, so freeing the stream does not reset it. */
        if (!TEST_true(SSL_write_ex(s, "x", 1, &written))
            || !TEST_true(SSL_stream_conclude(s, 0))) {
            SSL_free(s);
            goto err;
        }

        SSL_free(s);
    }

    ok = 1;
err:
    return ok;
}

DEF_FUNC(wait_for_accept_queue)
{
    int ok = 0;
    SSL *conn;
    uint64_t expect;

    F_POP(expect);
    REQUIRE_SSL(conn);

    if ((uint64_t)SSL_get_accept_stream_queue_len(conn) < expect)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

DEF_FUNC(check_max_streams_and_gc)
{
    int ok = 0;
    SSL *conn, *s[MS_TEST_NUM_STREAMS] = { NULL };
    uint64_t id[MS_TEST_NUM_STREAMS];
    QUIC_CHANNEL *ch;
    QUIC_STREAM_MAP *qsm;
    QUIC_STREAM *qs;
    QUIC_RXFC *ms_rxfc;
    size_t i;

    REQUIRE_SSL(conn);

    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(conn))
        || !TEST_ptr(qsm = ossl_quic_channel_get_qsm(ch))
        || !TEST_ptr(ms_rxfc = qsm->max_streams_uni_rxfc))
        goto err;

    /* Precondition: nothing pending before we start accepting. */
    if (!TEST_false(ossl_quic_rxfc_has_cwm_changed(ms_rxfc, 0)))
        goto err;

    for (i = 0; i < MS_TEST_NUM_STREAMS; ++i) {
        /* Only the uni streams are queued; the bidi C0 was accepted earlier. */
        if (!TEST_ptr(s[i] = SSL_accept_stream(conn, 0)))
            goto err;

        id[i] = SSL_get_stream_id(s[i]);
    }

    /* Precondition: the stream count window was bumped. */
    if (!TEST_uint64_t_gt(ossl_quic_rxfc_get_cwm(ms_rxfc),
            (uint64_t)MS_TEST_NUM_STREAMS * 4))
        goto err;

    /*
     * One tick must send MAX_STREAMS; the TX packetiser clears the flag when
     * it does.
     */
    SSL_handle_events(conn);
    if (!TEST_false(ossl_quic_rxfc_has_cwm_changed(ms_rxfc, 0)))
        goto err;

    /*
     * The peer sent each stream's data and FIN, so the receive parts are
     * terminal and freeing the streams makes them ready for GC.
     */
    for (i = 0; i < MS_TEST_NUM_STREAMS; ++i) {
        SSL_free(s[i]);
        s[i] = NULL;

        qs = ossl_quic_stream_map_get_by_id(qsm, id[i]);
        if (!TEST_ptr(qs) || !TEST_true(qs->ready_for_gc))
            goto err;
    }

    /* One tick must GC them. */
    SSL_handle_events(conn);
    for (i = 0; i < MS_TEST_NUM_STREAMS; ++i)
        if (!TEST_ptr_null(ossl_quic_stream_map_get_by_id(qsm, id[i])))
            goto err;

    ok = 1;
err:
    for (i = 0; i < MS_TEST_NUM_STREAMS; ++i)
        SSL_free(s[i]);
    return ok;
}

DEF_SCRIPT(max_streams_after_accept,
    "MAX_STREAMS is sent after SSL_accept_stream and freed streams are GC'd")
{
    OP_SIMPLE_PAIR_CONN_ND();

    /* Establish the server-side connection object. */
    OP_NEW_STREAM(C, C0, 0);
    OP_WRITE_B(C0, "s");
    OP_ACCEPT_CONN_WAIT1_ND(L, La, 0);
    OP_ACCEPT_STREAM_WAIT(La, La0, 0);
    OP_READ_EXPECT_B(La0, "s");

    OP_SELECT_SSL(0, C);
    OP_FUNC(open_uni_streams);

    OP_SELECT_SSL(0, La);
    OP_PUSH_U64(MS_TEST_NUM_STREAMS);
    OP_FUNC(wait_for_accept_queue);

    OP_SELECT_SSL(0, La);
    OP_FUNC(check_max_streams_and_gc);
}

/*
 * Test: port_tick_fallback_scan
 * -----------------------------
 *
 * If the port timer heap cannot be grown, the port marks it broken and falls
 * back to ticking every channel on every port tick (using ch_tick_can_skip to
 * avoid needless full ticks). Allocation failure is impractical to provoke
 * here (it needs more than 64 channels on one port), so force the broken
 * state on both the client and server ports of a live connection and check
 * that the connection keeps working: data both ways, a new stream, FIN.
 */
DEF_FUNC(force_timer_heap_broken)
{
    int ok = 0;
    SSL *conn;
    QUIC_CHANNEL *ch;
    QUIC_PORT *port;

    REQUIRE_SSL(conn);

    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(conn))
        || !TEST_ptr(port = ossl_quic_channel_get0_port(ch)))
        goto err;

    port->timer_heap_broken = 1;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(port_tick_fallback_scan,
    "connection keeps working when the port falls back to a full channel scan")
{
    OP_SIMPLE_PAIR_CONN_ND();

    OP_NEW_STREAM(C, C0, 0);
    OP_WRITE_B(C0, "apple");
    OP_ACCEPT_CONN_WAIT1_ND(L, La, 0);
    OP_ACCEPT_STREAM_WAIT(La, La0, 0);
    OP_READ_EXPECT_B(La0, "apple");

    OP_SELECT_SSL(0, C);
    OP_FUNC(force_timer_heap_broken);
    OP_SELECT_SSL(0, La);
    OP_FUNC(force_timer_heap_broken);

    OP_WRITE_B(La0, "orange");
    OP_READ_EXPECT_B(C0, "orange");

    OP_NEW_STREAM(C, C1, 0);
    OP_WRITE_B(C1, "strawberry");
    OP_ACCEPT_STREAM_WAIT(La, La1, 0);
    OP_READ_EXPECT_B(La1, "strawberry");

    OP_CONCLUDE(C1);
    OP_EXPECT_FIN(La1);
    OP_WRITE_B(La1, "kiwi");
    OP_READ_EXPECT_B(C1, "kiwi");
    OP_CONCLUDE(La1);
    OP_EXPECT_FIN(C1);
}

/*
 * Test: blocked_write_retried
 * ---------------------------
 *
 * When the network write blocks (e.g. a full UDP send buffer), datagrams stay
 * queued in the channel's QTX. The channel must stay scheduled so the next
 * tick retries the flush; nothing else would (no RX, timers not due).
 *
 * A filter BIO on the client's wbio reports "0 messages sent", which QTX
 * treats as a transient failure. With the filter blocking, data is written;
 * then, within a single op (fake time frozen, so no timer can fire), the
 * filter is unblocked and one SSL_handle_events must drain the queue.
 */
#define BIO_TYPE_BLOCKW_FILTER (0x81 | BIO_TYPE_FILTER)
static BIO_METHOD *blockw_filter_meth;
static int blockw_blocked;

static int blockw_sendmmsg(BIO *b, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    BIO *next = BIO_next(b);

    if (next == NULL)
        return 0;

    if (blockw_blocked) {
        /* Transient failure: nothing sent, datagrams stay queued. */
        *msgs_processed = 0;
        return 1;
    }

    return BIO_sendmmsg(next, msg, stride, num_msg, flags, msgs_processed);
}

static long blockw_ctrl(BIO *b, int cmd, long larg, void *parg)
{
    BIO *next = BIO_next(b);

    if (next == NULL)
        return -1;

    return BIO_ctrl(next, cmd, larg, parg);
}

DEF_FUNC(blockw_arm)
{
    int ok = 0;
    SSL *conn;
    BIO *filter, *real_wbio;

    REQUIRE_SSL(conn);

    if (blockw_filter_meth == NULL) {
        if (!TEST_ptr(blockw_filter_meth = BIO_meth_new(BIO_TYPE_BLOCKW_FILTER,
                          "Blocking write filter")))
            goto err;
        if (!TEST_true(BIO_meth_set_sendmmsg(blockw_filter_meth,
                blockw_sendmmsg))
            || !TEST_true(BIO_meth_set_ctrl(blockw_filter_meth, blockw_ctrl)))
            goto err;
    }

    if (!TEST_ptr(real_wbio = SSL_get_wbio(conn))
        || !TEST_true(BIO_up_ref(real_wbio)))
        goto err;

    if (!TEST_ptr(filter = BIO_new(blockw_filter_meth))) {
        BIO_free(real_wbio);
        goto err;
    }

    if (!TEST_ptr(BIO_push(filter, real_wbio))) {
        BIO_free(real_wbio);
        BIO_free(filter);
        goto err;
    }

    blockw_blocked = 1;
    SSL_set0_wbio(conn, filter);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(blockw_check_retry)
{
    int ok = 0;
    SSL *conn;
    QUIC_CHANNEL *ch;

    REQUIRE_SSL(conn);

    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(conn)))
        goto err;

    /* Precondition: the blocked write left datagrams queued. */
    if (!TEST_size_t_gt(ossl_qtx_get_queue_len_datagrams(ch->qtx), 0))
        goto err;

    blockw_blocked = 0;

    /* One tick must retry the flush. */
    SSL_handle_events(conn);
    if (!TEST_size_t_eq(ossl_qtx_get_queue_len_datagrams(ch->qtx), 0))
        goto err;

    ok = 1;
err:
    blockw_blocked = 0;
    return ok;
}

DEF_SCRIPT(blocked_write_retried,
    "datagrams left queued by a blocked network write are retried")
{
    OP_SIMPLE_PAIR_CONN_ND();

    OP_NEW_STREAM(C, C0, 0);
    OP_WRITE_B(C0, "apple");
    OP_ACCEPT_CONN_WAIT1_ND(L, La, 0);
    OP_ACCEPT_STREAM_WAIT(La, La0, 0);
    OP_READ_EXPECT_B(La0, "apple");

    OP_SELECT_SSL(0, C);
    OP_FUNC(blockw_arm);

    OP_WRITE_B(C0, "orange");

    OP_SELECT_SSL(0, C);
    OP_FUNC(blockw_check_retry);

    OP_READ_EXPECT_B(La0, "orange");
}

/*
 * Test: idle_timeout_fires
 * ------------------------
 *
 * With no traffic and no application calls, only the timer heap can tick a
 * channel. Let the connection go quiet, skip fake time past the negotiated
 * idle timeout (30 s by default) and check both sides terminate with the
 * local idle timeout cause.
 */
DEF_SCRIPT(idle_timeout_fires,
    "idle timeout terminates a quiet connection on both sides")
{
    OP_SIMPLE_PAIR_CONN_ND();

    OP_NEW_STREAM(C, C0, 0);
    OP_WRITE_B(C0, "apple");
    OP_ACCEPT_CONN_WAIT1_ND(L, La, 0);
    OP_ACCEPT_STREAM_WAIT(La, La0, 0);
    OP_READ_EXPECT_B(La0, "apple");

    /*
     * Real UDP sockets: give in-flight datagrams (e.g. ACKs) time to arrive
     * and be processed before skipping time, so nothing refreshes the idle
     * timer afterwards.
     */
    OP_SLEEP(100);
    OP_SLEEP(1);
    OP_SLEEP(1);

    OP_SKIP_TIME(35000);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_LOCAL_ERR_IDLE_TIMEOUT, 0, 0);
    OP_EXPECT_CONN_CLOSE_INFO(La, OSSL_QUIC_LOCAL_ERR_IDLE_TIMEOUT, 0, 0);
}

/*
 * Test: many_conns_partial_teardown
 * ---------------------------------
 *
 * Several connections on one listener port, so the server port's timer heap
 * and active list hold many channels. Free half of them (client and server
 * side) while the others stay up, then keep exchanging data on the rest. This
 * exercises channel removal from the active list and the timer heap under
 * live traffic.
 *
 * RADIX object names are normally stringified macro arguments; generated
 * names need storage which outlives script execution, hence the static
 * arrays and the MC_* variants of the ops below.
 */
#define MC_NUM_CONNS 12

static char mc_c_name[MC_NUM_CONNS][16];
static char mc_s_name[MC_NUM_CONNS][16];

#define MC_SELECT(slot, namep) \
    (OP_PUSH_U64(slot), OP_PUSH_PZ(namep), OP_FUNC(hf_select_ssl))

#define MC_NEW_SSL_C(namep) \
    (OP_PUSH_PZ(namep), OP_PUSH_U64(0), OP_FUNC(hf_new_ssl))

#define MC_SET_PEER_ADDR_FROM_L(namep) \
    (MC_SELECT(0, namep), OP_SELECT_SSL(1, L), OP_FUNC(hf_set_peer_addr_from))

#define MC_CONNECT_WAIT(namep) \
    (MC_SELECT(0, namep), OP_PUSH_U64(0), OP_FUNC(hf_connect_wait))

#define MC_ACCEPT_CONN_WAIT_L(namep)                         \
    (OP_SELECT_SSL(0, L), OP_PUSH_PZ(namep), OP_PUSH_U64(0), \
        OP_FUNC(hf_accept_conn))

#define MC_WRITE_B(namep, buf) \
    (MC_SELECT(0, namep), OP_PUSH_BUFP((buf), sizeof(buf)), OP_FUNC(hf_write))

#define MC_READ_EXPECT_B(namep, buf)                        \
    (MC_SELECT(0, namep), OP_PUSH_BUFP((buf), sizeof(buf)), \
        OP_FUNC(hf_read_expect))

#define MC_UNBIND(namep) \
    (OP_PUSH_PZ(namep), OP_FUNC(hf_unbind))

DEF_SCRIPT(many_conns_partial_teardown,
    "many connections on one listener, half torn down under live traffic")
{
    size_t i;

    OP_NEW_SSL_L_LISTEN(L);

    /*
     * Connect and accept one at a time so client i maps to server
     * connection i. The default stream is used for data.
     */
    for (i = 0; i < MC_NUM_CONNS; ++i) {
        snprintf(mc_c_name[i], sizeof(mc_c_name[i]), "Cm%zu", i);
        snprintf(mc_s_name[i], sizeof(mc_s_name[i]), "Sm%zu", i);

        MC_NEW_SSL_C(mc_c_name[i]);
        MC_SET_PEER_ADDR_FROM_L(mc_c_name[i]);
        MC_CONNECT_WAIT(mc_c_name[i]);
        MC_WRITE_B(mc_c_name[i], "hello");
        MC_ACCEPT_CONN_WAIT_L(mc_s_name[i]);
        MC_READ_EXPECT_B(mc_s_name[i], "hello");
    }

    /* Free every other connection, both sides. */
    for (i = 0; i < MC_NUM_CONNS; i += 2) {
        MC_UNBIND(mc_c_name[i]);
        MC_UNBIND(mc_s_name[i]);
    }

    /* The remaining connections must be unaffected. */
    for (i = 1; i < MC_NUM_CONNS; i += 2) {
        MC_WRITE_B(mc_c_name[i], "ping");
        MC_READ_EXPECT_B(mc_s_name[i], "ping");
        MC_WRITE_B(mc_s_name[i], "pong");
        MC_READ_EXPECT_B(mc_c_name[i], "pong");
    }
}

struct mutcbk_ctx {
    QUIC_PKT_HDR mutctx_qhdrin;
    OSSL_QTX_IOVEC mutctx_iov;
    const unsigned char *mutctx_inject;
    size_t mutctx_inject_sz;
    int mutctx_done;
};

static int mutcbk_inject_frames(const QUIC_PKT_HDR *hdrin,
    const OSSL_QTX_IOVEC *iovecin, size_t numin, QUIC_PKT_HDR **hdrout,
    const OSSL_QTX_IOVEC **iovecout, size_t *numout, void *arg)
{
    struct mutcbk_ctx *mutctx = (struct mutcbk_ctx *)arg;
    size_t i;
    size_t grow_allowance = 1200; /* QUIC_MIN_INITIAL_DGRAM_LEN */
    size_t bufsz = 0;
    char *buf;

    /*
     * make injection callback a one shot event,
     * callback is invoked for every packet we
     * want to modify only one packet here. Returning 0 tells the QTX the
     * packet send itself failed (tearing down the connection), so once
     * we're done mutating we must pass subsequent packets through
     * unmodified instead.
     *
     * PATH_CHALLENGE is only valid in 0-RTT and 1-RTT packets. The client can
     * still send a Handshake packet after SSL_connect() returns, e.g. a PTO
     * probe while HANDSHAKE_DONE is in flight, which the server drops once the
     * handshake is confirmed. So only a 1-RTT packet is mutated and anything
     * else passes through without consuming the one shot.
     */
    if (mutctx->mutctx_done || hdrin->type != QUIC_PKT_TYPE_1RTT) {
        *hdrout = (QUIC_PKT_HDR *)hdrin;
        *iovecout = iovecin;
        *numout = numin;
        return 1;
    }

    mutctx->mutctx_done = 1;

    for (i = 0; i < numin; i++)
        bufsz += iovecin[i].buf_len;

    mutctx->mutctx_iov.buf_len = bufsz; /* keeps old size */
    grow_allowance -= (bufsz < grow_allowance) ? bufsz : grow_allowance;
    /* AEAD tag (16 bytes) + long header (14 bytes) */
    grow_allowance -= (30 < grow_allowance) ? 30 : grow_allowance;

    grow_allowance -= (hdrin->dst_conn_id.id_len < grow_allowance) ? hdrin->dst_conn_id.id_len : grow_allowance;
    grow_allowance -= (hdrin->src_conn_id.id_len < grow_allowance) ? hdrin->src_conn_id.id_len : grow_allowance;

    if (grow_allowance == 0) {
        TEST_info("%s not enough space to inject", OPENSSL_FUNC);
        return 0;
    }
    bufsz += grow_allowance;

    /* discard const */
    OPENSSL_free((char *)mutctx->mutctx_iov.buf);
    mutctx->mutctx_iov.buf = OPENSSL_malloc(bufsz);
    /* discard const */
    buf = (char *)mutctx->mutctx_iov.buf;
    if (buf == NULL) {
        TEST_info("%s OPENSSL_malloc() failed", OPENSSL_FUNC);
        return 0;
    }

    for (i = 0; i < numin; i++) {
        memcpy(buf, iovecin[i].buf, iovecin[i].buf_len);
        buf += iovecin[i].buf_len;
    }

    /* discard const */
    buf = (char *)mutctx->mutctx_iov.buf;
    if (mutctx->mutctx_inject != NULL) {
        memmove(buf + mutctx->mutctx_inject_sz, buf,
            mutctx->mutctx_iov.buf_len);
        memcpy(buf, mutctx->mutctx_inject, mutctx->mutctx_inject_sz);
    }
    /*
     * perhaps needed to have not looked at yet
     */
    mutctx->mutctx_qhdrin = *hdrin;
    *hdrout = &mutctx->mutctx_qhdrin;
    mutctx->mutctx_iov.buf_len += mutctx->mutctx_inject_sz;
    *iovecout = &mutctx->mutctx_iov;
    *numout = 1;

    return 1;
}

static void mutcbk_finish_injecct_frames(void *arg)
{
    struct mutcbk_ctx *mutctx = (struct mutcbk_ctx *)arg;

    OPENSSL_free((char *)mutctx->mutctx_iov.buf);
    mutctx->mutctx_iov.buf = NULL;
}

/* 16 path challenge frames */
#define PATH_CHALLENGE_FRAMES \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"                \
    "\x1a"                    \
    "ABCDEFGH"

DEF_FUNC(mount_flood)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;
    static struct mutcbk_ctx mutctx = { 0 };
    static const unsigned char *inject_frames = (const unsigned char *)PATH_CHALLENGE_FRAMES;

    mutctx.mutctx_inject = inject_frames;
    mutctx.mutctx_inject_sz = sizeof(PATH_CHALLENGE_FRAMES) - 1;
    mutctx.mutctx_done = 0;
    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_ptr(ch))
        goto err;

    if (!TEST_true(ossl_quic_channel_set_mutator(ch, mutcbk_inject_frames,
            mutcbk_finish_injecct_frames, &mutctx)))
        goto err;
    ok = 1;
err:
    return ok;
}

DEF_FUNC(check_flood_stats)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;
    uint64_t path_response_count;
    uint64_t path_challenge_count;

    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_ptr(ch))
        goto err;

    path_challenge_count = ossl_quic_channel_get_path_challenge_count(ch);
    path_response_count = ossl_quic_channel_get_path_response_count(ch);

    /*
     * The flood is delivered over a real socket and processed by the
     * connection's assist thread asynchronously, so give it a chance to
     * catch up.
     */
    if (path_challenge_count < 16 || path_response_count < 1)
        F_SPIN_AGAIN();

    /*
     * The 16 injected PATH_CHALLENGE frames are coalesced into a single
     * packet, so under loss/PTO the sender may retransmit that packet,
     * causing the receiver to see more than 16 raw PATH_CHALLENGE frames.
     */
    if (!TEST_uint64_t_ge(path_challenge_count, 16))
        goto err;
    if (!TEST_uint64_t_eq(path_response_count, 1))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(check_pc_flood, "check path challenge flood")
{
    OP_SIMPLE_PAIR_CONN();
    OP_SELECT_SSL(0, C);
    OP_FUNC(mount_flood);
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_WRITE_B(C, "attack");
    OP_SELECT_SSL(0, S);
    OP_FUNC(check_flood_stats);
}

/*
 * Test to make sure that SSL_accept_connection returns the same ssl object
 * that is used in the various TLS callbacks
 *
 * Unlike TCP, QUIC processes new connections independently from their
 * acceptance, and so we need to pre-allocate tls objects to return during
 * connection acceptance via the user_ssl.  This is just a quic test to validate
 * that:
 * 1) The new callback to inform the user of a new pending ssl acceptance works
 *    properly
 * 2) That the object returned from SSL_accept_connection matches the one passed
 *    to various callbacks
 *
 * For details on this issue see:
 * https://github.com/openssl/project/issues/918
 */
static SSL *pending_ssl_obj = NULL;
static SSL *client_hello_ssl_obj = NULL;
static int check_pending_match = 0;
static int pending_cb_called = 0;
static int hello_cb_called = 0;

static int new_pending_cb(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    pending_ssl_obj = new_ssl;
    pending_cb_called = 1;
    return 1;
}

static int client_hello_cb(SSL *s, int *al, void *arg)
{
    client_hello_ssl_obj = s;
    hello_cb_called = 1;
    return 1;
}

DEF_FUNC(init_pending_test)
{
    pending_ssl_obj = NULL;
    client_hello_ssl_obj = NULL;
    check_pending_match = 0;
    pending_cb_called = 0;
    hello_cb_called = 0;

    return 1;
}

DEF_FUNC(check_pending)
{
    int ok = 0;
    SSL *conn;

    REQUIRE_SSL(conn);

    if (check_pending_match) {
        if (!TEST_true(pending_cb_called))
            goto err;

        if (!TEST_true(hello_cb_called))
            goto err;

        if (!TEST_ptr_eq(pending_ssl_obj, client_hello_ssl_obj))
            goto err;

        if (!TEST_ptr_eq(pending_ssl_obj, conn))
            goto err;

        pending_ssl_obj = client_hello_ssl_obj = NULL;
        check_pending_match = 0;
        pending_cb_called = hello_cb_called = 0;
    }

    ok = 1;
err:
    return ok;
}

DEF_FUNC(new_listener)
{
    int ok = 0;
    SSL_CTX *ctx = NULL;
    SSL *listener;
    const char *name;

    F_POP(name);

    if (!TEST_ptr(ctx = SSL_CTX_new(OSSL_QUIC_server_method())))
        goto err;

#if defined(OPENSSL_THREADS)
    if (!TEST_true(SSL_CTX_set_domain_flags(ctx,
            SSL_DOMAIN_FLAG_MULTI_THREAD
                | SSL_DOMAIN_FLAG_BLOCKING)))
        goto err;
#endif

    if (!TEST_true(ssl_ctx_configure(ctx, 1)))
        goto err;

    SSL_CTX_set_new_pending_conn_cb(ctx, new_pending_cb, NULL);
    SSL_CTX_set_client_hello_cb(ctx, client_hello_cb, NULL);
    check_pending_match = 1;
    if (!TEST_ptr(listener = SSL_new_listener(ctx, 0)))
        goto err;

    if (!TEST_true(ssl_attach_bio_dgram(listener, 0, NULL))
        || !TEST_true(SSL_set_blocking_mode(listener, 0))) {
        SSL_free(listener);
        goto err;
    }

    if (!TEST_true(RADIX_PROCESS_set_ssl(RP(), name, listener))) {
        SSL_free(listener);
        goto err;
    }

    ok = 1;
err:
    /* SSL object will hold ref, we don't need it */
    SSL_CTX_free(ctx);
    return ok;
}

DEF_SCRIPT(check_ctx_cbks, "Check new_pending and client_hello callbacks")
{
    OP_FUNC(init_pending_test);
    OP_PUSH_PZ("L");
    OP_FUNC(new_listener);
    OP_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);
    OP_CONNECT_WAIT(C);
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_SELECT_SSL(0, S);
    OP_FUNC(check_pending);
}

/*
 * With client ticking disabled only its assist thread can act, so skipping fake
 * time past the 30s idle timeout keeps the server up only if the assist thread
 * keeps sending keepalives.
 */
DEF_SCRIPT(check_thread_assisted_idle,
    "thread-assisted mode keeps an idle connection alive")
{
    size_t i;

    OP_NEW_SSL_L_MEM(L);
    OP_NEW_SSL_C_TA_MEM(C);
    OP_LINK_DGRAM_PAIR(C, L);
    OP_LISTEN(L);
    OP_CONNECT_WAIT(C);

    OP_ACCEPT_CONN_WAIT(L, Sa, 0);
    OP_ACCEPT_CONN_NONE(L);

    OP_WRITE_B(C, "apple");
    OP_READ_EXPECT_B(Sa, "apple");

    OP_TICK_DISABLE(C);

    /* Step well below the keepalive interval so due PINGs can be serviced. */
    for (i = 0; i < 40; ++i) {
        OP_SKIP_TIME_WAIT(C, 1000);
        OP_EXPECT_CONNECTED(Sa);
    }

    OP_TICK_ENABLE(C);
}

/*
 * With per-op ticking disabled the client runs like a real thread-assisted
 * app: progress comes only from API-call autoticks and the assist thread.
 * Cover a full-duplex default-stream transfer with conclude/EOS both ways.
 */
DEF_SCRIPT(check_thread_assisted_transfer,
    "thread-assisted client full-duplex transfer with conclude/EOS")
{
    OP_SIMPLE_PAIR_CONN_TA();
    OP_ACCEPT_CONN_WAIT(L, Sa, 0);

    OP_TICK_DISABLE(C);

    OP_WRITE_B(C, "raspberry");
    OP_CONCLUDE(C);
    OP_READ_EXPECT_B(Sa, "raspberry");
    OP_EXPECT_FIN(Sa);

    OP_WRITE_B(Sa, "elderberry");
    OP_CONCLUDE(Sa);
    OP_READ_EXPECT_B(C, "elderberry");
    OP_EXPECT_FIN(C);

    OP_TICK_ENABLE(C);
}

DEF_SCRIPT(check_thread_assisted_udp,
    "thread-assisted client transfers stream data over UDP")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C_TA(C);
    OP_SET_PEER_ADDR_FROM(C, L);
    OP_CONNECT_WAIT(C);
    OP_ACCEPT_CONN_WAIT(L, Sa, 0);

    OP_TICK_DISABLE(C);
    OP_WRITE_B(C, "raspberry");
    OP_CONCLUDE(C);
    OP_READ_EXPECT_B(Sa, "raspberry");
    OP_EXPECT_FIN(Sa);

    OP_WRITE_B(Sa, "elderberry");
    OP_CONCLUDE(Sa);
    OP_READ_EXPECT_B(C, "elderberry");
    OP_EXPECT_FIN(C);
}

DEF_FUNC(check_stream_reset_5)
{
    int ok = 0;
    SSL *ssl;
    uint64_t aec = 0;
    int state;

    REQUIRE_SSL(ssl);

    state = SSL_get_stream_read_state(ssl);
    if (state != SSL_STREAM_STATE_RESET_REMOTE)
        F_SPIN_AGAIN();

    if (!TEST_true(SSL_get_stream_read_error_code(ssl, &aec)))
        goto err;

    if (!TEST_uint64_t_eq(aec, 42))
        goto err;

    ok = 1;
err:
    return ok;
}

/* Local close: the thread-assisted client shuts the connection down. */
DEF_SCRIPT(check_thread_assisted_close_local,
    "thread-assisted client closes the connection")
{
    OP_SIMPLE_PAIR_CONN_TA();
    OP_ACCEPT_CONN_WAIT(L, Sa, 0);

    OP_WRITE_B(C, "raspberry");
    OP_READ_EXPECT_B(Sa, "raspberry");

    OP_SHUTDOWN_WAIT(C, 0, 0, NULL);
    OP_EXPECT_CONN_CLOSE_INFO(C, 0, 1, 0);
    OP_EXPECT_CONN_CLOSE_INFO(Sa, 0, 1, 1);
}

/* Remote close: the thread-assisted client handles the server's shutdown. */
DEF_SCRIPT(check_thread_assisted_close_remote,
    "thread-assisted client handles a remote close")
{
    OP_SIMPLE_PAIR_CONN_TA();
    OP_ACCEPT_CONN_WAIT(L, Sa, 0);

    OP_WRITE_B(C, "raspberry");
    OP_READ_EXPECT_B(Sa, "raspberry");

    OP_SHUTDOWN_WAIT(Sa, 0, 42, "changed my mind");
    OP_EXPECT_CONN_CLOSE_INFO(Sa, 42, 1, 0);
    OP_EXPECT_CONN_CLOSE_INFO(C, 42, 1, 1);
}

/* Stream reset sent and received by a thread-assisted client. */
DEF_SCRIPT(check_thread_assisted_stream_reset,
    "thread-assisted client sends and receives a stream reset")
{
    OP_SIMPLE_PAIR_CONN_TA();
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);
    OP_ACCEPT_CONN_WAIT(L, Sa, 0);

    /* Client-initiated reset observed by the server */
    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE_B(Ca, "raspberry");
    OP_STREAM_RESET(Ca, 42);
    OP_ACCEPT_STREAM_WAIT(Sa, Ss, 0);
    OP_SELECT_SSL(0, Ss);
    OP_FUNC(check_stream_reset_5);

    /* Server-initiated reset observed by the client */
    OP_NEW_STREAM(Sa, Sb, 0 /* bidirectional */);
    OP_WRITE_B(Sb, "elderberry");
    OP_STREAM_RESET(Sb, 42);
    OP_ACCEPT_STREAM_WAIT(C, Cb, 0);
    OP_SELECT_SSL(0, Cb);
    OP_FUNC(check_stream_reset_5);
}

/* Explicitly created and accepted streams on a thread-assisted client. */
DEF_SCRIPT(check_thread_assisted_streams,
    "thread-assisted client with explicitly created/accepted streams")
{
    OP_SIMPLE_PAIR_CONN_TA();
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);
    OP_ACCEPT_CONN_WAIT(L, Sa, 0);

    /* Client-initiated stream accepted by the server */
    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE_B(Ca, "raspberry");
    OP_CONCLUDE(Ca);
    OP_ACCEPT_STREAM_WAIT(Sa, Ss, 0);
    OP_READ_EXPECT_B(Ss, "raspberry");
    OP_EXPECT_FIN(Ss);
    OP_WRITE_B(Ss, "elderberry");
    OP_CONCLUDE(Ss);
    OP_READ_EXPECT_B(Ca, "elderberry");
    OP_EXPECT_FIN(Ca);

    /* Server-initiated stream accepted by the client */
    OP_NEW_STREAM(Sa, Sb, 0 /* bidirectional */);
    OP_WRITE_B(Sb, "cranberry");
    OP_ACCEPT_STREAM_WAIT(C, Cb, 0);
    OP_READ_EXPECT_B(Cb, "cranberry");
    OP_WRITE_B(Cb, "blueberry");
    OP_READ_EXPECT_B(Sb, "blueberry");
}

/* 5. Test stream reset functionality */
DEF_SCRIPT(script_5, "Test stream reset functionality")
{
    OP_SIMPLE_PAIR_CONN_ND();

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_NEW_STREAM(C, Cb, 0 /* bidirectional */);

    OP_WRITE(Ca, "apple", 5);
    OP_STREAM_RESET(Ca, 42);

    OP_WRITE(Cb, "strawberry", 10);

    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0); /* first stream = Ca */
    OP_ACCEPT_STREAM_WAIT(S, Sb, 0); /* second stream = Cb */

    /* Reset disrupts read of already-sent data */
    OP_SELECT_SSL(0, Sa);
    OP_FUNC(check_stream_reset_5);

    OP_READ_EXPECT(Sb, "strawberry", 10);
}

DEF_FUNC(check_stream_stopped_6)
{
    int ok = 0;
    SSL *ssl;

    REQUIRE_SSL(ssl);

    if (SSL_get_stream_write_state(ssl) != SSL_STREAM_STATE_RESET_LOCAL)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

/* 6. Test STOP_SENDING functionality */
DEF_SCRIPT(script_6, "Test STOP_SENDING functionality")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(S, Sa, 0 /* bidirectional */);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_UNBIND(Ca);
    OP_ACCEPT_STREAM_NONE(C, 0);

    OP_SELECT_SSL(0, Sa);
    OP_FUNC(check_stream_stopped_6);
}

/* 7. Unidirectional default stream mode test (client sends first) */
DEF_SCRIPT(script_7, "Unidirectional default stream mode (client sends first)")
{
    OP_SIMPLE_PAIR_CONN();
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_AUTO_UNI);
    OP_WRITE(C, "apple", 5);

    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_READ_EXPECT(S, "apple", 5);
    OP_WRITE_FAIL(S);
}

/* 8. Unidirectional default stream mode test (server sends first) */
DEF_SCRIPT(script_8, "Unidirectional default stream mode (server sends first)")
{
    OP_SIMPLE_PAIR_CONN();
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_AUTO_UNI);

    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sa, "apple", 5);

    OP_READ_EXPECT(C, "apple", 5);
    OP_WRITE_FAIL(C);
}

/* 9. Unidirectional default stream mode test (server sends first on bidi) */
DEF_SCRIPT(script_9, "Unidirectional default stream mode (server sends bidi first)")
{
    OP_SIMPLE_PAIR_CONN();
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_AUTO_UNI);

    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_NEW_STREAM(S, Sa, 0 /* bidirectional */);
    OP_WRITE(Sa, "apple", 5);

    OP_READ_EXPECT(C, "apple", 5);
    OP_WRITE(C, "orange", 6);
    OP_READ_EXPECT(Sa, "orange", 6);
}

/* 10. Shutdown */
DEF_SCRIPT(script_10, "Shutdown test")
{
    OP_SIMPLE_PAIR_CONN();

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_READ_EXPECT(S, "apple", 5);

    OP_SHUTDOWN_WAIT(C, 0, 0, NULL);
    OP_EXPECT_CONN_CLOSE_INFO(C, 0, 1, 0);
    OP_EXPECT_CONN_CLOSE_INFO(S, 0, 1, 1);
}

/* 11. Many threads accepted on the same client connection */
DEF_SCRIPT(script_11_child_0,
    "child: accept stream from C, read, sleep, expect FIN")
{
    OP_ACCEPT_STREAM_WAIT(C, C0, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(C0, "foo");
    OP_SLEEP(10);
    OP_EXPECT_FIN(C0);
}

DEF_SCRIPT(script_11_child_1,
    "child: accept stream from C, read, sleep, expect FIN")
{
    OP_ACCEPT_STREAM_WAIT(C, C1, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(C1, "foo");
    OP_SLEEP(10);
    OP_EXPECT_FIN(C1);
}

DEF_SCRIPT(script_11_child_2,
    "child: accept stream from C, read, sleep, expect FIN")
{
    OP_ACCEPT_STREAM_WAIT(C, C2, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(C2, "foo");
    OP_SLEEP(10);
    OP_EXPECT_FIN(C2);
}

DEF_SCRIPT(script_11_child_3,
    "child: accept stream from C, read, sleep, expect FIN")
{
    OP_ACCEPT_STREAM_WAIT(C, C3, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(C3, "foo");
    OP_SLEEP(10);
    OP_EXPECT_FIN(C3);
}

DEF_SCRIPT(script_11_child_4,
    "child: accept stream from C, read, sleep, expect FIN")
{
    OP_ACCEPT_STREAM_WAIT(C, C4, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(C4, "foo");
    OP_SLEEP(10);
    OP_EXPECT_FIN(C4);
}

DEF_SCRIPT(script_11, "Many threads accepted on the same client connection")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_BIND(C0);
    OP_BIND(C1);
    OP_BIND(C2);
    OP_BIND(C3);
    OP_BIND(C4);
    OP_BIND(Sa);
    OP_BIND(Sb);
    OP_BIND(Sc);
    OP_BIND(Sd);
    OP_BIND(Se);

    OP_SPAWN_THREAD(script_11_child_0);
    OP_SPAWN_THREAD(script_11_child_1);
    OP_SPAWN_THREAD(script_11_child_2);
    OP_SPAWN_THREAD(script_11_child_3);
    OP_SPAWN_THREAD(script_11_child_4);

    OP_NEW_STREAM(S, Sa, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sa, "foo");
    OP_CONCLUDE(Sa);

    OP_NEW_STREAM(S, Sb, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sb, "foo");
    OP_CONCLUDE(Sb);

    OP_NEW_STREAM(S, Sc, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sc, "foo");
    OP_CONCLUDE(Sc);

    OP_NEW_STREAM(S, Sd, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sd, "foo");
    OP_CONCLUDE(Sd);

    OP_NEW_STREAM(S, Se, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Se, "foo");
    OP_CONCLUDE(Se);
    OP_SLEEP(10);
}

/* 12. Many threads initiated on the same client connection */
DEF_SCRIPT(script_12_child_0,
    "child: create stream on C, write, conclude")
{
    OP_NEW_STREAM(C, C0, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(C0, "foo");
    OP_CONCLUDE(C0);
}

DEF_SCRIPT(script_12_child_1,
    "child: create stream on C, write, conclude")
{
    OP_NEW_STREAM(C, C1, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(C1, "foo");
    OP_CONCLUDE(C1);
}

DEF_SCRIPT(script_12_child_2,
    "child: create stream on C, write, conclude")
{
    OP_NEW_STREAM(C, C2, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(C2, "foo");
    OP_CONCLUDE(C2);
}

DEF_SCRIPT(script_12_child_3,
    "child: create stream on C, write, conclude")
{
    OP_NEW_STREAM(C, C3, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(C3, "foo");
    OP_CONCLUDE(C3);
}

DEF_SCRIPT(script_12_child_4,
    "child: create stream on C, write, conclude")
{
    OP_NEW_STREAM(C, C4, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(C4, "foo");
    OP_CONCLUDE(C4);
}

DEF_SCRIPT(script_12, "Many threads initiated on the same client connection")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_BIND(C0);
    OP_BIND(C1);
    OP_BIND(C2);
    OP_BIND(C3);
    OP_BIND(C4);
    OP_BIND(Sa);
    OP_BIND(Sb);
    OP_BIND(Sc);
    OP_BIND(Sd);
    OP_BIND(Se);

    OP_SPAWN_THREAD(script_12_child_0);
    OP_SPAWN_THREAD(script_12_child_1);
    OP_SPAWN_THREAD(script_12_child_2);
    OP_SPAWN_THREAD(script_12_child_3);
    OP_SPAWN_THREAD(script_12_child_4);

    OP_ACCEPT_STREAM_WAIT(S, Sa, OP_F_REPLACE_STREAM);
    OP_READ_EXPECT_B(Sa, "foo");
    OP_EXPECT_FIN(Sa);
    OP_ACCEPT_STREAM_WAIT(S, Sb, OP_F_REPLACE_STREAM);
    OP_READ_EXPECT_B(Sb, "foo");
    OP_EXPECT_FIN(Sb);
    OP_ACCEPT_STREAM_WAIT(S, Sc, OP_F_REPLACE_STREAM);
    OP_READ_EXPECT_B(Sc, "foo");
    OP_EXPECT_FIN(Sc);
    OP_ACCEPT_STREAM_WAIT(S, Sd, OP_F_REPLACE_STREAM);
    OP_READ_EXPECT_B(Sd, "foo");
    OP_EXPECT_FIN(Sd);
    OP_ACCEPT_STREAM_WAIT(S, Se, OP_F_REPLACE_STREAM);
    OP_READ_EXPECT_B(Se, "foo");
    OP_EXPECT_FIN(Se);
    OP_SLEEP(10);
}

/* 13. Many threads accepted on the same client connection (stress test) */
DEF_SCRIPT(script_13_child_1,
    "child: 10x accept stream from C, read, expect FIN, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_ACCEPT_STREAM_WAIT(C, C1, OP_F_REPLACE_STREAM);
        OP_READ_EXPECT_B(C1, "foo");
        OP_EXPECT_FIN(C1);
    }
}

DEF_SCRIPT(script_13_child_2,
    "child: 10x accept stream from C, read, expect FIN, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_ACCEPT_STREAM_WAIT(C, C2, OP_F_REPLACE_STREAM);
        OP_READ_EXPECT_B(C2, "foo");
        OP_EXPECT_FIN(C2);
    }
}

DEF_SCRIPT(script_13_child_3,
    "child: 10x accept stream from C, read, expect FIN, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_ACCEPT_STREAM_WAIT(C, C3, OP_F_REPLACE_STREAM);
        OP_READ_EXPECT_B(C3, "foo");
        OP_EXPECT_FIN(C3);
    }
}

DEF_SCRIPT(script_13_child_4,
    "child: 10x accept stream from C, read, expect FIN, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_ACCEPT_STREAM_WAIT(C, C4, OP_F_REPLACE_STREAM);
        OP_READ_EXPECT_B(C4, "foo");
        OP_EXPECT_FIN(C4);
    }
}

DEF_SCRIPT(script_13_child_5,
    "child: 10x accept stream from C, read, expect FIN, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_ACCEPT_STREAM_WAIT(C, C5, OP_F_REPLACE_STREAM);
        OP_READ_EXPECT_B(C5, "foo");
        OP_EXPECT_FIN(C5);
    }
}

DEF_SCRIPT(script_13,
    "Many threads accepted on same client connection (stress test)")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    /*
     * put empty objects to radix process cache.
     * objects C1 - C5 are going to be used for
     * SSL streams in _child_1 - _child_5 threads.
     */
    OP_BIND(C1);
    OP_BIND(C2);
    OP_BIND(C3);
    OP_BIND(C4);
    OP_BIND(C5);
    OP_BIND(Sa);

    OP_SPAWN_THREAD(script_13_child_1);
    OP_SPAWN_THREAD(script_13_child_2);
    OP_SPAWN_THREAD(script_13_child_3);
    OP_SPAWN_THREAD(script_13_child_4);
    OP_SPAWN_THREAD(script_13_child_5);

    for (i = 0; i < 50; ++i) {
        OP_NEW_STREAM(S, Sa, OP_F_REPLACE_STREAM);
        OP_WRITE_B(Sa, "foo");
        OP_CONCLUDE(Sa);
    }
}

/* 14. Many threads initiating on the same client connection (stress test) */
DEF_SCRIPT(script_14_child_1,
    "child: 10x create stream on C, write, conclude, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_NEW_STREAM(C, C1, OP_F_REPLACE_STREAM);
        OP_WRITE_B(C1, "foo");
        OP_CONCLUDE(C1);
    }
}

DEF_SCRIPT(script_14_child_2,
    "child: 10x create stream on C, write, conclude, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_NEW_STREAM(C, C2, OP_F_REPLACE_STREAM);
        OP_WRITE_B(C2, "foo");
        OP_CONCLUDE(C2);
    }
}

DEF_SCRIPT(script_14_child_3,
    "child: 10x create stream on C, write, conclude, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_NEW_STREAM(C, C3, OP_F_REPLACE_STREAM);
        OP_WRITE_B(C3, "foo");
        OP_CONCLUDE(C3);
    }
}

DEF_SCRIPT(script_14_child_4,
    "child: 10x create stream on C, write, conclude, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_NEW_STREAM(C, C4, OP_F_REPLACE_STREAM);
        OP_WRITE_B(C4, "foo");
        OP_CONCLUDE(C4);
    }
}

DEF_SCRIPT(script_14_child_5,
    "child: 10x create stream on C, write, conclude, free")
{
    size_t i;

    for (i = 0; i < 10; i++) {
        OP_NEW_STREAM(C, C5, OP_F_REPLACE_STREAM);
        OP_WRITE_B(C5, "foo");
        OP_CONCLUDE(C5);
    }
}

DEF_SCRIPT(script_14,
    "Many threads initiating on same client connection (stress test)")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_BIND(C1);
    OP_BIND(C2);
    OP_BIND(C3);
    OP_BIND(C4);
    OP_BIND(C5);
    OP_BIND(Sa);

    OP_SPAWN_THREAD(script_14_child_1);
    OP_SPAWN_THREAD(script_14_child_2);
    OP_SPAWN_THREAD(script_14_child_3);
    OP_SPAWN_THREAD(script_14_child_4);
    OP_SPAWN_THREAD(script_14_child_5);

    for (i = 0; i < 50; ++i) {
        OP_ACCEPT_STREAM_WAIT(S, Sa, OP_F_REPLACE_STREAM);
        OP_READ_EXPECT_B(Sa, "foo");
        OP_EXPECT_FIN(Sa);
    }
}

/* 15. Client sending large number of streams, MAX_STREAMS test */
DEF_SCRIPT(script_15, "Client sending large number of streams, MAX_STREAMS test")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    /*
     * This will cause a protocol violation to be raised by the server if we are
     * not handling the stream limit correctly on the TX side.
     */
    for (i = 0; i < 200; ++i) {
        OP_NEW_STREAM(C, Ca, SSL_STREAM_FLAG_ADVANCE);
        OP_WRITE(Ca, "foo", 3);
        OP_CONCLUDE(Ca);
        OP_UNBIND(Ca);
    }

    /* Prove the connection is still good. */
    OP_NEW_STREAM(S, Sa, 0);
    OP_WRITE(Sa, "bar", 3);
    OP_CONCLUDE(Sa);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "bar", 3);
    OP_EXPECT_FIN(Ca);

    /*
     * Drain the queue of incoming streams. We should be able to get all 200
     * even though only 100 can be initiated at a time.
     */
    for (i = 0; i < 200; ++i) {
        OP_ACCEPT_STREAM_WAIT(S, Sb, 0);
        OP_READ_EXPECT(Sb, "foo", 3);
        OP_EXPECT_FIN(Sb);
        OP_UNBIND(Sb);
    }
}

/* 16. Server sending large number of streams, MAX_STREAMS test */
DEF_SCRIPT(script_16, "Server sending large number of streams, MAX_STREAMS test")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    /*
     * This will cause a protocol violation to be raised by the client if we are
     * not handling the stream limit correctly on the TX side.
     */
    for (i = 0; i < 200; ++i) {
        OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_ADVANCE);
        OP_WRITE(Sa, "foo", 3);
        OP_CONCLUDE(Sa);
        OP_UNBIND(Sa);
    }

    /* Prove that the connection is still good. */
    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "bar", 3);
    OP_CONCLUDE(Ca);

    OP_ACCEPT_STREAM_WAIT(S, Sb, 0);
    OP_READ_EXPECT(Sb, "bar", 3);
    OP_EXPECT_FIN(Sb);

    /* Drain the queue of incoming streams. */
    for (i = 0; i < 200; ++i) {
        OP_ACCEPT_STREAM_WAIT(C, Cb, 0);
        OP_READ_EXPECT(Cb, "foo", 3);
        OP_EXPECT_FIN(Cb);
        OP_UNBIND(Cb);
    }
}

/* 17. Key update test - unlimited */
DEF_SCRIPT(script_17, "Key update test - unlimited")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_WRITE(C, "apple", 5);
    OP_READ_EXPECT(S, "apple", 5);

    OP_OVERRIDE_KEY_UPDATE(C, 1);

    for (i = 0; i < 200; ++i) {
        OP_WRITE(C, "apple", 5);
        OP_READ_EXPECT(S, "apple", 5);
        /*
         * TXKU frequency is bounded by RTT because a previous TXKU needs to be
         * acknowledged by the peer first before another one can begin. By
         * waiting this long, we eliminate any such concern and ensure as many key
         * updates as possible can occur for the purposes of this test.
         */
        OP_SKIP_TIME(100);
    }

    /* At least 5 RXKUs detected */
    OP_CHECK_KEY_UPDATE_GE(C, 5);

    /*
     * Prove the connection is still healthy by sending something in both
     * directions.
     */
    OP_WRITE(C, "xyzzy", 5);
    OP_READ_EXPECT(S, "xyzzy", 5);

    OP_WRITE(S, "plugh", 5);
    OP_READ_EXPECT(C, "plugh", 5);
}

/* 18. Key update test - RTT-bounded */
DEF_SCRIPT(script_18, "Key update test - RTT-bounded")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_WRITE(C, "apple", 5);
    OP_READ_EXPECT(S, "apple", 5);

    OP_OVERRIDE_KEY_UPDATE(C, 1);

    for (i = 0; i < 200; ++i) {
        OP_WRITE(C, "apple", 5);
        OP_READ_EXPECT(S, "apple", 5);
        OP_SKIP_TIME(8);
    }

    /*
     * This time we simulate far less time passing between writes, so there are
     * fewer opportunities to initiate TXKUs. Note that we ask for a TXKU every
     * 1 packet above, which is absurd; thus this ensures we only actually
     * generate TXKUs when we are allowed to.
     */
    OP_CHECK_KEY_UPDATE_LT(C, 240);

    /*
     * Prove the connection is still healthy by sending something in both
     * directions.
     */
    OP_WRITE(C, "xyzzy", 5);
    OP_READ_EXPECT(S, "xyzzy", 5);

    OP_WRITE(S, "plugh", 5);
    OP_READ_EXPECT(C, "plugh", 5);
}

/* 19. Key update test - artificially triggered */
DEF_SCRIPT(script_19, "Key update test - artificially triggered")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_WRITE(C, "apple", 5);
    OP_READ_EXPECT(S, "apple", 5);

    OP_WRITE(C, "orange", 6);
    OP_READ_EXPECT(S, "orange", 6);

    OP_WRITE(S, "strawberry", 10);
    OP_READ_EXPECT(C, "strawberry", 10);

    OP_CHECK_KEY_UPDATE_LT(C, 1);

    OP_TRIGGER_KEY_UPDATE(C, SSL_KEY_UPDATE_REQUESTED);

    OP_WRITE(C, "orange", 6);
    OP_READ_EXPECT(S, "orange", 6);
    OP_WRITE(S, "ok", 2);

    OP_READ_EXPECT(C, "ok", 2);
    OP_CHECK_KEY_UPDATE_GE(C, 1);
}

/* 20. Multiple threads accept stream with socket forcibly closed (error test) */
DEF_SCRIPT(script_20_child_0,
    "child: accept stream, read, signal ready, wait, expect read failure")
{
    OP_ACCEPT_STREAM_WAIT(C, Ca, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(Ca, "foo");

    OP_TRIGGER_COUNTER(0);
    OP_WAIT_COUNTER(1, 1);

    OP_READ_FAIL_WAIT(Ca);
    OP_EXPECT_SSL_ERR(Ca, SSL_ERROR_SYSCALL);
}

DEF_SCRIPT(script_20_child_1,
    "child: accept stream, read, signal ready, wait, expect read failure")
{
    OP_ACCEPT_STREAM_WAIT(C, Cb, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(Cb, "foo");

    OP_TRIGGER_COUNTER(0);
    OP_WAIT_COUNTER(1, 1);

    OP_READ_FAIL_WAIT(Cb);
    OP_EXPECT_SSL_ERR(Cb, SSL_ERROR_SYSCALL);
}

DEF_SCRIPT(script_20_child_2,
    "child: accept stream, read, signal ready, wait, expect read failure")
{
    OP_ACCEPT_STREAM_WAIT(C, Cc, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(Cc, "foo");

    OP_TRIGGER_COUNTER(0);
    OP_WAIT_COUNTER(1, 1);

    OP_READ_FAIL_WAIT(Cc);
    OP_EXPECT_SSL_ERR(Cc, SSL_ERROR_SYSCALL);
}

DEF_SCRIPT(script_20_child_3,
    "child: accept stream, read, signal ready, wait, expect read failure")
{
    OP_ACCEPT_STREAM_WAIT(C, Cd, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(Cd, "foo");

    OP_TRIGGER_COUNTER(0);
    OP_WAIT_COUNTER(1, 1);

    OP_READ_FAIL_WAIT(Cd);
    OP_EXPECT_SSL_ERR(Cd, SSL_ERROR_SYSCALL);
}

DEF_SCRIPT(script_20_child_4,
    "child: accept stream, read, signal ready, wait, expect read failure")
{
    OP_ACCEPT_STREAM_WAIT(C, Ce, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_READ_EXPECT_B(Ce, "foo");

    OP_TRIGGER_COUNTER(0);
    OP_WAIT_COUNTER(1, 1);

    OP_READ_FAIL_WAIT(Ce);
    OP_EXPECT_SSL_ERR(Ce, SSL_ERROR_SYSCALL);
}

DEF_SCRIPT(script_20, "Multiple threads accept stream with socket forcibly closed (error test)")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_BIND(Ca);
    OP_BIND(Cb);
    OP_BIND(Cc);
    OP_BIND(Cd);
    OP_BIND(Ce);
    OP_BIND(Sa);
    OP_BIND(Sb);
    OP_BIND(Sc);
    OP_BIND(Sd);
    OP_BIND(Se);

    OP_SPAWN_THREAD(script_20_child_0);
    OP_SPAWN_THREAD(script_20_child_1);
    OP_SPAWN_THREAD(script_20_child_2);
    OP_SPAWN_THREAD(script_20_child_3);
    OP_SPAWN_THREAD(script_20_child_4);

    OP_NEW_STREAM(S, Sa, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sa, "foo");
    OP_CONCLUDE(Sa);

    OP_NEW_STREAM(S, Sb, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sb, "foo");
    OP_CONCLUDE(Sb);

    OP_NEW_STREAM(S, Sc, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sc, "foo");
    OP_CONCLUDE(Sc);

    OP_NEW_STREAM(S, Sd, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Sd, "foo");
    OP_CONCLUDE(Sd);

    OP_NEW_STREAM(S, Se, OP_F_REPLACE_STREAM /* bidirectional */);
    OP_WRITE_B(Se, "foo");
    OP_CONCLUDE(Se);

    OP_WAIT_COUNTER(0, 5);

    OP_CLOSE_SOCKET(C);

    OP_TRIGGER_COUNTER(1);
}

/* 21. Fault injection - unknown frame in 1-RTT packet */
static int script_21_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[21];
    size_t written;

    if (fault->word0 == 0 || hdr->type != fault->word0)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, fault->word1)))
        goto err;

    switch (fault->word1) {
    case OSSL_QUIC_FRAME_TYPE_PATH_CHALLENGE:
    case OSSL_QUIC_FRAME_TYPE_PATH_RESPONSE:
    case OSSL_QUIC_FRAME_TYPE_RETIRE_CONN_ID:
        if (!TEST_true(WPACKET_put_bytes_u64(&wpkt, (uint64_t)0)))
            goto err;
        break;
    case OSSL_QUIC_FRAME_TYPE_MAX_DATA:
    case OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_UNI:
    case OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_BIDI:
    case OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_BIDI:
    case OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_UNI:
    case OSSL_QUIC_FRAME_TYPE_DATA_BLOCKED:
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0)))
            goto err;
        break;
    case OSSL_QUIC_FRAME_TYPE_STOP_SENDING:
    case OSSL_QUIC_FRAME_TYPE_MAX_STREAM_DATA:
    case OSSL_QUIC_FRAME_TYPE_STREAM_DATA_BLOCKED:
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0)))
            goto err;
        break;
    case OSSL_QUIC_FRAME_TYPE_STREAM:
    case OSSL_QUIC_FRAME_TYPE_RESET_STREAM:
    case OSSL_QUIC_FRAME_TYPE_CONN_CLOSE_APP:
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0)))
            goto err;
        break;
    case OSSL_QUIC_FRAME_TYPE_NEW_TOKEN:
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)1))
            || !TEST_true(WPACKET_put_bytes_u8(&wpkt, (uint8_t)0)))
            goto err;
        break;
    case OSSL_QUIC_FRAME_TYPE_NEW_CONN_ID:
        /* seq number */
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0))
            /* retire prior to */
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, (uint64_t)0))
            /* Connection id length, arbitrary at 1 bytes */
            || !TEST_true(WPACKET_put_bytes_u8(&wpkt, (uint8_t)1))
            /* The connection id */
            || !TEST_true(WPACKET_put_bytes_u8(&wpkt, (uint8_t)0))
            /* 16 bytes total for the stateless reset token */
            || !TEST_true(WPACKET_memset(&wpkt, 0, 16)))
            goto err;

        break;
    }

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_21, "Fault injection - unknown frame in 1-RTT packet")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_21_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(QUIC_PKT_TYPE_1RTT, OSSL_QUIC_VLINT_MAX);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

struct forbidden_frame_type {
    uint64_t pkt_type, frame_type, expected_err;
};

static const struct forbidden_frame_type forbidden_frame_types[] = {
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_VLINT_MAX, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_VLINT_MAX, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR },
    { QUIC_PKT_TYPE_1RTT, OSSL_QUIC_VLINT_MAX, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR },

    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_STREAM, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_RESET_STREAM, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_STOP_SENDING, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_NEW_TOKEN, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_MAX_DATA, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_MAX_STREAM_DATA, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_BIDI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_UNI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_DATA_BLOCKED, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_STREAM_DATA_BLOCKED, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_BIDI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_UNI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_NEW_CONN_ID, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_RETIRE_CONN_ID, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_PATH_CHALLENGE, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_PATH_RESPONSE, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_CONN_CLOSE_APP, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_INITIAL, OSSL_QUIC_FRAME_TYPE_HANDSHAKE_DONE, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },

    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_STREAM, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_RESET_STREAM, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_STOP_SENDING, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_NEW_TOKEN, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_MAX_DATA, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_MAX_STREAM_DATA, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_BIDI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_UNI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_DATA_BLOCKED, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_STREAM_DATA_BLOCKED, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_BIDI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_UNI, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_NEW_CONN_ID, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_RETIRE_CONN_ID, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_PATH_CHALLENGE, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_PATH_RESPONSE, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_CONN_CLOSE_APP, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
    { QUIC_PKT_TYPE_HANDSHAKE, OSSL_QUIC_FRAME_TYPE_HANDSHAKE_DONE, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },

    /* Client uses a zero-length CID so this is not allowed. */
    { QUIC_PKT_TYPE_1RTT, OSSL_QUIC_FRAME_TYPE_RETIRE_CONN_ID, OSSL_QUIC_ERR_PROTOCOL_VIOLATION },
};

static int forbidden_frame_client_hello_cb(SSL *s, int *al, void *arg)
{
    radix_fault.ch = ossl_quic_conn_get_channel(s);
    return ossl_quic_channel_set_mutator(radix_fault.ch, radix_fault_mutate,
        radix_fault_finish, &radix_fault);
}

DEF_FUNC(arm_forbidden_frame)
{
    int ok = 0;
    SSL *listener;

    REQUIRE_SSL(listener);

    OPENSSL_free((unsigned char *)radix_fault.io.buf);
    memset(&radix_fault, 0, sizeof(radix_fault));
    radix_fault.cb = script_21_inject_plain;
    F_POP2(radix_fault.word0, radix_fault.word1);

    SSL_CTX_set_client_hello_cb(SSL_get_SSL_CTX(listener),
        forbidden_frame_client_hello_cb, NULL);

    /*
     * A post-quantum key share makes the ServerHello large enough to fill the
     * server's only Initial packet, leaving no room for the injected frame.
     */
    if (!TEST_true(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(listener),
            "?X25519:?P-256:?ffdhe2048")))
        goto err;

    TEST_info("Packet type %llu, frame type %llu",
        (unsigned long long)radix_fault.word0,
        (unsigned long long)radix_fault.word1);
    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(forbidden_frame_types, "Fault injection - forbidden frame types")
{
    size_t i;

    for (i = 0; i < OSSL_NELEM(forbidden_frame_types); ++i) {
        OP_CLEAR();
        OP_NEW_SSL_L_LISTEN(L);

        OP_SELECT_SSL(0, L);
        OP_PUSH_U64(forbidden_frame_types[i].pkt_type);
        OP_PUSH_U64(forbidden_frame_types[i].frame_type);
        OP_FUNC(arm_forbidden_frame);

        OP_NEW_SSL_C(C);
        OP_SET_PEER_ADDR_FROM(C, L);
        OP_CONNECT_WAIT_OR_FAIL(C);

        OP_EXPECT_CONN_CLOSE_INFO(C, forbidden_frame_types[i].expected_err, 0, 0);
    }
}

/* 22. Fault injection - non-zero packet header reserved bits */
static int script_22_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    if (fault->word0 == 0)
        return 1;

    hdr->reserved = 1;
    return 1;
}

DEF_SCRIPT(script_22, "Fault injection - non-zero packet header reserved bits")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_22_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, 0);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_PROTOCOL_VIOLATION, 0, 0);
}

/* 23. Fault injection - empty NEW_TOKEN */
static int script_23_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[16];
    size_t written;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf, sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_FRAME_TYPE_NEW_TOKEN))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, 0))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_23, "Fault injection - empty NEW_TOKEN")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_23_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, 0);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

/* 24. Fault injection - excess value of MAX_STREAMS_BIDI */
static int script_24_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[16];
    size_t written;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf, sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, fault->word1))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, (((uint64_t)1) << 60) + 1))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_24, "Fault injection - excess value of MAX_STREAMS_BIDI")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_24_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_BIDI);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

/* 25. Fault injection - excess value of MAX_STREAMS_UNI */
DEF_SCRIPT(script_25, "Fault injection - excess value of MAX_STREAMS_UNI")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_24_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_MAX_STREAMS_UNI);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

/* 26. Fault injection - excess value of STREAMS_BLOCKED_BIDI */
DEF_SCRIPT(script_26, "Fault injection - excess value of STREAMS_BLOCKED_BIDI")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_24_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_BIDI);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_LIMIT_ERROR, 0, 0);
}

/* 27. Fault injection - excess value of STREAMS_BLOCKED_UNI */
DEF_SCRIPT(script_27, "Fault injection - excess value of STREAMS_BLOCKED_UNI")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_24_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_UNI);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_LIMIT_ERROR, 0, 0);
}

/* 28. Fault injection - received RESET_STREAM for send-only stream */
static int inject_stream_frame_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[32];
    size_t written;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, fault->word1))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, /* stream ID */
            fault->word0 - 1))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, 123))
        || (fault->word1 == OSSL_QUIC_FRAME_TYPE_RESET_STREAM
            && !TEST_true(WPACKET_quic_write_vlint(&wpkt, 5))) /* final size */
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_28, "Fault injection - received RESET_STREAM for send-only stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "orange", 6);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "orange", 6);

    OP_NEW_STREAM(C, Cb, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Cb, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sb, 0);
    OP_READ_EXPECT(Sb, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_UNI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_RESET_STREAM);
    OP_WRITE(Sa, "fruit", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 29. Fault injection - received RESET_STREAM for nonexistent send-only stream */
DEF_SCRIPT(script_29, "Fault injection - received RESET_STREAM for nonexistent send-only stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "orange", 6);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "orange", 6);

    OP_NEW_STREAM(C, Cb, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Cb, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sb, 0);
    OP_READ_EXPECT(Sb, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_UNI_ID(1) + 1, OSSL_QUIC_FRAME_TYPE_RESET_STREAM);
    OP_WRITE(Sa, "fruit", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 30. Fault injection - received STOP_SENDING for receive-only stream */
DEF_SCRIPT(script_30, "Fault injection - received STOP_SENDING for receive-only stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(S_UNI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_STOP_SENDING);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 31. Fault injection - received STOP_SENDING for nonexistent receive-only stream */
DEF_SCRIPT(script_31, "Fault injection - received STOP_SENDING for nonexistent receive-only stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_UNI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_STOP_SENDING);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 32. Fault injection - STREAM frame for nonexistent stream */
static int inject_stream_data_frame_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[64];
    size_t written;
    uint64_t type = OSSL_QUIC_FRAME_TYPE_STREAM_OFF_LEN, offset, flen, i;

    if (hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    switch (fault->word1) {
    default:
        return 0;
    case 0:
        return 1;
    case 1:
        offset = 0;
        flen = 0;
        break;
    case 2:
        offset = (((uint64_t)1) << 62) - 1;
        flen = 5;
        break;
    case 3:
        offset = 1 * 1024 * 1024 * 1024; /* 1G */
        flen = 5;
        break;
    case 4:
        offset = 0;
        flen = 1;
        break;
    }

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, type))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, /* stream ID */
            fault->word0 - 1))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, offset))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, flen)))
        goto err;

    for (i = 0; i < flen; ++i)
        if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x42)))
            goto err;

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_32, "Fault injection - STREAM frame for nonexistent stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_data_frame_plain);

    OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_UNI_ID(0) + 1, 1);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 33. Fault injection - STREAM frame with illegal offset */
DEF_SCRIPT(script_33, "Fault injection - STREAM frame with illegal offset")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_data_frame_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_BIDI_ID(0) + 1, 2);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

DEF_SCRIPT(script_34, "Fault injection - STREAM frame which exceeds FC")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_data_frame_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_BIDI_ID(0) + 1, 3);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FLOW_CONTROL_ERROR, 0, 0);
}

/* 35. Fault injection - MAX_STREAM_DATA for receive-only stream */
DEF_SCRIPT(script_35, "Fault injection - MAX_STREAM_DATA for receive-only stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(S_UNI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_MAX_STREAM_DATA);

    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 36. Fault injection - MAX_STREAM_DATA for nonexistent stream */
DEF_SCRIPT(script_36, "Fault injection - MAX_STREAM_DATA for nonexistent stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_BIDI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_MAX_STREAM_DATA);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 37. Fault injection - STREAM_DATA_BLOCKED for send-only stream */
DEF_SCRIPT(script_37, "Fault injection - STREAM_DATA_BLOCKED for send-only stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(C, Ca, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_NEW_STREAM(S, Sb, SSL_STREAM_FLAG_UNI);
    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_UNI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_STREAM_DATA_BLOCKED);
    OP_WRITE(Sb, "orange", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 38. Fault injection - STREAM_DATA_BLOCKED for non-existent stream */
DEF_SCRIPT(script_38, "Fault injection - STREAM_DATA_BLOCKED for non-existent stream")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_NEW_STREAM(C, Ca, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_BIDI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_STREAM_DATA_BLOCKED);

    OP_NEW_STREAM(S, Sb, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sb, "orange", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 39. Fault injection - NEW_CONN_ID with zero-len CID */
static int inject_new_conn_id_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[1000];
    size_t i, written, j;
    uint64_t seq_no = 0, retire_prior_to = 0;
    QUIC_CONN_ID new_cid = { 0 };
    unsigned int repeat = 1;

    if (hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    switch (fault->word1) {
    case 0:
        return 1;
    case 1:
        new_cid.id_len = 0;
        break;
    case 2:
        new_cid.id_len = 21;
        break;
    case 3:
        new_cid.id_len = 1;
        new_cid.id[0] = 0x55;

        seq_no = 0;
        retire_prior_to = 1;
        break;
    case 4:
        /* Use our actual CID so we don't break connectivity. */
        ossl_quic_channel_get_diag_local_cid(fault->ch, &new_cid);

        seq_no = 2;
        retire_prior_to = 2;
        break;
    case 5:
        /*
         * Use a bogus CID which will need to be ignored if connectivity is to
         * be continued.
         */
        new_cid.id_len = 8;
        new_cid.id[0] = 0x55;

        seq_no = 1;
        retire_prior_to = 1;
        break;
    case 6:
        ossl_quic_channel_get_diag_local_cid(fault->ch, &new_cid);
        seq_no = 20;
        retire_prior_to = 5;
        break;
    case 7:
        ossl_quic_channel_get_diag_local_cid(fault->ch, &new_cid);
        seq_no = 2;
        retire_prior_to = 1;
        repeat = 20;
        break;
    }

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    for (j = 0; j < repeat; j++) {
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_FRAME_TYPE_NEW_CONN_ID))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, seq_no)) /* seq no */
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, retire_prior_to)) /* retire prior to */
            || !TEST_true(WPACKET_put_bytes_u8(&wpkt, new_cid.id_len))) /* len */
            goto err;

        for (i = 0; i < new_cid.id_len && i < OSSL_NELEM(new_cid.id); ++i)
            if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, new_cid.id[i])))
                goto err;

        for (; i < new_cid.id_len; ++i)
            if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x55)))
                goto err;

        for (i = 0; i < QUIC_STATELESS_RESET_TOKEN_LEN; ++i)
            if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x42)))
                goto err;
    }

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_39, "Fault injection - NEW_CONN_ID with zero-len CID")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_new_conn_id_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(0, 1);
    OP_WRITE(Sa, "orange", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

/* 40. Shutdown flush test */
static unsigned char script_40_data[1024] = "strawberry";

DEF_SCRIPT(script_40, "Shutdown flush test")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);

    OP_INHIBIT_TICK(C, 1);
    OP_SET_WRITE_BUF_SIZE(Ca, 1024 * 100 * 3);

    for (i = 0; i < 100; ++i)
        OP_WRITE(Ca, script_40_data, sizeof(script_40_data));

    OP_CONCLUDE(Ca);
    OP_SHUTDOWN_WAIT(C, 0, 0, NULL); /* disengages tick inhibition */

    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    for (i = 0; i < 100; ++i)
        OP_READ_EXPECT(Sa, script_40_data, sizeof(script_40_data));

    OP_EXPECT_FIN(Sa);

    OP_EXPECT_CONN_CLOSE_INFO(C, 0, 1, 0);
    OP_EXPECT_CONN_CLOSE_INFO(S, 0, 1, 1);
}

/* 41. Fault injection - PATH_CHALLENGE yields PATH_RESPONSE */
static const uint64_t script_41_path_challenge = UINT64_C(0xbdeb9451169c83aa);
static uint64_t script_41_valid_responses;
static uint64_t script_41_bad_responses;

static int inject_path_challenge_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[16];
    size_t written;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, fault->word1))
        || !TEST_true(WPACKET_put_bytes_u64(&wpkt, script_41_path_challenge))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !TEST_size_t_eq(written, 9)
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    --fault->word0;
    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

static void script_41_trace(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    uint64_t frame_type, frame_data;
    int was_minimal;
    PACKET pkt;

    if (version != OSSL_QUIC1_VERSION
        || content_type != SSL3_RT_QUIC_FRAME_FULL
        || len < 1)
        return;

    if (!TEST_true(PACKET_buf_init(&pkt, buf, len))
        || !TEST_true(ossl_quic_wire_peek_frame_header(&pkt, &frame_type,
            &was_minimal))) {
        ++script_41_bad_responses;
        return;
    }

    if (frame_type != OSSL_QUIC_FRAME_TYPE_PATH_RESPONSE)
        return;

    if (!TEST_true(ossl_quic_wire_decode_frame_path_response(&pkt, &frame_data))
        || !TEST_uint64_t_eq(frame_data, script_41_path_challenge)) {
        ++script_41_bad_responses;
        return;
    }

    ++script_41_valid_responses;
}

DEF_FUNC(install_trace_41)
{
    int ok = 0;
    SSL *ssl;

    REQUIRE_SSL(ssl);
    SSL_set_msg_callback(ssl, script_41_trace);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(check_path_response_41)
{
    int ok = 0;

    /* At least one valid challenge/response echo? */
    if (script_41_valid_responses == 0)
        F_SPIN_AGAIN();

    /* No failed tests? */
    if (!TEST_uint64_t_eq(script_41_bad_responses, 0))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_41, "Fault injection - PATH_CHALLENGE yields PATH_RESPONSE")
{
    OP_SIMPLE_PAIR_CONN();

    OP_WRITE(C, "apple", 5);

    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_SET_INJECT_PLAIN(S, inject_path_challenge_plain);
    OP_SELECT_SSL(0, S);
    OP_FUNC(install_trace_41);

    OP_READ_EXPECT(S, "apple", 5);

    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_PATH_CHALLENGE);

    OP_WRITE(S, "orange", 6);
    OP_READ_EXPECT(C, "orange", 6);

    OP_WRITE(C, "strawberry", 10);
    OP_READ_EXPECT(S, "strawberry", 10);

    OP_FUNC(check_path_response_41);
}

/* 42. Fault injection - CRYPTO frame with illegal offset */
static int script_42_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    unsigned char frame_buf[64];
    size_t written;
    WPACKET wpkt;

    if (fault->word0 == 0)
        return 1;

    --fault->word0;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_FRAME_TYPE_CRYPTO))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, fault->word1))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, 1))
        || !TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x42))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_42, "Fault injection - CRYPTO frame with illegal offset")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_42_inject_plain);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, (((uint64_t)1) << 62) - 1);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

/* 43. Fault injection - CRYPTO frame exceeding FC */
DEF_SCRIPT(script_43, "Fault injection - CRYPTO frame exceeding FC")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_42_inject_plain);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, 0x100000 /* 1 MiB */);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_CRYPTO_BUFFER_EXCEEDED, 0, 0);
}

/* 44. Fault injection - PADDING */
static int script_44_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[16];
    size_t written;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(ossl_quic_wire_encode_padding(&wpkt, 1))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_44, "Fault injection - PADDING")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_44_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_SET_INJECT_WORD(1, 0);

    OP_WRITE(Sa, "Strawberry", 10);
    OP_READ_EXPECT(C, "Strawberry", 10);
}

static uint16_t script_45_ack_count;

/* 45. PING must generate ACK */
DEF_FUNC(force_ping_45)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;

    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_ptr(ch))
        goto err;

    script_45_ack_count = ossl_quic_channel_get_diag_num_rx_ack(ch);

    if (!TEST_true(ossl_quic_channel_ping(ch)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(wait_incoming_acks_increased_45)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;
    uint16_t count;

    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_ptr(ch))
        goto err;

    count = ossl_quic_channel_get_diag_num_rx_ack(ch);

    if (count == script_45_ack_count)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_45, "PING must generate ACK")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    for (i = 0; i < 2; ++i) {
        OP_SELECT_SSL(0, S);
        OP_FUNC(force_ping_45);
        OP_SELECT_SSL(0, S);
        OP_FUNC(wait_incoming_acks_increased_45);
    }

    OP_WRITE(Sa, "Strawberry", 10);
    OP_READ_EXPECT(C, "Strawberry", 10);
}

static int inject_malformed_ack_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[16];
    size_t written;
    uint64_t type = 0, largest_acked = 0, first_range = 0, range_count = 0;
    uint64_t agap = 0, alen = 0;
    uint64_t ect0 = 0, ect1 = 0, ecnce = 0;

    if (fault->word0 == 0)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    type = OSSL_QUIC_FRAME_TYPE_ACK_WITHOUT_ECN;

    switch (fault->word0) {
    case 1:
        largest_acked = 100;
        first_range = 101;
        range_count = 0;
        break;
    case 2:
        largest_acked = 100;
        first_range = 80;
        /* [20..100]; [0..18]  */
        range_count = 1;
        agap = 0;
        alen = 19;
        break;
    case 3:
        largest_acked = 100;
        first_range = 80;
        range_count = 1;
        agap = 18;
        alen = 1;
        break;
    case 4:
        type = OSSL_QUIC_FRAME_TYPE_ACK_WITH_ECN;
        largest_acked = 100;
        first_range = 1;
        range_count = 0;
        break;
    case 5:
        type = OSSL_QUIC_FRAME_TYPE_ACK_WITH_ECN;
        largest_acked = 0;
        first_range = 0;
        range_count = 0;
        ect0 = 0;
        ect1 = 50;
        ecnce = 200;
        break;
    }

    fault->word0 = 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, type))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, largest_acked))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, /*ack_delay=*/0))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, /*ack_range_count=*/range_count))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, /*first_ack_range=*/first_range)))
        goto err;

    if (range_count > 0)
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, /*range[0].gap=*/agap))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, /*range[0].len=*/alen)))
            goto err;

    if (type == OSSL_QUIC_FRAME_TYPE_ACK_WITH_ECN)
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, ect0))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, ect1))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, ecnce)))
            goto err;

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

/* 46. Fault injection - ACK - malformed initial range */
DEF_SCRIPT(script_46, "Fault injection - ACK - malformed initial range")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_malformed_ack_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, 0);
    OP_WRITE(Sa, "Strawberry", 10);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

DEF_SCRIPT(script_47, "Fault injection - ACK - malformed subsequent range")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_malformed_ack_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(2, 0);
    OP_WRITE(Sa, "Strawberry", 10);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

DEF_SCRIPT(script_48, "Fault injection - ACK - malformed subsequent range")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_malformed_ack_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(3, 0);
    OP_WRITE(Sa, "Strawberry", 10);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

DEF_SCRIPT(script_49, "Fault injection - ACK - fictional PN")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_malformed_ack_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_SET_INJECT_WORD(4, 0);

    OP_WRITE(Sa, "Strawberry", 10);
    /*
     * The injected ACK acknowledges a packet number we have not sent, which the
     * peer is expected to treat as a PROTOCOL_VIOLATION, so the connection is
     * closed rather than the stream data being delivered.
     */
    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_PROTOCOL_VIOLATION, 0, 0);
}

/* 50. Fault injection - ACK - duplicate PN */
DEF_SCRIPT(script_50, "Fault injection - ACK - duplicate PN")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_malformed_ack_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    for (i = 0; i < 2; ++i) {
        OP_ENGINE_TICK_DISABLE(S);
        OP_SET_INJECT_WORD(5, 0);
        OP_WRITE(Sa, "Strawberry", 10);
        OP_ENGINE_TICK_ENABLE(S);
        OP_READ_EXPECT(C, "Strawberry", 10);
    }
}

DEF_SCRIPT(script_51, "Fault injection - PATH_RESPONSE is ignored")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_SET_INJECT_PLAIN(S, inject_path_challenge_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_PATH_RESPONSE);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(C, "orange", 6);

    OP_WRITE(C, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);
}

/* 52. Fault injection - ignore BLOCKED frames with bogus values */
static int script_52_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    unsigned char frame_buf[64];
    size_t written;
    WPACKET wpkt;
    uint64_t type = fault->word1;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    --fault->word0;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, type)))
        goto err;

    if (type == OSSL_QUIC_FRAME_TYPE_STREAM_DATA_BLOCKED)
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, C_BIDI_ID(0))))
            goto err;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, 0xFFFFFF))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_52, "Fault injection - ignore BLOCKED frames with bogus values")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_52_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_DATA_BLOCKED);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(C, "orange", 6);

    OP_WRITE(C, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_STREAM_DATA_BLOCKED);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(C, "orange", 6);

    OP_WRITE(C, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_UNI);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(C, "orange", 6);

    OP_WRITE(C, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_STREAMS_BLOCKED_BIDI);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(C, "orange", 6);

    OP_WRITE(C, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);
}

/* 53. Fault injection - excess CRYPTO buffer size */
static int script_53_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    size_t written;
    WPACKET wpkt;
    uint64_t offset = 0, data_len = 100;
    unsigned char *frame_buf = NULL;
    size_t frame_len, i;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    fault->word0 = 0;

    switch (fault->word1) {
    case 0:
        /*
         * Far out offset which will not have been reached during handshake.
         * This will not be delivered to the QUIC_TLS instance since it will be
         * waiting for in-order delivery of previous bytes. This tests our flow
         * control on CRYPTO stream buffering.
         */
        offset = 100000;
        data_len = 1;
        break;
    }

    frame_len = 1 + 8 + 8 + (size_t)data_len;
    if (!TEST_ptr(frame_buf = OPENSSL_malloc(frame_len)))
        return 0;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf, frame_len, 0))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_FRAME_TYPE_CRYPTO))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, offset))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, data_len)))
        goto err;

    for (i = 0; i < data_len; ++i)
        if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x42)))
            goto err;

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    OPENSSL_free(frame_buf);
    return ok;
}

DEF_SCRIPT(script_53, "Fault injection - excess CRYPTO buffer size")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_53_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, 0);
    OP_WRITE(Sa, "Strawberry", 10);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_CRYPTO_BUFFER_EXCEEDED, 0, 0);
}

/* 54. Fault injection - corrupted crypto stream data */
static int script_54_inject_handshake(RADIX_FAULT *fault, unsigned char *buf,
    size_t buf_len)
{
    size_t i;

    for (i = 0; i < buf_len; ++i)
        buf[i] ^= 0xff;

    return 1;
}

/*
 * The corrupted connection's channel does not exist until the client's
 * Initial packet is accepted, by which point the server's first handshake
 * flight has already been generated. So instead of arming the handshake
 * mutator on an already-accepted connection (too late for this test), a
 * client_hello callback is used to install it as soon as the ClientHello is
 * processed, before any response is generated.
 */
static int script_54_client_hello_cb(SSL *s, int *al, void *arg)
{
    return ossl_statem_set_mutator(s, radix_fault_handshake_mutate,
        radix_fault_handshake_finish, &radix_fault);
}

DEF_FUNC(new_listener_54)
{
    int ok = 0;
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    const char *name;

    F_POP(name);

    if (!TEST_ptr(ctx = SSL_CTX_new(OSSL_QUIC_server_method())))
        goto err;

#if defined(OPENSSL_THREADS)
    if (!TEST_true(SSL_CTX_set_domain_flags(ctx,
            SSL_DOMAIN_FLAG_MULTI_THREAD
                | SSL_DOMAIN_FLAG_BLOCKING)))
        goto err;
#endif

    if (!TEST_true(ssl_ctx_configure(ctx, 1)))
        goto err;

    SSL_CTX_set_client_hello_cb(ctx, script_54_client_hello_cb, NULL);

    if (!TEST_ptr(listener = SSL_new_listener(ctx, 0))
        || !TEST_true(ssl_attach_bio_dgram(listener, 0, NULL))
        || !TEST_true(SSL_set_blocking_mode(listener, 0))
        || !TEST_true(RADIX_PROCESS_set_ssl(RP(), name, listener))) {
        SSL_free(listener);
        goto err;
    }

    ok = 1;
err:
    /* SSL object will hold ref, we don't need it */
    SSL_CTX_free(ctx);
    return ok;
}

DEF_SCRIPT(script_54, "Fault injection - corrupted crypto stream data")
{
    OP_SET_INJECT_HANDSHAKE_CB(script_54_inject_handshake);

    OP_PUSH_PZ("L");
    OP_FUNC(new_listener_54);
    OP_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_CONNECT_WAIT_OR_FAIL(C);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_CRYPTO_UNEXPECTED_MESSAGE, 0, 0);
}

/* 55. Fault injection - NEW_CONN_ID with >20 byte CID */
DEF_SCRIPT(script_55, "Fault injection - NEW_CONN_ID with >20 byte CID")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_new_conn_id_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(0, 2);
    OP_WRITE(Sa, "orange", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

/* 56. Fault injection - NEW_CONN_ID with seq no < retire prior to */
DEF_SCRIPT(script_56, "Fault injection - NEW_CONN_ID with seq no < retire prior to")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_new_conn_id_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(0, 3);
    OP_WRITE(Sa, "orange", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR, 0, 0);
}

/* 57. Fault injection - NEW_CONN_ID with lower seq so ignored */
DEF_SCRIPT(script_57, "Fault injection - NEW_CONN_ID with lower seq so ignored")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_new_conn_id_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(0, 4);
    OP_WRITE(Sa, "orange", 5);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(Ca, "orange", 5);

    OP_WRITE(Ca, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);

    /*
     * Now we send a NEW_CONN_ID with a bogus CID. However the sequence number
     * is old so it should be ignored and we should still be able to
     * communicate.
     */
    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(0, 5);
    OP_WRITE(Sa, "raspberry", 9);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(Ca, "raspberry", 9);

    OP_WRITE(Ca, "peach", 5);
    OP_READ_EXPECT(Sa, "peach", 5);
}

/* 58. Fault injection - repeated HANDSHAKE_DONE */
static int script_58_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    unsigned char frame_buf[64];
    size_t written;
    WPACKET wpkt;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (fault->word0 == 1) {
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_FRAME_TYPE_HANDSHAKE_DONE)))
            goto err;
    } else {
        /* Needless multi-byte encoding */
        if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x40))
            || !TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x1E)))
            goto err;
    }

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_58, "Fault injection - repeated HANDSHAKE_DONE")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_58_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, 0);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(C, "orange", 6);

    OP_WRITE(C, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);
}

/* 59. Fault injection - multi-byte frame encoding */
DEF_SCRIPT(script_59, "Fault injection - multi-byte frame encoding")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_58_inject_plain);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(2, 0);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_PROTOCOL_VIOLATION, 0, 0);
}

/* 60. Connection close reason truncation */
static char long_reason_60[2048];

DEF_FUNC(init_reason_60)
{
    memset(long_reason_60, '~', sizeof(long_reason_60));
    memcpy(long_reason_60, "This is a long reason string.", 29);
    long_reason_60[OSSL_NELEM(long_reason_60) - 1] = '\0';
    return 1;
}

DEF_FUNC(check_shutdown_reason_60)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;
    const QUIC_TERMINATE_CAUSE *tc;

    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_ptr(ch))
        goto err;

    tc = ossl_quic_channel_get_terminate_cause(ch);
    if (tc == NULL)
        F_SPIN_AGAIN();

    if (!TEST_size_t_ge(tc->reason_len, 50)
        || !TEST_mem_eq(long_reason_60, tc->reason_len,
            tc->reason, tc->reason_len))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_60, "Connection close reason truncation")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_WRITE(C, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_FUNC(init_reason_60);
    OP_SHUTDOWN_WAIT(C, 0, 0, long_reason_60);
    OP_SELECT_SSL(0, S);
    OP_FUNC(check_shutdown_reason_60);
}

/* 61. Fault injection - RESET_STREAM exceeding stream count FC */
static int script_61_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[32];
    size_t written;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, fault->word0))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, /* stream ID */
            fault->word1))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, 123))
        || (fault->word0 == OSSL_QUIC_FRAME_TYPE_RESET_STREAM
            && !TEST_true(WPACKET_quic_write_vlint(&wpkt, 0)))) /* final size */
        goto err;

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_61, "Fault injection - RESET_STREAM exceeding stream count FC")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_61_inject_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "orange", 6);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "orange", 6);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(OSSL_QUIC_FRAME_TYPE_RESET_STREAM, S_BIDI_ID(OSSL_QUIC_VLINT_MAX / 4));
    OP_WRITE(Sa, "fruit", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_LIMIT_ERROR, 0, 0);
}

/* 62. Fault injection - STOP_SENDING with high ID */
DEF_SCRIPT(script_62, "Fault injection - STOP_SENDING with high ID")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_61_inject_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "orange", 6);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "orange", 6);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(OSSL_QUIC_FRAME_TYPE_STOP_SENDING, C_BIDI_ID(OSSL_QUIC_VLINT_MAX / 4));
    OP_WRITE(Sa, "fruit", 5);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_STATE_ERROR, 0, 0);
}

/* 63. Fault injection - STREAM frame exceeding stream limit */
DEF_SCRIPT(script_63, "Fault injection - STREAM frame exceeding stream limit")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_data_frame_plain);

    OP_NEW_STREAM(C, Ca, 0 /* bidirectional */);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(S_BIDI_ID(5000) + 1, 4);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_STREAM_LIMIT_ERROR, 0, 0);
}

/* 64. Fault injection - STREAM - zero-length no-FIN is accepted */
DEF_SCRIPT(script_64, "Fault injection - STREAM - zero-length no-FIN is accepted")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, inject_stream_data_frame_plain);

    OP_NEW_STREAM(S, Sa, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(S_BIDI_ID(20) + 1, 1);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);
    OP_READ_EXPECT(Ca, "orange", 6);
}

static int script_65_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    unsigned char frame_buf[64];
    size_t written;
    WPACKET wpkt;

    if (fault->word0 == 0)
        return 1;

    --fault->word0;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_FRAME_TYPE_CRYPTO))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, 0))
        || !TEST_true(WPACKET_quic_write_vlint(&wpkt, 0))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_65, "Fault injection - CRYPTO - zero-length is accepted")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_65_inject_plain);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_SET_INJECT_WORD(1, 0);
    OP_WRITE(Sa, "orange", 6);
    OP_READ_EXPECT(Ca, "orange", 6);
}

static int script_66_inject_plain(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[64];
    size_t written;

    if (fault->word0 == 0 || hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, fault->word1)))
        goto err;

    if (fault->word1 == OSSL_QUIC_FRAME_TYPE_MAX_STREAM_DATA)
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, /* stream ID */
                fault->word0 - 1)))
            goto err;

    if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_VLINT_MAX))
        || !TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(script_66, "Fault injection - large MAX_STREAM_DATA")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_66_inject_plain);

    OP_NEW_STREAM(S, Sa, 0);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_SET_INJECT_WORD(S_BIDI_ID(0) + 1, OSSL_QUIC_FRAME_TYPE_MAX_STREAM_DATA);
    OP_WRITE(Sa, "orange", 6);
    OP_READ_EXPECT(Ca, "orange", 6);
    OP_WRITE(Ca, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);
}

DEF_SCRIPT(script_67, "Fault injection - large MAX_DATA")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_PLAIN(S, script_66_inject_plain);

    OP_NEW_STREAM(S, Sa, 0);
    OP_WRITE(Sa, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(C, Ca, 0);
    OP_READ_EXPECT(Ca, "apple", 5);

    OP_SET_INJECT_WORD(1, OSSL_QUIC_FRAME_TYPE_MAX_DATA);
    OP_WRITE(Sa, "orange", 6);
    OP_READ_EXPECT(Ca, "orange", 6);
    OP_WRITE(Ca, "Strawberry", 10);
    OP_READ_EXPECT(Sa, "Strawberry", 10);
}

static int script_68_inject_handshake(RADIX_FAULT *fault, unsigned char *msg,
    size_t msglen)
{
    const unsigned char *data;
    size_t datalen;
    const unsigned char certreq[] = {
        SSL3_MT_CERTIFICATE_REQUEST, /* CertificateRequest message */
        0, 0, 12, /* Length of message */
        1, 1, /* certificate_request_context */
        0, 8, /* Extensions block length */
        0, TLSEXT_TYPE_signature_algorithms, /* sig_algs extension*/
        0, 4, /* 4 bytes of sig algs extension*/
        0, 2, /* sigalgs list is 2 bytes long */
        8, 4 /* rsa_pss_rsae_sha256 */
    };
    const unsigned char keyupdate[] = {
        SSL3_MT_KEY_UPDATE, /* KeyUpdate message */
        0, 0, 1, /* Length of message */
        SSL_KEY_UPDATE_NOT_REQUESTED /* update_not_requested */
    };

    /* We transform the NewSessionTicket message into something else */
    switch (fault->word0) {
    case 0:
        return 1;

    case 1:
        /* CertificateRequest message */
        data = certreq;
        datalen = sizeof(certreq);
        break;

    case 2:
        /* KeyUpdate message */
        data = keyupdate;
        datalen = sizeof(keyupdate);
        break;

    default:
        return 0;
    }

    if (!TEST_true(radix_fault_resize_message(fault,
            datalen - SSL3_HM_HEADER_LENGTH)))
        return 0;

    memcpy(msg, data, datalen);

    return 1;
}

DEF_SCRIPT(script_68, "Send a CertificateRequest message post-handshake")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_HANDSHAKE(S, script_68_inject_handshake);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(1, 0);
    OP_NEW_TICKET(S);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_PROTOCOL_VIOLATION, 0, 0);
}

DEF_SCRIPT(script_69, "Send a TLS KeyUpdate message post-handshake")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_SET_INJECT_HANDSHAKE(S, script_68_inject_handshake);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    /* A normal ticket must not reuse the previous script's injection. */
    OP_NEW_TICKET(S);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(2, 0);
    OP_NEW_TICKET(S);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_CRYPTO_ERR_BEGIN + SSL_AD_UNEXPECTED_MESSAGE, 0, 0);
}

DEF_SCRIPT(script_70, "Send a TLS NewSessionTicket message with invalid max_early_data")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_SET_MAX_EARLY_DATA(S, 0xfffffffe);
    OP_ENGINE_TICK_DISABLE(S);
    OP_NEW_TICKET(S);
    OP_WRITE(Sa, "orange", 6);
    OP_ENGINE_TICK_ENABLE(S);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_PROTOCOL_VIOLATION, 0, 0);
}

DEF_SCRIPT(script_71, "Send a TLS NewSessionTicket message with valid max_early_data")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_SET_MAX_EARLY_DATA(S, 0xffffffff);
    OP_NEW_TICKET(S);
    OP_WRITE(Sa, "orange", 6);
    OP_READ_EXPECT(Ca, "orange", 6);
}

DEF_SCRIPT(script_72, "Test that APL stops handing out streams after limit reached (bidi)")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    /*
     * Request more streams than a server will initially hand out and test that
     * they fail properly.
     */
    OP_STREAM_LIMIT_PROBE(C, SSL_STREAM_FLAG_NO_BLOCK, 200, 50);
}

DEF_SCRIPT(script_73, "Test that APL stops handing out streams after limit reached (uni)")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    /*
     * Request more streams than a server will initially hand out and test that
     * they fail properly.
     */
    OP_STREAM_LIMIT_PROBE(C, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_NO_BLOCK, 200, 50);
}

/*
 * Check packets to transmit, if we have an initial packet
 * Modify the version number to something incorrect
 * so that we trigger a version negotiation
 * Note, this is a use once function, it will only modify the
 * first INITIAL packet it sees, after which it needs to be
 * armed again
 */
static int do_mutation_74 = 0;
static QUIC_PKT_HDR *hdr_to_free_74 = NULL;

static int script_74_alter_version(const QUIC_PKT_HDR *hdrin,
    const OSSL_QTX_IOVEC *iovecin, size_t numin,
    QUIC_PKT_HDR **hdrout,
    const OSSL_QTX_IOVEC **iovecout,
    size_t *numout,
    void *arg)
{
    *hdrout = OPENSSL_memdup(hdrin, sizeof(QUIC_PKT_HDR));
    *iovecout = iovecin;
    *numout = numin;
    hdr_to_free_74 = *hdrout;

    if (do_mutation_74 == 0)
        return 1;
    do_mutation_74 = 0;

    if (hdrin->type == QUIC_PKT_TYPE_INITIAL)
        (*hdrout)->version = 0xdeadbeef;
    return 1;
}

static void script_74_finish_mutation(void *arg)
{
    OPENSSL_free(hdr_to_free_74);
}

/*
 * Enable the packet mutator for the client channel
 * So that when we send a Initial packet
 * We modify the version to be something invalid
 * to force a version negotiation
 */
DEF_FUNC(script_74_arm_packet_mutator)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;

    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);

    do_mutation_74 = 1;
    if (!TEST_true(ossl_quic_channel_set_mutator(ch, script_74_alter_version,
            script_74_finish_mutation, NULL)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_74, "Version negotiation: QUIC_VERSION_1 ignored")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_SELECT_SSL(0, C);
    OP_FUNC(script_74_arm_packet_mutator);

    OP_CONNECT_WAIT(C);
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);
}

/*
 * No channel exists yet for an unaccepted connection, so the usual
 * RADIX_FAULT channel mutator can't intercept this datagram; filter the
 * listener's wbio directly instead.
 */
#define BIO_TYPE_SCRIPT_75_FILTER (0x80 | BIO_TYPE_FILTER)
static BIO_METHOD *script_75_filter_meth;
static uint32_t script_75_word0;
static const QUIC_CONN_ID *init_dcid;

DEF_FUNC(get_init_dcid)
{
    int ok = 0;
    SSL *client;
    QUIC_CHANNEL *ch;

    REQUIRE_SSL(client);
    ch = ossl_quic_conn_get_channel(client);
    if (!TEST_ptr(ch))
        goto err;

    init_dcid = ossl_quic_channel_get_init_dcid(ch);
    if (!TEST_ptr(init_dcid))
        goto err;

    ok = 1;
err:
    return ok;
}

static int script_75_sendmmsg(BIO *b, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    BIO *next = BIO_next(b);
    QUIC_PKT_HDR hdr;
    WPACKET wpkt;
    size_t written;

    if (next == NULL)
        return 0;

    if (script_75_word0 != 0 && num_msg > 0) {
        memset(&hdr, 0, sizeof(hdr));
        hdr.type = QUIC_PKT_TYPE_VERSION_NEG;
        hdr.version = 0;
        hdr.fixed = 1;
        hdr.dst_conn_id.id_len = 0;
        hdr.src_conn_id.id_len = init_dcid->id_len;
        memcpy(hdr.src_conn_id.id, init_dcid->id, init_dcid->id_len);

        if (!TEST_true(WPACKET_init_static_len(&wpkt, msg[0].data,
                msg[0].data_len, 0)))
            return 0;

        if (!TEST_true(ossl_quic_wire_encode_pkt_hdr(&wpkt, 0, &hdr, NULL))
            || !TEST_true(WPACKET_put_bytes_u32(&wpkt,
                script_75_word0 == 1 ? QUIC_VERSION_1 : 0x5432abcd))
            || !TEST_true(WPACKET_get_total_written(&wpkt, &written))) {
            WPACKET_cleanup(&wpkt);
            return 0;
        }
        WPACKET_finish(&wpkt);

        msg[0].data_len = written;
        script_75_word0 = 0;
    }

    return BIO_sendmmsg(next, msg, stride, num_msg, flags, msgs_processed);
}

static long script_75_ctrl(BIO *b, int cmd, long larg, void *parg)
{
    BIO *next = BIO_next(b);

    if (next == NULL)
        return -1;

    return BIO_ctrl(next, cmd, larg, parg);
}

DEF_FUNC(script_75_arm_version_neg)
{
    int ok = 0;
    SSL *listener;
    BIO *filter, *real_wbio;

    REQUIRE_SSL(listener);

    script_75_word0 = 2; /* unknown version */

    if (script_75_filter_meth == NULL) {
        if (!TEST_ptr(script_75_filter_meth = BIO_meth_new(
                          BIO_TYPE_SCRIPT_75_FILTER, "Version Negotiation Filter")))
            goto err;
        if (!TEST_true(BIO_meth_set_sendmmsg(script_75_filter_meth,
                script_75_sendmmsg))
            || !TEST_true(BIO_meth_set_ctrl(script_75_filter_meth,
                script_75_ctrl)))
            goto err;
    }

    if (!TEST_ptr(real_wbio = SSL_get_wbio(listener)))
        goto err;
    if (!TEST_true(BIO_up_ref(real_wbio)))
        goto err;

    if (!TEST_ptr(filter = BIO_new(script_75_filter_meth))) {
        BIO_free(real_wbio);
        goto err;
    }

    if (!TEST_ptr(BIO_push(filter, real_wbio))) {
        BIO_free(real_wbio);
        BIO_free(filter);
        goto err;
    }

    SSL_set0_wbio(listener, filter);

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_75, "Version negotiation: Unknown version causes connection abort")
{
    OP_NEW_SSL_L_LISTEN(L);

    OP_SELECT_SSL(0, L);
    OP_FUNC(script_75_arm_version_neg);

    OP_NEW_SSL_C(C);
    OP_SELECT_SSL(0, C);
    OP_FUNC(get_init_dcid);
    OP_SET_PEER_ADDR_FROM(C, L);
    OP_CONNECT_WAIT_OR_FAIL(C);

    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_CONNECTION_REFUSED, 0, 0);
}

DEF_FUNC(check_peer_shutdown_wait_76)
{
    int ok = 0;
    SSL *ssl;

    REQUIRE_SSL(ssl);

    if (!TEST_false(SSL_shutdown_ex(ssl,
            SSL_SHUTDOWN_FLAG_WAIT_PEER | SSL_SHUTDOWN_FLAG_NO_BLOCK,
            NULL, 0)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_76, "Test peer-initiated shutdown wait")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    /* Check a WAIT_PEER call doesn't succeed yet. */
    OP_SELECT_SSL(0, C);
    OP_FUNC(check_peer_shutdown_wait_76);

    OP_SHUTDOWN_WAIT(S, 0, 42, NULL);

    OP_SHUTDOWN_WAIT(C, SSL_SHUTDOWN_FLAG_WAIT_PEER, 0, NULL);
    OP_EXPECT_CONN_CLOSE_INFO(C, 42, 1, 1);
}

DEF_SCRIPT(script_77, "Ensure default stream popping operates correctly")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SET_INCOMING_STREAM_POLICY(C, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);

    OP_NEW_STREAM(S, Sa, 0);
    OP_WRITE(Sa, "Strawberry", 10);

    OP_READ_EXPECT(C, "Strawberry", 10);

    OP_NEW_STREAM(S, Sb, 0);
    OP_WRITE(Sb, "xyz", 3);

    OP_ACCEPT_STREAM_WAIT(C, Cb, 0);
    OP_READ_EXPECT(Cb, "xyz", 3);
}

static size_t new_session_count_78;

static int on_new_session_78(SSL *s, SSL_SESSION *sess)
{
    ++new_session_count_78;
    return 0; /* do not ref session, we aren't keeping it */
}

DEF_FUNC(setup_session_78)
{
    int ok = 0;
    SSL *ssl;
    SSL_CTX *ctx;

    REQUIRE_SSL(ssl);
    ctx = SSL_get_SSL_CTX(ssl);

    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_BOTH);
    SSL_CTX_sess_set_new_cb(ctx, on_new_session_78);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(reset_new_session_count_78)
{
    new_session_count_78 = 0;
    return 1;
}

DEF_FUNC(check_got_session_ticket_78)
{
    return TEST_size_t_gt(new_session_count_78, 0);
}

DEF_SCRIPT(script_78, "Post-connection session ticket handling")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_SELECT_SSL(0, C);
    OP_FUNC(setup_session_78);

    OP_CONNECT_WAIT(C);
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);

    OP_WRITE(Sa, "orange", 6);
    OP_READ_EXPECT(Ca, "orange", 6);

    OP_FUNC(reset_new_session_count_78);
    OP_NEW_TICKET(S);

    OP_WRITE(Sa, "Strawberry", 10);
    OP_READ_EXPECT(Ca, "Strawberry", 10);

    OP_FUNC(check_got_session_ticket_78);
    OP_CHECK_IDLE_TIMEOUT(C, SSL_VALUE_CLASS_FEATURE_NEGOTIATED, 30000);
}

DEF_SCRIPT(script_79, "Optimised FIN test")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_WRITE_EX2(C, "apple", 5, SSL_WRITE_FLAG_CONCLUDE);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);
    OP_EXPECT_FIN(Sa);
    OP_WRITE(Sa, "orange", 6);
    OP_CONCLUDE(Sa);

    OP_READ_EXPECT(C, "orange", 6);
    OP_EXPECT_FIN(C);
}

/* 80. Stateless reset detection test */
static QUIC_STATELESS_RESET_TOKEN script_80_reset_token = {
    { 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
        0xde, 0xad, 0xbe, 0xef }
};

static SSL *script_80_c_ssl;
static BIO_ADDR *script_80_s_addr;

DEF_FUNC(setup_stateless_reset_80)
{
    int ok = 0;
    SSL *c_ssl, *s_ssl;
    BIO *s_bio;
    int s_fd = -1;
    union BIO_sock_info_u s_info;

    REQUIRE_SSL_2(c_ssl, s_ssl);

    script_80_c_ssl = c_ssl;
    BIO_ADDR_free(script_80_s_addr);

    if (!TEST_ptr(s_bio = SSL_get_rbio(s_ssl))
        || !TEST_ptr(script_80_s_addr = BIO_ADDR_new())
        || !TEST_true(BIO_get_fd(s_bio, &s_fd)) || !TEST_int_ge(s_fd, 0))
        goto err;

    s_info.addr = script_80_s_addr;
    if (!TEST_true(BIO_sock_info(s_fd, BIO_SOCK_INFO_ADDRESS, &s_info)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(cleanup_stateless_reset_80)
{
    BIO_ADDR_free(script_80_s_addr);
    script_80_s_addr = NULL;
    script_80_c_ssl = NULL;
    return 1;
}

/*
 * Generate a packet in the following format:
 * https://www.rfc-editor.org/rfc/rfc9000.html#name-stateless-reset
 * Stateless Reset {
 *  Fixed Bits (2): 1
 *  Unpredictable bits (38..)
 *  Stateless reset token (128)
 *  }
 */
static int script_80_send_stateless_reset(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    unsigned char databuf[64];

    if (fault->word1 == 0)
        return 1;

    fault->word1 = 0;

    fprintf(stderr, "Sending stateless reset\n");

    RAND_bytes(databuf, 64);
    databuf[0] = 0x40;
    memcpy(&databuf[48], script_80_reset_token.token,
        sizeof(script_80_reset_token.token));

    if (!TEST_int_eq(SSL_inject_net_dgram(script_80_c_ssl, databuf, sizeof(databuf),
                         NULL, script_80_s_addr),
            1))
        return 0;

    return 1;
}

static int script_80_gen_new_conn_id(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int rc = 0;
    size_t l;
    unsigned char frame_buf[64];
    WPACKET wpkt;
    QUIC_CONN_ID new_cid = { 0 };
    OSSL_QUIC_FRAME_NEW_CONN_ID ncid = { 0 };

    if (fault->word0 == 0)
        return 1;

    fault->word0 = 0;

    fprintf(stderr, "sending new conn id\n");
    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    ossl_quic_channel_get_diag_local_cid(fault->ch, &new_cid);

    ncid.seq_num = 2;
    ncid.retire_prior_to = 2;
    ncid.conn_id = new_cid;
    memcpy(ncid.stateless_reset.token, script_80_reset_token.token,
        sizeof(script_80_reset_token.token));

    if (!TEST_true(ossl_quic_wire_encode_frame_new_conn_id(&wpkt, &ncid)))
        goto err;

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &l)))
        goto err;

    if (!radix_fault_prepend_frame(fault, frame_buf, l))
        goto err;

    rc = 1;
err:
    if (rc)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);

    return rc;
}

static int script_80_inject_pkt(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    if (fault->word1 == 1)
        return script_80_send_stateless_reset(fault, hdr, buf, len);
    else if (fault->word0 == 1)
        return script_80_gen_new_conn_id(fault, hdr, buf, len);

    return 1;
}

DEF_SCRIPT(script_80, "Stateless reset detection test")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);

    OP_SELECT_SSL(0, C);
    OP_SELECT_SSL(1, S);
    OP_FUNC(setup_stateless_reset_80);

    OP_SET_INJECT_PLAIN(S, script_80_inject_pkt);

    OP_WRITE(C, "apple", 5);
    OP_CONCLUDE(C);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);
    OP_SET_INJECT_WORD(1, 0);
    OP_WRITE(Sa, "apple", 5);
    OP_READ_EXPECT(C, "apple", 5);
    OP_SET_INJECT_WORD(0, 1);
    OP_WRITE(Sa, "apple", 5);
    OP_EXPECT_CONN_CLOSE_INFO(C, 0, 0, 1);

    OP_FUNC(cleanup_stateless_reset_80);
}

/* 81. Idle timeout configuration */
DEF_SCRIPT(script_81, "Idle timeout configuration")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_MODIFY_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT, 25000);

    OP_CONNECT_WAIT(C);

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 30000);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT,
        SSL_VALUE_CLASS_FEATURE_NEGOTIATED, 25000);
}

/* 82. Negotiated default idle timeout if not configured */
DEF_SCRIPT(script_82, "Negotiated default idle timeout if not configured")
{
    OP_SIMPLE_PAIR_CONN_ND();

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 30000);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT,
        SSL_VALUE_CLASS_FEATURE_NEGOTIATED, 30000);
}

/* 83. No late changes to idle timeout */
DEF_SCRIPT(script_83, "No late changes to idle timeout")
{
    OP_SIMPLE_PAIR_CONN_ND();

    OP_CANNOT_CHANGE_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT, 30000, 5000);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 30000);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_IDLE_TIMEOUT,
        SSL_VALUE_CLASS_FEATURE_NEGOTIATED, 30000);
}

/* 84. Test query of available streams */
DEF_FUNC(check_avail_streams_84)
{
    int ok = 0;
    SSL *ssl;
    uint64_t kind, expected, v = 0;

    F_POP(expected);
    F_POP(kind);
    REQUIRE_SSL(ssl);

    switch (kind) {
    case 0:
        if (!TEST_true(SSL_get_quic_stream_bidi_local_avail(ssl, &v)))
            goto err;
        break;
    case 1:
        if (!TEST_true(SSL_get_quic_stream_bidi_remote_avail(ssl, &v)))
            goto err;
        break;
    case 2:
        if (!TEST_true(SSL_get_quic_stream_uni_local_avail(ssl, &v)))
            goto err;
        break;
    case 3:
        if (!TEST_true(SSL_get_quic_stream_uni_remote_avail(ssl, &v)))
            goto err;
        break;
    default:
        goto err;
    }

    if (!TEST_uint64_t_eq(v, expected))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(check_write_buf_stat_84)
{
    int ok = 0;
    SSL *ssl;
    uint64_t used, size, actual_used, avail;

    F_POP(used);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_get_stream_write_buf_size(ssl, &size))
        || !TEST_true(SSL_get_stream_write_buf_used(ssl, &actual_used))
        || !TEST_true(SSL_get_stream_write_buf_avail(ssl, &avail))
        || !TEST_uint64_t_ge(size, avail)
        || !TEST_uint64_t_ge(size, actual_used)
        || !TEST_uint64_t_eq(avail + actual_used, size)
        || !TEST_uint64_t_eq(actual_used, used))
        goto err;

    ok = 1;
err:
    return ok;
}

#define CHECK_AVAIL_84(kind, expected)   \
    do {                                 \
        OP_PUSH_U64(kind);               \
        OP_PUSH_U64(expected);           \
        OP_SELECT_SSL(0, C);             \
        OP_FUNC(check_avail_streams_84); \
    } while (0)

DEF_SCRIPT(script_84, "Test query of available streams")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    CHECK_AVAIL_84(0, 100);
    CHECK_AVAIL_84(1, 100);
    CHECK_AVAIL_84(2, 100);
    CHECK_AVAIL_84(3, 100);

    OP_NEW_STREAM(C, Ca, 0);

    CHECK_AVAIL_84(0, 99);
    CHECK_AVAIL_84(1, 100);
    CHECK_AVAIL_84(2, 100);
    CHECK_AVAIL_84(3, 100);

    OP_NEW_STREAM(C, Cb, SSL_STREAM_FLAG_UNI);

    CHECK_AVAIL_84(0, 99);
    CHECK_AVAIL_84(1, 100);
    CHECK_AVAIL_84(2, 99);
    CHECK_AVAIL_84(3, 100);

    OP_NEW_STREAM(S, Sc, 0);
    OP_WRITE(Sc, "x", 1);

    OP_ACCEPT_STREAM_WAIT(C, Cc, 0);
    OP_READ_EXPECT(Cc, "x", 1);

    CHECK_AVAIL_84(0, 99);
    CHECK_AVAIL_84(1, 99);
    CHECK_AVAIL_84(2, 99);
    CHECK_AVAIL_84(3, 100);

    OP_NEW_STREAM(S, Sd, SSL_STREAM_FLAG_UNI);
    OP_WRITE(Sd, "x", 1);

    OP_ACCEPT_STREAM_WAIT(C, Cd, 0);
    OP_READ_EXPECT(Cd, "x", 1);

    CHECK_AVAIL_84(0, 99);
    CHECK_AVAIL_84(1, 99);
    CHECK_AVAIL_84(2, 99);
    CHECK_AVAIL_84(3, 99);

    OP_PUSH_U64(0);
    OP_SELECT_SSL(0, Ca);
    OP_FUNC(check_write_buf_stat_84);

    OP_TICK_DISABLE(C);
    OP_SET_EVENT_HANDLING_MODE(C, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT);
    OP_WRITE(Ca, "apple", 5);
    OP_PUSH_U64(5);
    OP_SELECT_SSL(0, Ca);
    OP_FUNC(check_write_buf_stat_84);

    OP_TICK_ENABLE(C);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);
    OP_WRITE(Sa, "orange", 6);
    OP_READ_EXPECT(Ca, "orange", 6);
}

/* 85. Test SSL_poll (lite, non-blocking) */
DEF_FUNC(script_85_poll)
{
    int ok = 0, ret, expected_ret = 1;
    static const struct timeval timeout = { 0 };
    size_t result_count, expected_result_count = 0;
    SSL_POLL_ITEM items[5] = { 0 }, *item = items;
    SSL *c_a, *c_b, *c_c, *c_d, *c_conn;
    size_t i;
    uint64_t mode;
    uint64_t expected_revents[5] = { 0 };

    F_POP(mode);
    REQUIRE_SSL_5(c_a, c_b, c_c, c_d, c_conn);

    item->desc = SSL_as_poll_descriptor(c_a);
    item->events = UINT64_MAX;
    item->revents = UINT64_MAX;
    ++item;

    item->desc = SSL_as_poll_descriptor(c_b);
    item->events = UINT64_MAX;
    item->revents = UINT64_MAX;
    ++item;

    item->desc = SSL_as_poll_descriptor(c_c);
    item->events = UINT64_MAX;
    item->revents = UINT64_MAX;
    ++item;

    item->desc = SSL_as_poll_descriptor(c_d);
    item->events = UINT64_MAX;
    item->revents = UINT64_MAX;
    ++item;

    item->desc = SSL_as_poll_descriptor(c_conn);
    item->events = UINT64_MAX;
    item->revents = UINT64_MAX;
    ++item;

    result_count = SIZE_MAX;
    ret = SSL_poll(items, OSSL_NELEM(items), sizeof(SSL_POLL_ITEM),
        &timeout, 0,
        &result_count);

    switch (mode) {
    case 0:
        /* No incoming data yet */
        expected_revents[0] = SSL_POLL_EVENT_W;
        expected_revents[1] = SSL_POLL_EVENT_W;
        expected_revents[2] = SSL_POLL_EVENT_W;
        expected_revents[3] = SSL_POLL_EVENT_W;
        expected_revents[4] = SSL_POLL_EVENT_OS;
        expected_result_count = 5;
        break;
    case 1:
        /* Expect more events */
        expected_revents[0] = SSL_POLL_EVENT_W | SSL_POLL_EVENT_R;
        expected_revents[1] = SSL_POLL_EVENT_W | SSL_POLL_EVENT_ER;
        expected_revents[2] = SSL_POLL_EVENT_EW;
        expected_revents[3] = SSL_POLL_EVENT_W;
        expected_revents[4] = SSL_POLL_EVENT_OS | SSL_POLL_EVENT_ISB;
        expected_result_count = 5;
        break;
    default:
        goto err;
    }

    ok = 1;

    if (!TEST_int_eq(ret, expected_ret)
        || !TEST_size_t_eq(result_count, expected_result_count))
        ok = 0;

    for (i = 0; i < OSSL_NELEM(items); ++i)
        if (!TEST_uint64_t_eq(items[i].revents, expected_revents[i])) {
            TEST_error("mismatch at index %zu in poll results, mode %d",
                i, (int)mode);
            ok = 0;
        }

err:
    return ok;
}

DEF_SCRIPT(script_85, "Test SSL_poll (lite, non-blocking)")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "flamingo", 8);

    OP_NEW_STREAM(C, Cb, 0);
    OP_WRITE(Cb, "orange", 6);

    OP_NEW_STREAM(C, Cc, 0);
    OP_WRITE(Cc, "Strawberry", 10);

    OP_NEW_STREAM(C, Cd, 0);
    OP_WRITE(Cd, "sync", 4);

    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_ACCEPT_STREAM_WAIT(S, Sb, 0);
    OP_ACCEPT_STREAM_WAIT(S, Sc, 0);
    OP_ACCEPT_STREAM_WAIT(S, Sd, 0);

    /* Check nothing readable yet. */
    OP_SELECT_SSL(0, Ca);
    OP_SELECT_SSL(1, Cb);
    OP_SELECT_SSL(2, Cc);
    OP_SELECT_SSL(3, Cd);
    OP_SELECT_SSL(4, C);
    OP_PUSH_U64(0);
    OP_FUNC(script_85_poll);

    /* Send something that will make client sockets readable. */
    OP_READ_EXPECT(Sa, "flamingo", 8);
    OP_WRITE(Sa, "herringbone", 11);

    /* Send something that will make 'b' reset. */
    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    /* Ensure sync. */
    OP_READ_EXPECT(Sd, "sync", 4);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_BIDI_ID(1) + 1, OSSL_QUIC_FRAME_TYPE_RESET_STREAM);
    OP_WRITE(Sd, "x", 1);
    OP_ENGINE_TICK_ENABLE(S);

    OP_READ_EXPECT(Cd, "x", 1);

    /* Send something that will make 'c' reset. */
    OP_SET_INJECT_PLAIN(S, inject_stream_frame_plain);

    OP_ENGINE_TICK_DISABLE(S);
    OP_SET_INJECT_WORD(C_BIDI_ID(2) + 1, OSSL_QUIC_FRAME_TYPE_STOP_SENDING);
    OP_NEW_STREAM(S, Sz, 0);
    OP_WRITE(Sz, "z", 1);

    /* Ensure sync. */
    OP_WRITE(Sd, "x", 1);
    OP_ENGINE_TICK_ENABLE(S);

    OP_READ_EXPECT(Cd, "x", 1);

    /* Check a is now readable. */
    OP_SELECT_SSL(0, Ca);
    OP_SELECT_SSL(1, Cb);
    OP_SELECT_SSL(2, Cc);
    OP_SELECT_SSL(3, Cd);
    OP_SELECT_SSL(4, C);
    OP_PUSH_U64(1);
    OP_FUNC(script_85_poll);
}

/* 86. Event Handling Mode Configuration */
DEF_SCRIPT(script_86, "Event Handling Mode Configuration")
{
    size_t i;

    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    /* Turn on explicit handling mode. */
    OP_TICK_DISABLE(C);
    OP_SET_EVENT_HANDLING_MODE(C, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT);

    /*
     * Create a new stream and write data. This won't get sent
     * to the network net because we are in explicit mode
     * and we haven't called SSL_handle_events().
     */
    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);

    /* Put connection back into implicit handling mode. */
    OP_SET_EVENT_HANDLING_MODE(C, SSL_VALUE_EVENT_HANDLING_MODE_IMPLICIT);

    /* Override at stream level. */
    OP_SET_EVENT_HANDLING_MODE(Ca, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT);
    OP_WRITE(Ca, "orange", 6);
    OP_CONCLUDE(Ca);

    /*
     * Confirm the data isn't going to arrive. OP_SLEEP is always undesirable
     * but we have no reasonable way to synchronise on something not arriving
     * given all network traffic is essentially stopped and there are no other
     * signals arriving from the peer which could be used for synchronisation.
     * Slow OSes will pass this anyway (fail-open).
     */
    for (i = 0; i < 20; ++i) {
        OP_ACCEPT_STREAM_NONE(S, 0);
        OP_SLEEP(10);
    }

    /* Now let the data arrive and confirm it arrives. */
    OP_TICK_ENABLE(C);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "appleorange", 11);
    OP_EXPECT_FIN(Sa);

    /* Back into explicit mode. */
    OP_TICK_DISABLE(C);
    OP_SET_EVENT_HANDLING_MODE(C, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT);
    OP_WRITE(Sa, "ok", 2);
    OP_READ_FAIL(Ca);

    /* Works once event handling is done. */
    OP_TICK_ENABLE(C);
    OP_READ_EXPECT(Ca, "ok", 2);
}

/* 87. Test stream reset functionality */
DEF_SCRIPT(script_87, "Test stream reset functionality")
{
    OP_SIMPLE_PAIR_CONN();
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);
    OP_CONCLUDE(Ca);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);
    OP_EXPECT_FIN(Sa);
    OP_WRITE(Sa, "orange", 6);
    OP_READ_EXPECT(Ca, "orange", 6);
    OP_CONCLUDE(Sa);
    OP_EXPECT_FIN(Ca);
    OP_SLEEP(1000);
    OP_STREAM_RESET_FAIL(Ca, 42);
}

/* 88. Test SSL_poll (lite, non-blocking) */
#define POLL_FMT "%s%s%s%s%s%s%s%s%s%s%s%s%s"
#define POLL_PRINTA(_revents_)                                         \
    (_revents_) & SSL_POLL_EVENT_F ? "SSL_POLL_EVENT_F " : "",         \
        (_revents_) & SSL_POLL_EVENT_EL ? "SSL_POLL_EVENT_EL " : "",   \
        (_revents_) & SSL_POLL_EVENT_EC ? "SSL_POLL_EVENT_EC " : "",   \
        (_revents_) & SSL_POLL_EVENT_ECD ? "SSL_POLL_EVENT_ECD " : "", \
        (_revents_) & SSL_POLL_EVENT_ER ? "SSL_POLL_EVENT_ER " : "",   \
        (_revents_) & SSL_POLL_EVENT_EW ? "SSL_POLL_EVENT_EW " : "",   \
        (_revents_) & SSL_POLL_EVENT_R ? "SSL_POLL_EVENT_R " : "",     \
        (_revents_) & SSL_POLL_EVENT_W ? "SSL_POLL_EVENT_W " : "",     \
        (_revents_) & SSL_POLL_EVENT_IC ? "SSL_POLL_EVENT_IC " : "",   \
        (_revents_) & SSL_POLL_EVENT_ISB ? "SSL_POLL_EVENT_ISB " : "", \
        (_revents_) & SSL_POLL_EVENT_ISU ? "SSL_POLL_EVENT_ISU " : "", \
        (_revents_) & SSL_POLL_EVENT_OSB ? "SSL_POLL_EVENT_OSB " : "", \
        (_revents_) & SSL_POLL_EVENT_OSU ? "SSL_POLL_EVENT_OSU " : ""

/*
 * verify SSL_poll() signals SSL_POLL_EVENT_EC event
 * to notify client it's time to call SSL_shutdown().
 */
DEF_FUNC(script_88_poll)
{
    int ok = 0, ret, expected_ret = 1;
    static const struct timeval timeout = { 0 };
    size_t result_count, processed;
    SSL_POLL_ITEM items[2] = { 0 }, *item = items;
    SSL *c_a, *c_conn;
    size_t i;
    uint64_t mode;
    uint64_t expected_revents[2] = { 0 };

    F_POP(mode);
    REQUIRE_SSL_2(c_a, c_conn);

    item->desc = SSL_as_poll_descriptor(c_a);
    item->events = UINT64_MAX;
    item->revents = UINT64_MAX;
    ++item;

    item->desc = SSL_as_poll_descriptor(c_conn);
    item->events = UINT64_MAX;
    item->revents = UINT64_MAX;
    ++item;

    result_count = SIZE_MAX;
    ret = SSL_poll(items, OSSL_NELEM(items), sizeof(SSL_POLL_ITEM),
        &timeout, 0,
        &result_count);

    switch (mode) {
    case 0:
        /* No incoming data yet */
        expected_revents[0] = SSL_POLL_EVENT_W;
        expected_revents[1] = SSL_POLL_EVENT_OS;
        break;
    case 1:
        /* Expect more events */
        expected_revents[0] = SSL_POLL_EVENT_R;
        expected_revents[1] = SSL_POLL_EVENT_OS;
        break;
    default:
        goto err;
    }

    ok = 1;

    if (!TEST_int_eq(ret, expected_ret))
        ok = 0;

    /*
     * Unlike script 85 which always expects all objects
     * get signaled in single call to SSL_poll() we must
     * assume here we can get notification for only one.
     */
    processed = 0;
    for (i = 0; i < OSSL_NELEM(items); ++i) {
        if (items[i].revents == 0)
            continue;

        processed++;
        if (!TEST_uint64_t_eq(items[i].revents, expected_revents[i])) {
            TEST_info("wanted: " POLL_FMT " got: " POLL_FMT,
                POLL_PRINTA(expected_revents[i]),
                POLL_PRINTA(items[i].revents));
            TEST_error("mismatch at index %zu in poll results, mode %d",
                i, (int)mode);
            ok = 0;
        }
    }

    if (!TEST_size_t_eq(processed, result_count))
        ok = 0;

err:
    return ok;
}

/*
 * Unlike the mock (whose T-server is serviced by a dedicated background
 * thread independent of script stepping), radix has no such thread here: a
 * connection is only ticked between interpreter ops (do_per_op). So rather
 * than busy-looping over SSL_poll()/OSSL_sleep() within a single op (which
 * would starve the peer of any ticks for the whole loop), retry one
 * SSL_poll()/SSL_shutdown() attempt per invocation via F_SPIN_AGAIN() so the
 * interpreter ticks every object (including the peer) between attempts, same
 * as any other spin-driven op.
 */
DEF_FUNC(script_88_poll_conly)
{
    int ok = 0, ret;
    static const struct timeval timeout = { 0 };
    size_t result_count;
    SSL_POLL_ITEM items[1] = { 0 };
    SSL *c_conn;

    REQUIRE_SSL(c_conn);

    result_count = SIZE_MAX;

    items[0].desc = SSL_as_poll_descriptor(c_conn);
    items[0].events = UINT64_MAX;
    items[0].revents = UINT64_MAX;

    ret = SSL_poll(items, OSSL_NELEM(items), sizeof(SSL_POLL_ITEM),
        &timeout, 0,
        &result_count);
    if (!TEST_int_eq(ret, 1))
        goto err;

    if ((items[0].revents & SSL_POLL_EVENT_EC) == SSL_POLL_EVENT_EC)
        SSL_shutdown(c_conn);

    if ((items[0].revents & SSL_POLL_EVENT_ECD) != SSL_POLL_EVENT_ECD)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_88, "Test SSL_poll (lite, non-blocking)")
{
    OP_SIMPLE_PAIR_CONN_ND();
    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);

    /* Check nothing readable yet. */
    OP_SELECT_SSL(0, Ca);
    OP_SELECT_SSL(1, C);
    OP_PUSH_U64(0);
    OP_FUNC(script_88_poll);

    OP_WRITE(Ca, "flamingo", 8);
    OP_CONCLUDE(Ca);

    /* Send something that will make client sockets readable. */
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "flamingo", 8);
    OP_WRITE(Sa, "flamingo", 8);
    OP_CONCLUDE(Sa);

    OP_SELECT_SSL(0, Ca);
    OP_SELECT_SSL(1, C);
    OP_PUSH_U64(1);
    OP_FUNC(script_88_poll);

    OP_READ_EXPECT(Ca, "flamingo", 8);

    /*
     * client calls non-blocking SSL_shutdown() and gives
     * server chance to run by calling sleep.
     */
    OP_SHUTDOWN_ONCE(C, 0, 0, NULL);
    OP_SLEEP(100);

    /*
     * Here we call SSL_poll() and handle SSL_POLL_EVENT_EC
     * and SSL_POLL_EVENT_ECD on connection object. Whenever
     * _EC event comes we call SSL_shutdown() to keep connection
     * draining. We keep calling SSL_poll()/SSL_shutdown() until
     * SSL_poll() signals SSL_POLL_EVENT_ECD to let us know connection
     * has dried out and con be closed.
     */
    OP_SELECT_SSL(0, C);
    OP_FUNC(script_88_poll_conly);
}

/* 89. Max udp payload size configuration */
DEF_FUNC(check_udp_payload_size_bounds_89)
{
    int ok = 0;
    SSL *ssl;

    REQUIRE_SSL(ssl);

    if (!TEST_false(SSL_set_feature_request_uint(ssl,
            SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
            QUIC_MIN_INITIAL_DGRAM_LEN - 1))
        || !TEST_false(SSL_set_feature_request_uint(ssl,
            SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
            QUIC_DEFAULT_MAX_UDP_PAYLOAD_SIZE + 1)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(script_89, "Max udp payload size configuration")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_SELECT_SSL(0, C);
    OP_FUNC(check_udp_payload_size_bounds_89);
    OP_MODIFY_VALUE_UINT(C, SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
        QUIC_DEFAULT_MAX_UDP_PAYLOAD_SIZE);

    OP_CONNECT_WAIT(C);

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_MIN_INITIAL_DGRAM_LEN);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
        SSL_VALUE_CLASS_FEATURE_REQUEST, QUIC_DEFAULT_MAX_UDP_PAYLOAD_SIZE);
}

/* 90. Negotiated default max udp payload size if not configured */
DEF_SCRIPT(script_90, "Negotiated default max udp payload size if not configured")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_MIN_INITIAL_DGRAM_LEN);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
        SSL_VALUE_CLASS_FEATURE_REQUEST, QUIC_MIN_INITIAL_DGRAM_LEN);
}

/* 91. No late changes to max udp payload size */
DEF_SCRIPT(script_91, "No late changes to max udp payload size")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CANNOT_CHANGE_VALUE_UINT(C, SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
        QUIC_MIN_INITIAL_DGRAM_LEN, QUIC_DEFAULT_MAX_UDP_PAYLOAD_SIZE);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_MIN_INITIAL_DGRAM_LEN);
}

/* 92. Connection window configuration */
DEF_SCRIPT(script_92, "Connection window configuration")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_MODIFY_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWCON, 800000);

    OP_CONNECT_WAIT(C);

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWCON,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 768 * 1024);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWCON,
        SSL_VALUE_CLASS_FEATURE_REQUEST, 800000);
}

/* 93. Negotiated default connection window if not configured */
DEF_SCRIPT(script_93, "Negotiated default connection window if not configured")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWCON,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 768 * 1024);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWCON,
        SSL_VALUE_CLASS_FEATURE_REQUEST, 768 * 1024);
}

/* 94. No late changes to connection window */
DEF_SCRIPT(script_94, "No late changes to connection window")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CANNOT_CHANGE_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWCON, 768 * 1024, 800000);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWCON,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 768 * 1024);
}

/* 95. Bidi stream window configuration */
DEF_SCRIPT(script_95, "Bidi stream window configuration")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_MODIFY_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWBSTR, 600000);

    OP_CONNECT_WAIT(C);

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWBSTR,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 512 * 1024);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWBSTR,
        SSL_VALUE_CLASS_FEATURE_REQUEST, 600000);
}

/* 96. Negotiated default bidi stream window if not configured */
DEF_SCRIPT(script_96, "Negotiated default bidi stream window if not configured")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWBSTR,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 512 * 1024);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWBSTR,
        SSL_VALUE_CLASS_FEATURE_REQUEST, 512 * 1024);
}

/* 97. No late changes to bidi stream window */
DEF_SCRIPT(script_97, "No late changes to bidi stream window")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CANNOT_CHANGE_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWBSTR, 512 * 1024, 600000);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWBSTR,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 512 * 1024);
}

/* 98. Uni stream window configuration */
DEF_SCRIPT(script_98, "Uni stream window configuration")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_MODIFY_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWUSTR, 600000);

    OP_CONNECT_WAIT(C);

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWUSTR,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 512 * 1024);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWUSTR,
        SSL_VALUE_CLASS_FEATURE_REQUEST, 600000);
}

/* 99. Negotiated default uni stream window if not configured */
DEF_SCRIPT(script_99, "Negotiated default uni stream window if not configured")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWUSTR,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 512 * 1024);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWUSTR,
        SSL_VALUE_CLASS_FEATURE_REQUEST, 512 * 1024);
}

/* 100. No late changes to uni stream window */
DEF_SCRIPT(script_100, "No late changes to uni stream window")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CANNOT_CHANGE_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWUSTR, 512 * 1024, 600000);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_WINDOWUSTR,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, 512 * 1024);
}

/* 101. Ack delay exponent configuration */
DEF_SCRIPT(script_101, "Ack delay exponent configuration")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_REJECT_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        QUIC_MAX_ACK_DELAY_EXP + 1);
    OP_MODIFY_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        QUIC_DEFAULT_ACK_DELAY_EXP + 1);

    OP_CONNECT_WAIT(C);

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_DEFAULT_ACK_DELAY_EXP);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        SSL_VALUE_CLASS_FEATURE_REQUEST, QUIC_DEFAULT_ACK_DELAY_EXP + 1);
}

/* 102. Negotiated default ack delay exponent if not configured */
DEF_SCRIPT(script_102, "Negotiated default ack delay exponent if not configured")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_DEFAULT_ACK_DELAY_EXP);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        SSL_VALUE_CLASS_FEATURE_REQUEST, QUIC_DEFAULT_ACK_DELAY_EXP);
}

/* 103. No late changes to ack delay exponent */
DEF_SCRIPT(script_103, "No late changes to ack delay exponent")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CANNOT_CHANGE_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        QUIC_DEFAULT_ACK_DELAY_EXP, QUIC_DEFAULT_ACK_DELAY_EXP + 1);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_EXPONENT,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_DEFAULT_ACK_DELAY_EXP);
}

/* 104. Max ack delay configuration */
DEF_SCRIPT(script_104, "Max ack delay configuration")
{
    OP_NEW_SSL_L_LISTEN(L);
    OP_NEW_SSL_C(C);
    OP_SET_PEER_ADDR_FROM(C, L);

    OP_REJECT_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        QUIC_MAX_MAX_ACK_DELAY + 1);
    OP_MODIFY_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        QUIC_DEFAULT_MAX_ACK_DELAY / 2);

    OP_CONNECT_WAIT(C);

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_DEFAULT_MAX_ACK_DELAY);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        SSL_VALUE_CLASS_FEATURE_REQUEST, QUIC_DEFAULT_MAX_ACK_DELAY / 2);
}

/* 105. Negotiated default max ack delay if not configured */
DEF_SCRIPT(script_105, "Negotiated default max ack delay if not configured")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_DEFAULT_MAX_ACK_DELAY);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        SSL_VALUE_CLASS_FEATURE_REQUEST, QUIC_DEFAULT_MAX_ACK_DELAY);
}

/* 106. No late changes to max ack delay */
DEF_SCRIPT(script_106, "No late changes to max ack delay")
{
    OP_SIMPLE_PAIR_CONN();

    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_CANNOT_CHANGE_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        QUIC_DEFAULT_MAX_ACK_DELAY, QUIC_DEFAULT_MAX_ACK_DELAY / 2);
    OP_CHECK_VALUE_UINT(C, SSL_VALUE_QUIC_ACK_DELAY_MAX,
        SSL_VALUE_CLASS_FEATURE_PEER_REQUEST, QUIC_DEFAULT_MAX_ACK_DELAY);
}

static int inject_new_cids(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len)
{
    int ok = 0;
    WPACKET wpkt;
    unsigned char frame_buf[1000];
    size_t i, j, written;
    uint64_t seq_no = 2, retire_prior_to = seq_no - 1;
    QUIC_CONN_ID new_cid = { 0 };

    if (hdr->type != QUIC_PKT_TYPE_1RTT)
        return 1;

    if (!TEST_true(WPACKET_init_static_len(&wpkt, frame_buf,
            sizeof(frame_buf), 0)))
        return 0;

    ossl_quic_channel_get_diag_local_cid(fault->ch, &new_cid);

    for (i = 0; i < 20; i++) {
        if (!TEST_true(WPACKET_quic_write_vlint(&wpkt, OSSL_QUIC_FRAME_TYPE_NEW_CONN_ID))
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, seq_no)) /* seq no */
            || !TEST_true(WPACKET_quic_write_vlint(&wpkt, retire_prior_to)) /* retire prior to */
            || !TEST_true(WPACKET_put_bytes_u8(&wpkt, new_cid.id_len))) /* len */
            goto err;
        seq_no++;
        retire_prior_to++;

        for (j = 0; j < new_cid.id_len && i < OSSL_NELEM(new_cid.id); ++j)
            if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, new_cid.id[j])))
                goto err;

        for (; j < new_cid.id_len; ++j)
            if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x55)))
                goto err;

        for (j = 0; j < QUIC_STATELESS_RESET_TOKEN_LEN; ++j)
            if (!TEST_true(WPACKET_put_bytes_u8(&wpkt, 0x42)))
                goto err;
    }

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written))
        || !radix_fault_prepend_frame(fault, frame_buf, written))
        goto err;

    ok = 1;
err:
    if (ok)
        WPACKET_finish(&wpkt);
    else
        WPACKET_cleanup(&wpkt);
    return ok;
}

DEF_SCRIPT(new_connid, "verify remote peer does not send excessive amount of NEW_CONNID frames")
{
    OP_SIMPLE_PAIR_CONN();
    OP_WRITE_B(C, "apple");
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_SET_INCOMING_STREAM_POLICY(C, SSL_INCOMING_STREAM_POLICY_ACCEPT, 42 /* error code */);
    OP_SET_INCOMING_STREAM_POLICY(S, SSL_INCOMING_STREAM_POLICY_ACCEPT, 42 /* error code */);
    OP_READ_EXPECT_B(S, "apple");

    OP_WRITE_B(S, "orange");
    OP_READ_EXPECT_B(C, "orange");

    OP_SET_INJECT_PLAIN(S, inject_new_cids);

    OP_WRITE_B(S, "banana");
    OP_EXPECT_CONN_CLOSE_INFO(C, OSSL_QUIC_ERR_CONNECTION_ID_LIMIT_ERROR, 0, 0);
}

DEF_FUNC(check_blocking_mode)
{
    int ok = 0;
    SSL *ssl;
    uint64_t blocking;

    REQUIRE_SSL(ssl);
    F_POP(blocking);

    ok = TEST_int_eq(SSL_get_blocking_mode(ssl), (int)blocking);
err:
    return ok;
}

#define OP_CHECK_BLOCKING_MODE(name, blocking) \
    (OP_SELECT_SSL(0, name),                   \
        OP_PUSH_U64(blocking),                 \
        OP_FUNC(check_blocking_mode))

/*
 * A packet which starts a key update while the peer still retains its old keys
 * may be discarded (RFC 9001 s. 6.5), requiring retransmission. Delay an
 * ACK to give the server a much larger PTO than the client, which makes the
 * client's next key update arrive too early. The read waiting for that data
 * must let the interpreter drive the client and advance the clock.
 */
DEF_SCRIPT(key_update_retained_keys,
    "Key update recovery when the peer still retains old keys")
{
    size_t i, j;

    for (i = 0; i < 2; ++i) {
        if (i == 0) {
            OP_NEW_SSL_L_LISTEN(L);
        } else {
            OP_CLEAR();
            OP_NEW_SSL_D(Ds);
            OP_NEW_SSL_L_FROM_LISTEN(Ds, L, 0);
        }

        OP_CHECK_BLOCKING_MODE(L, 0);
        OP_NEW_SSL_C(C);
        /* Check construction before OP_CONNECT_WAIT sets the mode again. */
        OP_CHECK_BLOCKING_MODE(C, 0);
        OP_SET_PEER_ADDR_FROM(C, L);
        OP_CONNECT_WAIT(C);
        OP_ACCEPT_CONN_WAIT(L, S, 0);
        OP_CHECK_BLOCKING_MODE(S, 0);

        OP_WRITE(C, "apple", 5);
        OP_READ_EXPECT(S, "apple", 5);

        OP_WRITE(S, "x", 1);
        OP_SKIP_TIME(400);
        OP_READ_EXPECT(C, "x", 1);

        OP_OVERRIDE_KEY_UPDATE(C, 1);
        for (j = 0; j < 200; ++j) {
            OP_WRITE(C, "apple", 5);
            OP_READ_EXPECT(S, "apple", 5);
            OP_SKIP_TIME(8);
        }

        OP_CHECK_KEY_UPDATE_GE(C, 2);
    }
}

DEF_FUNC(check_new_conn_id_count)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;
    uint64_t on_new_conn_id_recv;

    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_ptr(ch))
        goto err;

    on_new_conn_id_recv = ossl_quic_channel_get_on_new_conn_id_handled(ch);

    if (on_new_conn_id_recv == 0)
        F_SPIN_AGAIN();

    /*
     * although test sends 20 NEW_CONNECTION_ID frames, only one should
     * be handled, because 19 frames just retransmissions.
     */
    if (!TEST_uint64_t_eq(on_new_conn_id_recv, 1))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_SCRIPT(new_connid_retrans, "verify remote peer ignores retransmitted NEW_CONNID frames")
{
    OP_SIMPLE_PAIR_CONN();
    OP_WRITE_B(C, "apple");
    OP_ACCEPT_CONN_WAIT(L, S, 0);
    OP_SET_INCOMING_STREAM_POLICY(C, SSL_INCOMING_STREAM_POLICY_ACCEPT, 42 /* error code */);
    OP_SET_INCOMING_STREAM_POLICY(S, SSL_INCOMING_STREAM_POLICY_ACCEPT, 42 /* error code */);
    OP_READ_EXPECT_B(S, "apple");

    OP_SET_INJECT_PLAIN(S, inject_new_conn_id_plain);
    OP_SET_INJECT_WORD(1, 7);

    OP_WRITE_B(S, "orange");
    OP_READ_EXPECT_B(C, "orange");

    OP_SELECT_SSL(0, C);
    OP_FUNC(check_new_conn_id_count);

    OP_WRITE_B(S, "banana");
}

DEF_FUNC(corrupt_dcid)
{
    static QUIC_CONN_ID corrupt_dcid;

    memcpy(&corrupt_dcid, init_dcid, sizeof(QUIC_CONN_ID));
    corrupt_dcid.id[0] = corrupt_dcid.id[0] ^ 0x55;
    init_dcid = &corrupt_dcid;

    return 1;
}

DEF_SCRIPT(ver_neg_check_dcid, "version negotiation must come with matching dcid")
{
    OP_NEW_SSL_L_LISTEN(L);

    OP_SELECT_SSL(0, L);
    OP_FUNC(script_75_arm_version_neg);

    OP_NEW_SSL_C(C);
    OP_SELECT_SSL(0, C);
    OP_FUNC(get_init_dcid);
    OP_FUNC(corrupt_dcid);
    OP_SET_PEER_ADDR_FROM(C, L);
    OP_CONNECT_WAIT(C);
    OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE);

    OP_ACCEPT_CONN_WAIT_ND(L, S, 0);

    OP_NEW_STREAM(C, Ca, 0);
    OP_WRITE(Ca, "apple", 5);
    OP_ACCEPT_STREAM_WAIT(S, Sa, 0);
    OP_READ_EXPECT(Sa, "apple", 5);
}

/*
 * List of Test Scripts
 * ============================================================================
 */
static SCRIPT_INFO *const scripts[] = {
    USE(simple_stream),
    USE(multi_stream),
    USE(reject_before_default_stream),
    USE(simple_conn),
    USE(simple_thread),
    USE(ssl_poll),
    USE(poll_abort_blocking),
    USE(poll_multi_reactor_cleanup),
    USE(poll_notification_generation),
    USE(check_cwm),
    USE(conn_max_data_after_read),
    USE(max_streams_after_accept),
    USE(port_tick_fallback_scan),
    USE(blocked_write_retried),
    USE(idle_timeout_fires),
    USE(many_conns_partial_teardown),
    USE(check_pc_flood),
    USE(check_ctx_cbks),
    USE(check_thread_assisted_idle),
    USE(check_thread_assisted_transfer),
    USE(check_thread_assisted_udp),
    USE(check_thread_assisted_close_local),
    USE(check_thread_assisted_close_remote),
    USE(check_thread_assisted_stream_reset),
    USE(check_thread_assisted_streams),
    USE(script_5),
    USE(script_6),
    USE(script_7),
    USE(script_8),
    USE(script_9),
    USE(script_10),
    USE(script_11),
    USE(script_12),
    USE(script_13),
    USE(script_14),
    USE(script_15),
    USE(script_16),
    USE(script_17),
    USE(script_18),
    USE(script_19),
    USE(script_20),
    USE(script_21),
    USE(script_22),
    USE(script_23),
    USE(script_24),
    USE(script_25),
    USE(script_26),
    USE(script_27),
    USE(script_28),
    USE(script_29),
    USE(script_30),
    USE(script_31),
    USE(script_32),
    USE(script_33),
    USE(script_34),
    USE(script_35),
    USE(script_36),
    USE(script_37),
    USE(script_38),
    USE(script_39),
    USE(script_40),
    USE(script_41),
    USE(script_42),
    USE(script_43),
    USE(script_44),
    USE(script_45),
    USE(script_46),
    USE(script_47),
    USE(script_48),
    USE(script_49),
    USE(script_50),
    USE(script_51),
    USE(script_52),
    USE(script_53),
    USE(script_54),
    USE(script_55),
    USE(script_56),
    USE(script_57),
    USE(script_58),
    USE(script_59),
    USE(script_60),
    USE(script_61),
    USE(script_62),
    USE(script_63),
    USE(script_64),
    USE(script_65),
    USE(script_66),
    USE(script_67),
    USE(script_68),
    USE(script_69),
    USE(script_70),
    USE(script_71),
    USE(script_72),
    USE(script_73),
    USE(script_74),
    USE(script_75),
    USE(script_76),
    USE(script_77),
    USE(script_78),
    USE(script_79),
    USE(script_80),
    USE(script_81),
    USE(script_82),
    USE(script_83),
    USE(script_84),
    USE(script_85),
    USE(script_86),
    USE(script_87),
    USE(script_88),
    USE(script_89),
    USE(script_90),
    USE(script_91),
    USE(script_92),
    USE(script_93),
    USE(script_94),
    USE(script_95),
    USE(script_96),
    USE(script_97),
    USE(script_98),
    USE(script_99),
    USE(script_100),
    USE(script_101),
    USE(script_102),
    USE(script_103),
    USE(script_104),
    USE(script_105),
    USE(script_106),
    USE(new_connid),
    USE(new_connid_retrans),
    USE(forbidden_frame_types),
    USE(key_update_retained_keys),
    USE(ver_neg_check_dcid),
};
