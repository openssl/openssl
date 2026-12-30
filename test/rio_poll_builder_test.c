/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/bio.h>
#include <openssl/ssl.h>
#include "../ssl/rio/poll_builder.h"
#include "internal/quic_reactor.h"
#include "internal/sockets.h"
#include "testutil.h"

static int test_duplicate_fd(void)
{
#if RIO_POLL_METHOD == RIO_POLL_METHOD_POLL
    RIO_POLL_BUILDER rpb;
    struct pollfd *pfds;
    int ret = 0;

    if (!TEST_true(ossl_rio_poll_builder_init(&rpb)))
        return 0;

    if (!TEST_true(ossl_rio_poll_builder_add_fd(&rpb, 0, 1, 0))
        || !TEST_true(ossl_rio_poll_builder_add_fd(&rpb, 0, 0, 1)))
        goto out;

    pfds = rpb.pfd_heap != NULL ? rpb.pfd_heap : rpb.pfds;
    if (!TEST_size_t_eq(rpb.pfd_num, 1)
        || !TEST_int_eq(pfds[0].events, POLLIN | POLLOUT))
        goto out;

    ret = 1;
out:
    ossl_rio_poll_builder_cleanup(&rpb);
    return ret;
#else
    return TEST_skip("poll() backend is not in use");
#endif
}

enum wait_type {
    WAIT_BUILDER_FD, /* poll builder, a descriptor that stays unreadable */
    WAIT_BUILDER_EMPTY, /* poll builder without a descriptor */
    WAIT_SSL_POLL_NO_ITEMS, /* SSL_poll() without items */
    WAIT_QUIC_REACTOR, /* the wait of a blocking QUIC call */
    WAIT_NUM
};

static void wait_tick_cb(QUIC_TICK_RESULT *res, void *arg, uint32_t flags)
{
    res->net_read_desired = 1;
    res->net_write_desired = 0;
    res->notify_other_threads = 0;
    res->tick_deadline = *(OSSL_TIME *)arg;
}

/* False the first time and true the next, so the reactor waits just once */
static int wait_once_pred(void *arg)
{
    int *calls = arg;

    return (*calls)++ > 0;
}

static int wait_in_builder(int fd, OSSL_TIME deadline)
{
    RIO_POLL_BUILDER rpb;
    int ret;

    if (!TEST_true(ossl_rio_poll_builder_init(&rpb)))
        return 0;

    ret = (fd == INVALID_SOCKET
              || TEST_true(ossl_rio_poll_builder_add_fd(&rpb, fd, 1, 0)))
        && TEST_true(ossl_rio_poll_builder_poll(&rpb, deadline));
    ossl_rio_poll_builder_cleanup(&rpb);
    return ret;
}

static int wait_in_reactor(int fd, OSSL_TIME deadline)
{
    QUIC_REACTOR rtor = { 0 };
    BIO_POLL_DESCRIPTOR desc = { 0 };
    int calls = 0, ret;

    if (!TEST_true(ossl_quic_reactor_init(&rtor, wait_tick_cb, &deadline, NULL,
            deadline, 0)))
        return 0;

    desc.type = BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD;
    desc.value.fd = fd;
    ossl_quic_reactor_set_poll_r(&rtor, &desc);
    ret = TEST_int_eq(ossl_quic_reactor_block_until_pred(&rtor, wait_once_pred,
                          &calls, 0),
        1);
    ossl_quic_reactor_cleanup(&rtor);
    return ret;
}

/*
 * A wait that nothing ends early lasts until its deadline, also if that is not
 * a whole number of milliseconds away.
 */
static int test_wait_reaches_deadline(int idx)
{
    /*
     * Just below a whole number of milliseconds: rounded down, the wait is so
     * much too short that the latency of the timer does not make up for it.
     */
    const struct timeval timeout = { 0, 1900 };
    OSSL_TIME deadline;
    size_t result_count;
    int fd = INVALID_SOCKET, i, ok, early = 0, ret = 0;

#if RIO_POLL_METHOD != RIO_POLL_METHOD_POLL
    if (idx == WAIT_BUILDER_FD)
        return TEST_skip("poll() backend is not in use");
#endif

    if ((idx == WAIT_BUILDER_FD || idx == WAIT_QUIC_REACTOR)
        && !TEST_int_ne(fd = BIO_socket(AF_INET, SOCK_DGRAM, 0, 0),
            INVALID_SOCKET))
        return 0;

    for (i = 0; i < 20; i++) {
        deadline = ossl_time_add(ossl_time_now(),
            ossl_time_from_timeval(timeout));

        if (idx == WAIT_SSL_POLL_NO_ITEMS)
            ok = TEST_true(SSL_poll(NULL, 0, sizeof(SSL_POLL_ITEM), &timeout, 0,
                &result_count));
        else if (idx == WAIT_QUIC_REACTOR)
            ok = wait_in_reactor(fd, deadline);
        else
            ok = wait_in_builder(fd, deadline);
        if (!ok)
            goto out;

        if (ossl_time_compare(ossl_time_now(), deadline) < 0)
            early++;
    }

    /*
     * ossl_time_now() is not a monotonic clock: if it is set back during a wait,
     * that wait seems to end early. With a wait that is too short, most do.
     */
    ret = TEST_int_le(early, 1);
out:
    if (fd != INVALID_SOCKET)
        BIO_closesocket(fd);
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(test_duplicate_fd);
    ADD_ALL_TESTS(test_wait_reaches_deadline, WAIT_NUM);
    return 1;
}
