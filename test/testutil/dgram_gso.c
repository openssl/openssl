/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#include "../testutil.h"
#include "internal/sockets.h"
#include "internal/bio.h"

#if !defined(OPENSSL_NO_DGRAM) && !defined(OPENSSL_NO_SOCK)

#define PROBE_SEG 8

/*
 * Sends two datagrams of PROBE_SEG bytes and one of twice that size over the
 * loopback interface with a single BIO_sendmmsg() call that asks for GSO, and
 * looks at how many messages the call processed and at what arrives.
 */
static int probe_dgram_gso(void)
{
    int status = TEST_DGRAM_GSO_UNUSED;
    int fd[2] = { -1, -1 };
    BIO *bio[2] = { NULL, NULL };
    BIO_ADDR *addr = NULL;
    struct in_addr ina;
    union BIO_sock_info_u info;
    unsigned char tx_buf[4 * PROBE_SEG], rx_buf[4 * PROBE_SEG];
    BIO_MSG tx_msg[3], rx_msg;
    size_t i, num_processed = 0;

    ERR_set_mark();

    ina.s_addr = htonl(0x7f000001UL);
    if ((addr = BIO_ADDR_new()) == NULL)
        goto end;

    for (i = 0; i < 2; ++i) {
        if (!BIO_ADDR_rawmake(addr, AF_INET, &ina, sizeof(ina), 0)
            || (fd[i] = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0)) < 0
            || !BIO_bind(fd[i], addr, 0)
            || (bio[i] = BIO_new_dgram(fd[i], BIO_NOCLOSE)) == NULL)
            goto end;
    }

    /* Find out which port the second socket was given. */
    info.addr = addr;
    if (!BIO_sock_info(fd[1], BIO_SOCK_INFO_ADDRESS, &info))
        goto end;

    for (i = 0; i < sizeof(tx_buf); ++i)
        tx_buf[i] = (unsigned char)(i + 1);

    for (i = 0; i < OSSL_NELEM(tx_msg); ++i) {
        tx_msg[i].data = tx_buf + i * PROBE_SEG;
        tx_msg[i].data_len = i < 2 ? PROBE_SEG : 2 * PROBE_SEG;
        tx_msg[i].peer = addr;
        tx_msg[i].local = NULL;
        tx_msg[i].flags = 0;
    }

    /*
     * The third datagram is larger than the two before it, so it can never be
     * part of the same segmented send. A call that processed exactly the first
     * two messages therefore used GSO; any other send method processes one
     * message or all three.
     */
    if (!BIO_sendmmsg(bio[0], tx_msg, sizeof(BIO_MSG), OSSL_NELEM(tx_msg),
            BIO_SENDMMSG_FLAG_GSO, &num_processed)
        || num_processed != 2)
        goto end;

    /* GSO was used. Did the two datagrams arrive as they were sent? */
    status = TEST_DGRAM_GSO_MISDELIVERS;
    for (i = 0; i < 2; ++i) {
        if (BIO_socket_wait(fd[1], 1, time(NULL) + 2) <= 0)
            goto end;

        rx_msg.data = rx_buf;
        rx_msg.data_len = sizeof(rx_buf);
        rx_msg.peer = NULL;
        rx_msg.local = NULL;
        rx_msg.flags = 0;
        if (!BIO_recvmmsg(bio[1], &rx_msg, sizeof(BIO_MSG), 1, 0, &num_processed)
            || num_processed != 1
            || rx_msg.data_len != PROBE_SEG
            || memcmp(rx_buf, tx_msg[i].data, PROBE_SEG) != 0)
            goto end;
    }

    status = TEST_DGRAM_GSO_WORKS;
end:
    ERR_pop_to_mark();
    for (i = 0; i < 2; ++i) {
        BIO_free(bio[i]);
        if (fd[i] >= 0)
            BIO_closesocket(fd[i]);
    }
    BIO_ADDR_free(addr);
    return status;
}
#endif

static CRYPTO_ONCE gso_status_once = CRYPTO_ONCE_STATIC_INIT;
static int gso_status = TEST_DGRAM_GSO_UNUSED;

static void gso_status_init(void)
{
#if !defined(OPENSSL_NO_DGRAM) && !defined(OPENSSL_NO_SOCK)
    gso_status = probe_dgram_gso();
#endif
}

int test_dgram_gso_status(void)
{
    if (!CRYPTO_THREAD_run_once(&gso_status_once, gso_status_init))
        return TEST_DGRAM_GSO_UNUSED;

    return gso_status;
}

int test_dgram_gso_guard(BIO *bio)
{
    if (test_dgram_gso_status() != TEST_DGRAM_GSO_MISDELIVERS)
        return 1;

#if !defined(OPENSSL_NO_DGRAM) && !defined(OPENSSL_NO_SOCK)
    return BIO_dgram_set_gso(bio, 0) == 1;
#else
    return 1;
#endif
}
