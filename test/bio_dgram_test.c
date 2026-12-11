/*
 * Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <string.h>
#include <time.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include "testutil.h"
#include "internal/sockets.h"
#include "internal/bio.h"
#include "internal/bio_addr.h"

#if defined(OPENSSL_SYS_LINUX)
#include <netinet/udp.h> /* UDP_SEGMENT, for the GSO tests */
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#endif

#if !defined(OPENSSL_NO_DGRAM) && !defined(OPENSSL_NO_SOCK)

#if defined(SO_RCVTIMEO)
static int test_bio_dgram_recv_timeout(void)
{
    int testresult = 0, fd = -1;
    BIO *bio = NULL;
    BIO_ADDR *addr = NULL;
    struct in_addr ina;
    struct timeval timeout = { 0, 100000 };
    union BIO_sock_info_u info;
    char buf;

    ina.s_addr = htonl(INADDR_LOOPBACK);
    if (!TEST_ptr(addr = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(addr, AF_INET, &ina, sizeof(ina), 0))
        || !TEST_int_ge(fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0), 0)
        || !TEST_int_gt(BIO_bind(fd, addr, 0), 0)
        || !TEST_ptr(bio = BIO_new_dgram(fd, BIO_NOCLOSE))
        || !TEST_int_eq(BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_RECV_TIMEOUT,
                            0, &timeout),
            0))
        goto err;

    /* A receive timeout must leave the BIO ready to retry. */
    if (!TEST_int_eq(BIO_read(bio, &buf, sizeof(buf)), -1)
        || !TEST_true(BIO_should_retry(bio))
        || !TEST_true(BIO_should_read(bio))
        || !TEST_int_eq(BIO_dgram_recv_timedout(bio), 1)
        || !TEST_int_eq(BIO_dgram_recv_timedout(bio), 0))
        goto err;

    /* The same socket must still be usable after the timeout. */
    info.addr = addr;
    if (!TEST_int_gt(BIO_sock_info(fd, BIO_SOCK_INFO_ADDRESS, &info), 0)
        || !TEST_int_gt(BIO_dgram_set_peer(bio, addr), 0)
        || !TEST_int_eq(BIO_write(bio, "x", 1), 1)
        || !TEST_int_eq(BIO_read(bio, &buf, sizeof(buf)), 1)
        || !TEST_int_eq(buf, 'x')
        || !TEST_false(BIO_should_retry(bio)))
        goto err;

    testresult = 1;
err:
    BIO_free(bio);
    BIO_ADDR_free(addr);
    if (fd >= 0)
        BIO_closesocket(fd);
    return testresult;
}
#endif

static int compare_addr(const BIO_ADDR *a, const BIO_ADDR *b)
{
    struct in_addr xa, xb;
#if OPENSSL_USE_IPV6
    struct in6_addr xa6, xb6;
#endif
    void *pa, *pb;
    size_t slen, tmplen;

    if (BIO_ADDR_family(a) != BIO_ADDR_family(b))
        return 0;

    if (BIO_ADDR_family(a) == AF_INET) {
        pa = &xa;
        pb = &xb;
        slen = sizeof(xa);
    }
#if OPENSSL_USE_IPV6
    else if (BIO_ADDR_family(a) == AF_INET6) {
        pa = &xa6;
        pb = &xb6;
        slen = sizeof(xa6);
    }
#endif
    else {
        return 0;
    }

    tmplen = slen;
    if (!TEST_int_eq(BIO_ADDR_rawaddress(a, pa, &tmplen), 1))
        return 0;

    tmplen = slen;
    if (!TEST_int_eq(BIO_ADDR_rawaddress(b, pb, &tmplen), 1))
        return 0;

    if (!TEST_mem_eq(pa, slen, pb, slen))
        return 0;

    if (!TEST_int_eq(BIO_ADDR_rawport(a), BIO_ADDR_rawport(b)))
        return 0;

    return 1;
}

static int do_sendmmsg(BIO *b, BIO_MSG *msg,
    size_t num_msg, uint64_t flags,
    size_t *num_processed)
{
    size_t done;

    for (done = 0; done < num_msg;) {
        if (!BIO_sendmmsg(b, msg + done, sizeof(BIO_MSG),
                num_msg - done, flags, num_processed))
            return 0;

        done += *num_processed;
    }

    *num_processed = done;
    return 1;
}

static int do_recvmmsg(BIO *b, BIO_MSG *msg,
    size_t num_msg, uint64_t flags,
    size_t *num_processed)
{
    size_t done;

    for (done = 0; done < num_msg;) {
        if (!BIO_recvmmsg(b, msg + done, sizeof(BIO_MSG),
                num_msg - done, flags, num_processed))
            return 0;

        done += *num_processed;
    }

    *num_processed = done;
    return 1;
}

static int test_bio_dgram_impl(int af, int use_local)
{
    int testresult = 0;
    BIO *b1 = NULL, *b2 = NULL;
    int fd1 = -1, fd2 = -1;
    BIO_ADDR *addr1 = NULL, *addr2 = NULL, *addr3 = NULL, *addr4 = NULL,
             *addr5 = NULL, *addr6 = NULL;
    struct in_addr ina;
#if OPENSSL_USE_IPV6
    struct in6_addr ina6;
#endif
    void *pina;
    size_t inal, i;
    union BIO_sock_info_u info1 = { 0 }, info2 = { 0 };
    char rx_buf[128], rx_buf2[128];
    BIO_MSG tx_msg[128], rx_msg[128];
    char tx_buf[128];
    size_t num_processed = 0;

    if (af == AF_INET) {
        TEST_info("# Testing with AF_INET, local=%d\n", use_local);
        pina = &ina;
        inal = sizeof(ina);
    }
#if OPENSSL_USE_IPV6
    else if (af == AF_INET6) {
        TEST_info("# Testing with AF_INET6, local=%d\n", use_local);
        pina = &ina6;
        inal = sizeof(ina6);
    }
#endif
    else {
        goto err;
    }

    memset(pina, 0, inal);
    ina.s_addr = htonl(0x7f000001UL);
#if OPENSSL_USE_IPV6
    ina6.s6_addr[15] = 1;
#endif

    addr1 = BIO_ADDR_new();
    if (!TEST_ptr(addr1))
        goto err;

    addr2 = BIO_ADDR_new();
    if (!TEST_ptr(addr2))
        goto err;

    addr3 = BIO_ADDR_new();
    if (!TEST_ptr(addr3))
        goto err;

    addr4 = BIO_ADDR_new();
    if (!TEST_ptr(addr4))
        goto err;

    addr5 = BIO_ADDR_new();
    if (!TEST_ptr(addr5))
        goto err;

    addr6 = BIO_ADDR_new();
    if (!TEST_ptr(addr6))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_rawmake(addr1, af, pina, inal, 0), 1))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_rawmake(addr2, af, pina, inal, 0), 1))
        goto err;

    fd1 = BIO_socket(af, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(fd1, 0))
        goto err;

    fd2 = BIO_socket(af, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(fd2, 0))
        goto err;

    if (BIO_bind(fd1, addr1, 0) <= 0
        || BIO_bind(fd2, addr2, 0) <= 0) {
        testresult = TEST_skip("BIO_bind() failed - assuming it's an unavailable address family");
        goto err;
    }

    info1.addr = addr1;
    if (!TEST_int_gt(BIO_sock_info(fd1, BIO_SOCK_INFO_ADDRESS, &info1), 0))
        goto err;

    info2.addr = addr2;
    if (!TEST_int_gt(BIO_sock_info(fd2, BIO_SOCK_INFO_ADDRESS, &info2), 0))
        goto err;

    if (!TEST_int_gt(BIO_ADDR_rawport(addr1), 0))
        goto err;

    if (!TEST_int_gt(BIO_ADDR_rawport(addr2), 0))
        goto err;

    b1 = BIO_new_dgram(fd1, 0);
    if (!TEST_ptr(b1))
        goto err;

    b2 = BIO_new_dgram(fd2, 0);
    if (!TEST_ptr(b2))
        goto err;

    if (!TEST_int_gt(BIO_dgram_set_peer(b1, addr2), 0))
        goto err;

    if (!TEST_int_gt(BIO_write(b1, "hello", 5), 0))
        goto err;

    /* Receiving automatically sets peer as source addr */
    if (!TEST_int_eq(BIO_read(b2, rx_buf, sizeof(rx_buf)), 5))
        goto err;

    if (!TEST_mem_eq(rx_buf, 5, "hello", 5))
        goto err;

    if (!TEST_int_gt(BIO_dgram_get_peer(b2, addr3), 0))
        goto err;

    if (!TEST_int_eq(compare_addr(addr3, addr1), 1))
        goto err;

    /* Clear peer */
    if (!TEST_int_gt(BIO_ADDR_rawmake(addr3, af, pina, inal, 0), 0))
        goto err;

    if (!TEST_int_gt(BIO_dgram_set_peer(b1, addr3), 0))
        goto err;

    if (!TEST_int_gt(BIO_dgram_set_peer(b2, addr3), 0))
        goto err;

    /* Now test using sendmmsg/recvmmsg with no peer set */
    tx_msg[0].data = "apple";
    tx_msg[0].data_len = 5;
    tx_msg[0].peer = NULL;
    tx_msg[0].local = NULL;
    tx_msg[0].flags = 0;

    tx_msg[1].data = "orange";
    tx_msg[1].data_len = 6;
    tx_msg[1].peer = NULL;
    tx_msg[1].local = NULL;
    tx_msg[1].flags = 0;

    /* First effort should fail due to missing destination address */
    if (!TEST_false(do_sendmmsg(b1, tx_msg, 2, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 0))
        goto err;

    /*
     * Second effort should fail due to local being requested
     * when not enabled
     */
    tx_msg[0].peer = addr2;
    tx_msg[0].local = addr1;
    tx_msg[1].peer = addr2;
    tx_msg[1].local = addr1;
    if (!TEST_false(do_sendmmsg(b1, tx_msg, 2, 0, &num_processed)
            || !TEST_size_t_eq(num_processed, 0)))
        goto err;

    /* Enable local if we are using it */
    if (BIO_dgram_get_local_addr_cap(b1) > 0 && use_local) {
        if (!TEST_int_eq(BIO_dgram_set_local_addr_enable(b1, 1), 1))
            goto err;
    } else {
        tx_msg[0].local = NULL;
        tx_msg[1].local = NULL;
        use_local = 0;
    }

    /* Third effort should succeed */
    if (!TEST_true(do_sendmmsg(b1, tx_msg, 2, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 2))
        goto err;

    /* Now try receiving */
    rx_msg[0].data = rx_buf;
    rx_msg[0].data_len = sizeof(rx_buf);
    rx_msg[0].peer = addr3;
    rx_msg[0].local = addr4;
    rx_msg[0].flags = (1UL << 31); /* undefined flag, should be erased */
    memset(rx_buf, 0, sizeof(rx_buf));

    rx_msg[1].data = rx_buf2;
    rx_msg[1].data_len = sizeof(rx_buf2);
    rx_msg[1].peer = addr5;
    rx_msg[1].local = addr6;
    rx_msg[1].flags = (1UL << 31); /* undefined flag, should be erased */
    memset(rx_buf2, 0, sizeof(rx_buf2));

    /*
     * Should fail at first due to local being requested when not
     * enabled
     */
    if (!TEST_false(do_recvmmsg(b2, rx_msg, 2, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 0))
        goto err;

    /* Fields have not been modified */
    if (!TEST_int_eq((int)rx_msg[0].data_len, sizeof(rx_buf)))
        goto err;

    if (!TEST_int_eq((int)rx_msg[1].data_len, sizeof(rx_buf2)))
        goto err;

    if (!TEST_ulong_eq((unsigned long)rx_msg[0].flags, 1UL << 31))
        goto err;

    if (!TEST_ulong_eq((unsigned long)rx_msg[1].flags, 1UL << 31))
        goto err;

    /* Enable local if we are using it */
    if (BIO_dgram_get_local_addr_cap(b2) > 0 && use_local) {
        if (!TEST_int_eq(BIO_dgram_set_local_addr_enable(b2, 1), 1))
            goto err;
    } else {
        rx_msg[0].local = NULL;
        rx_msg[1].local = NULL;
        use_local = 0;
    }

    /* Do the receive. */
    if (!TEST_true(do_recvmmsg(b2, rx_msg, 2, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 2))
        goto err;

    /* data_len should have been updated correctly */
    if (!TEST_int_eq((int)rx_msg[0].data_len, 5))
        goto err;

    if (!TEST_int_eq((int)rx_msg[1].data_len, 6))
        goto err;

    /* flags should have been zeroed */
    if (!TEST_int_eq((int)rx_msg[0].flags, 0))
        goto err;

    if (!TEST_int_eq((int)rx_msg[1].flags, 0))
        goto err;

    /* peer address should match expected */
    if (!TEST_int_eq(compare_addr(addr3, addr1), 1))
        goto err;

    if (!TEST_int_eq(compare_addr(addr5, addr1), 1))
        goto err;

    /*
     * Do not test local address yet as some platforms do not reliably return
     * local addresses for messages queued for RX before local address support
     * was enabled. Instead, send some new messages and test they're received
     * with the correct local addresses.
     */
    if (!TEST_true(do_sendmmsg(b1, tx_msg, 2, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 2))
        goto err;

    /* Receive the messages. */
    rx_msg[0].data_len = sizeof(rx_buf);
    rx_msg[1].data_len = sizeof(rx_buf2);

    if (!TEST_true(do_recvmmsg(b2, rx_msg, 2, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 2))
        goto err;

    if (rx_msg[0].local != NULL) {
        /* If we are using local, it should match expected */
        if (!TEST_int_eq(compare_addr(addr4, addr2), 1))
            goto err;

        if (!TEST_int_eq(compare_addr(addr6, addr2), 1))
            goto err;
    }

    /*
     * Try sending more than can be handled in one sendmmsg call (when using the
     * sendmmsg implementation)
     */
    for (i = 0; i < OSSL_NELEM(tx_msg); ++i) {
        tx_buf[i] = (char)i;
        tx_msg[i].data = tx_buf + i;
        tx_msg[i].data_len = 1;
        tx_msg[i].peer = addr2;
        tx_msg[i].local = use_local ? addr1 : NULL;
        tx_msg[i].flags = 0;
    }
    if (!TEST_true(do_sendmmsg(b1, tx_msg, OSSL_NELEM(tx_msg), 0, &num_processed))
        || !TEST_size_t_eq(num_processed, OSSL_NELEM(tx_msg)))
        goto err;

    /*
     * Try receiving more than can be handled in one recvmmsg call (when using
     * the recvmmsg implementation)
     */
    for (i = 0; i < OSSL_NELEM(rx_msg); ++i) {
        rx_buf[i] = '\0';
        rx_msg[i].data = rx_buf + i;
        rx_msg[i].data_len = 1;
        rx_msg[i].peer = NULL;
        rx_msg[i].local = NULL;
        rx_msg[i].flags = 0;
    }
    if (!TEST_true(do_recvmmsg(b2, rx_msg, OSSL_NELEM(rx_msg), 0, &num_processed))
        || !TEST_size_t_eq(num_processed, OSSL_NELEM(rx_msg)))
        goto err;

    if (!TEST_mem_eq(tx_buf, OSSL_NELEM(tx_msg), rx_buf, OSSL_NELEM(tx_msg)))
        goto err;

    testresult = 1;
err:
    BIO_free(b1);
    BIO_free(b2);
    if (fd1 >= 0)
        BIO_closesocket(fd1);
    if (fd2 >= 0)
        BIO_closesocket(fd2);
    BIO_ADDR_free(addr1);
    BIO_ADDR_free(addr2);
    BIO_ADDR_free(addr3);
    BIO_ADDR_free(addr4);
    BIO_ADDR_free(addr5);
    BIO_ADDR_free(addr6);
    return testresult;
}

struct bio_dgram_case {
    int af, local;
};

static const struct bio_dgram_case bio_dgram_cases[] = {
    /* Test without local */
    { AF_INET, 0 },
#if OPENSSL_USE_IPV6
    { AF_INET6, 0 },
#endif
    /* Test with local */
    { AF_INET, 1 },
#if OPENSSL_USE_IPV6
    { AF_INET6, 1 }
#endif
};

static int test_bio_dgram(int idx)
{
    return test_bio_dgram_impl(bio_dgram_cases[idx].af,
        bio_dgram_cases[idx].local);
}

#if !defined(OPENSSL_NO_CHACHA)
static int random_data(const uint32_t *key, uint8_t *data, size_t data_len, size_t offset)
{
    int ret = 0, outl;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    static const uint8_t zeroes[2048];
    uint32_t counter[4] = { 0 };

    counter[0] = (uint32_t)offset;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        goto err;

    cipher = EVP_CIPHER_fetch(NULL, "ChaCha20", NULL);
    if (cipher == NULL)
        goto err;

    if (EVP_EncryptInit_ex2(ctx, cipher, (const uint8_t *)key, (uint8_t *)counter, NULL) == 0)
        goto err;

    while (data_len > 0) {
        outl = data_len > sizeof(zeroes) ? (int)sizeof(zeroes) : (int)data_len;
        if (EVP_EncryptUpdate(ctx, data, &outl, zeroes, outl) != 1)
            goto err;

        data += outl;
        data_len -= outl;
    }

    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

static int test_bio_dgram_pair(int idx)
{
    int testresult = 0, blen, mtu1, mtu2, r;
    BIO *bio1 = NULL, *bio2 = NULL;
    uint8_t scratch[2048 + 4], scratch2[2048];
    uint32_t key[8];
    size_t i, num_dgram, num_processed = 0;
    BIO_MSG msgs[2], rmsgs[2];
    BIO_ADDR *addr1 = NULL, *addr2 = NULL, *addr3 = NULL, *addr4 = NULL;
    struct in_addr in_local;
    size_t total = 0;
    const uint32_t ref_caps = BIO_DGRAM_CAP_HANDLES_SRC_ADDR
        | BIO_DGRAM_CAP_HANDLES_DST_ADDR
        | BIO_DGRAM_CAP_PROVIDES_SRC_ADDR
        | BIO_DGRAM_CAP_PROVIDES_DST_ADDR;

    memset(msgs, 0, sizeof(msgs));
    memset(rmsgs, 0, sizeof(rmsgs));

    in_local.s_addr = ntohl(0x7f000001);

    for (i = 0; i < OSSL_NELEM(key); ++i)
        key[i] = test_random();

    if (idx == 0) {
        if (!TEST_int_eq(BIO_new_bio_dgram_pair(&bio1, 0, &bio2, 0), 1))
            goto err;
    } else {
        if (!TEST_ptr(bio1 = bio2 = BIO_new(BIO_s_dgram_mem())))
            goto err;
    }

    mtu1 = BIO_dgram_get_mtu(bio1);
    if (!TEST_int_ge(mtu1, 1280))
        goto err;

    if (idx == 1) {
        size_t bufsz;

        /*
         * Assume the header contains 2 BIO_ADDR structures and a length. We
         * set a buffer big enough for 9 full sized datagrams.
         */
        bufsz = 9 * (mtu1 + (sizeof(BIO_ADDR) * 2) + sizeof(size_t));
        if (!TEST_true(BIO_set_write_buf_size(bio1, (long)bufsz)))
            goto err;
    }

    mtu2 = BIO_dgram_get_mtu(bio2);
    if (!TEST_int_ge(mtu2, 1280))
        goto err;

    if (!TEST_int_eq(mtu1, mtu2))
        goto err;

    if (!TEST_int_le(mtu1, sizeof(scratch) - 4))
        goto err;

    for (i = 0; total < 1 * 1024 * 1024; ++i) {
        if (!TEST_int_eq(random_data(key, scratch, sizeof(scratch), i), 1))
            goto err;

        blen = ((*(uint32_t *)scratch) % mtu1) + 1;
        r = BIO_write(bio1, scratch + 4, blen);
        if (r == -1)
            break;

        if (!TEST_int_eq(r, blen))
            goto err;

        total += blen;
    }

    if (idx <= 1 && !TEST_size_t_lt(total, 1 * 1024 * 1024))
        goto err;

    if (idx == 2 && !TEST_size_t_ge(total, 1 * 1024 * 1024))
        goto err;

    /*
     * The number of datagrams we can fit depends on the size of the default
     * write buffer size, the size of the datagram header and the size of the
     * payload data we send in each datagram. The max payload data is based on
     * the mtu. The default write buffer size is 9 * (sizeof(header) + mtu) so
     * we expect at least 9 maximally sized datagrams to fit in the buffer.
     */
    if (!TEST_size_t_ge(i, 9))
        goto err;

    /* Check we read back the same data */
    num_dgram = i;
    for (i = 0; i < num_dgram; ++i) {
        if (!TEST_int_eq(random_data(key, scratch, sizeof(scratch), i), 1))
            goto err;

        blen = ((*(uint32_t *)scratch) % mtu1) + 1;
        r = BIO_read(bio2, scratch2, sizeof(scratch2));
        if (!TEST_int_eq(r, blen))
            goto err;

        if (!TEST_mem_eq(scratch + 4, blen, scratch2, blen))
            goto err;
    }

    /* Should now be out of data */
    if (!TEST_int_eq(BIO_read(bio2, scratch2, sizeof(scratch2)), -1))
        goto err;

    /* sendmmsg/recvmmsg */
    if (!TEST_int_eq(random_data(key, scratch, sizeof(scratch), 0), 1))
        goto err;

    msgs[0].data = scratch;
    msgs[0].data_len = 19;
    msgs[1].data = scratch + 19;
    msgs[1].data_len = 46;

    if (!TEST_true(BIO_sendmmsg(bio1, msgs, sizeof(BIO_MSG), OSSL_NELEM(msgs), 0,
            &num_processed))
        || !TEST_size_t_eq(num_processed, 2))
        goto err;

    rmsgs[0].data = scratch2;
    rmsgs[0].data_len = 64;
    rmsgs[1].data = scratch2 + 64;
    rmsgs[1].data_len = 64;
    if (!TEST_true(BIO_recvmmsg(bio2, rmsgs, sizeof(BIO_MSG), OSSL_NELEM(rmsgs), 0,
            &num_processed))
        || !TEST_size_t_eq(num_processed, 2))
        goto err;

    if (!TEST_mem_eq(rmsgs[0].data, rmsgs[0].data_len, scratch, 19))
        goto err;

    if (!TEST_mem_eq(rmsgs[1].data, rmsgs[1].data_len, scratch + 19, 46))
        goto err;

    /* sendmmsg/recvmmsg with peer */
    addr1 = BIO_ADDR_new();
    if (!TEST_ptr(addr1))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_rawmake(addr1, AF_INET, &in_local,
                         sizeof(in_local), 1234),
            1))
        goto err;

    addr2 = BIO_ADDR_new();
    if (!TEST_ptr(addr2))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_rawmake(addr2, AF_INET, &in_local,
                         sizeof(in_local), 2345),
            1))
        goto err;

    addr3 = BIO_ADDR_new();
    if (!TEST_ptr(addr3))
        goto err;

    addr4 = BIO_ADDR_new();
    if (!TEST_ptr(addr4))
        goto err;

    msgs[0].peer = addr1;

    /* fails due to lack of caps on peer */
    if (!TEST_false(BIO_sendmmsg(bio1, msgs, sizeof(BIO_MSG),
            OSSL_NELEM(msgs), 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 0))
        goto err;

    if (!TEST_int_eq(BIO_dgram_set_caps(bio2, ref_caps), 1))
        goto err;

    if (!TEST_int_eq(BIO_dgram_get_caps(bio2), ref_caps))
        goto err;

    if (!TEST_int_eq(BIO_dgram_get_effective_caps(bio1), ref_caps))
        goto err;

    if (idx == 0 && !TEST_int_eq(BIO_dgram_get_effective_caps(bio2), 0))
        goto err;

    if (!TEST_int_eq(BIO_dgram_set_caps(bio1, ref_caps), 1))
        goto err;

    /* succeeds with cap now available */
    if (!TEST_true(BIO_sendmmsg(bio1, msgs, sizeof(BIO_MSG), 1, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 1))
        goto err;

    /* enable local addr support */
    if (!TEST_int_eq(BIO_dgram_set_local_addr_enable(bio2, 1), 1))
        goto err;

    rmsgs[0].data = scratch2;
    rmsgs[0].data_len = 64;
    rmsgs[0].peer = addr3;
    rmsgs[0].local = addr4;
    if (!TEST_true(BIO_recvmmsg(bio2, rmsgs, sizeof(BIO_MSG), OSSL_NELEM(rmsgs), 0,
            &num_processed))
        || !TEST_size_t_eq(num_processed, 1))
        goto err;

    if (!TEST_mem_eq(rmsgs[0].data, rmsgs[0].data_len, msgs[0].data, 19))
        goto err;

    /* We didn't set the source address so this should be zero */
    if (!TEST_int_eq(BIO_ADDR_family(addr3), 0))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_family(addr4), AF_INET))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_rawport(addr4), 1234))
        goto err;

    /* test source address */
    msgs[0].local = addr2;

    if (!TEST_int_eq(BIO_dgram_set_local_addr_enable(bio1, 1), 1))
        goto err;

    if (!TEST_true(BIO_sendmmsg(bio1, msgs, sizeof(BIO_MSG), 1, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 1))
        goto err;

    rmsgs[0].data = scratch2;
    rmsgs[0].data_len = 64;
    if (!TEST_true(BIO_recvmmsg(bio2, rmsgs, sizeof(BIO_MSG), OSSL_NELEM(rmsgs), 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 1))
        goto err;

    if (!TEST_mem_eq(rmsgs[0].data, rmsgs[0].data_len,
            msgs[0].data, msgs[0].data_len))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_family(addr3), AF_INET))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_rawport(addr3), 2345))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_family(addr4), AF_INET))
        goto err;

    if (!TEST_int_eq(BIO_ADDR_rawport(addr4), 1234))
        goto err;

    /* test truncation, pending */
    r = BIO_write(bio1, scratch, 64);
    if (!TEST_int_eq(r, 64))
        goto err;

    memset(scratch2, 0, 64);
    if (!TEST_int_eq(BIO_dgram_set_no_trunc(bio2, 1), 1))
        goto err;

    if (!TEST_int_eq(BIO_read(bio2, scratch2, 32), -1))
        goto err;

    if (!TEST_int_eq(BIO_pending(bio2), 64))
        goto err;

    if (!TEST_int_eq(BIO_dgram_set_no_trunc(bio2, 0), 1))
        goto err;

    if (!TEST_int_eq(BIO_read(bio2, scratch2, 32), 32))
        goto err;

    if (!TEST_mem_eq(scratch, 32, scratch2, 32))
        goto err;

    testresult = 1;
err:
    if (idx == 0)
        BIO_free(bio1);
    BIO_free(bio2);
    BIO_ADDR_free(addr1);
    BIO_ADDR_free(addr2);
    BIO_ADDR_free(addr3);
    BIO_ADDR_free(addr4);
    return testresult;
}
#endif /* !defined(OPENSSL_NO_CHACHA) */

/* Checks that a half without a usable peer fails cleanly. */
static int check_detached(BIO *bio, int reason)
{
    char buf[16];
    BIO_MSG msg;
    size_t num_processed = 1;

    memset(&msg, 0, sizeof(msg));
    msg.data = buf;
    msg.data_len = sizeof(buf);

    if (!TEST_int_eq(BIO_eof(bio), 1)
        || !TEST_int_eq(BIO_pending(bio), 0))
        return 0;

    /* Ctrls reaching for peer data must not touch the freed half. */
    if (!TEST_uint_eq(BIO_dgram_get_effective_caps(bio), 0)
        || !TEST_int_eq(BIO_dgram_get_local_addr_cap(bio), 0)
        || !TEST_true(BIO_dgram_set_mtu(bio, 1506))
        || !TEST_uint_eq(BIO_dgram_get_mtu(bio), 1506))
        return 0;

    ERR_clear_error();
    if (!TEST_int_lt(BIO_read(bio, buf, sizeof(buf)), 0)
        || !TEST_false(BIO_should_retry(bio))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()), reason))
        return 0;

    ERR_clear_error();
    if (!TEST_int_lt(BIO_write(bio, "x", 1), 0)
        || !TEST_false(BIO_should_retry(bio))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()), reason))
        return 0;

    ERR_clear_error();
    if (!TEST_false(BIO_recvmmsg(bio, &msg, sizeof(msg), 1, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()), reason))
        return 0;

    num_processed = 1;
    ERR_clear_error();
    if (!TEST_false(BIO_sendmmsg(bio, &msg, sizeof(msg), 1, 0, &num_processed))
        || !TEST_size_t_eq(num_processed, 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()), reason))
        return 0;

    ERR_clear_error();
    return 1;
}

static int test_bio_dgram_pair_free_half(void)
{
    int testresult = 0;
    BIO *bio1 = NULL, *bio2 = NULL, *bio3 = NULL;
    char buf[16];

    if (!TEST_true(BIO_new_bio_dgram_pair(&bio1, 0, &bio2, 0))
        || !TEST_int_eq(BIO_write(bio1, "hello", 5), 5)
        || !TEST_int_eq(BIO_write(bio2, "world", 5), 5))
        goto err;

    /* Freeing one half must leave the other detached but usable. */
    BIO_free(bio1);
    bio1 = NULL;
    if (!check_detached(bio2, BIO_R_BROKEN_PIPE))
        goto err;

    /* Which includes pairing it with a new peer. */
    if (!TEST_ptr(bio3 = BIO_new(BIO_s_dgram_pair()))
        || !TEST_true(BIO_destroy_bio_pair(bio2))
        || !TEST_true(BIO_make_bio_pair(bio2, bio3))
        || !TEST_int_eq(BIO_eof(bio2), 0)
        || !TEST_int_eq(BIO_write(bio2, "again", 5), 5)
        || !TEST_int_eq(BIO_read(bio3, buf, sizeof(buf)), 5)
        || !TEST_mem_eq(buf, 5, "again", 5))
        goto err;

    /* Destroying the pair on the survivor must cope with a freed peer. */
    BIO_free(bio3);
    bio3 = NULL;
    if (!TEST_true(BIO_destroy_bio_pair(bio2))
        || !check_detached(bio2, BIO_R_UNINITIALIZED))
        goto err;

    testresult = 1;
err:
    BIO_free(bio1);
    BIO_free(bio2);
    BIO_free(bio3);
    return testresult;
}

static int test_bio_dgram_pair_destroy(int idx)
{
    int testresult = 0;
    BIO *bio1 = NULL, *bio2 = NULL;
    BIO_ADDR *addr;
    char buf[16];

    if (!TEST_true(BIO_new_bio_dgram_pair(&bio1, 0, &bio2, 0))
        || !TEST_ptr(addr = BIO_ADDR_new())
        || !TEST_true(BIO_dgram_set0_local_addr(bio1, addr)))
        goto err;

    if (!TEST_int_eq(BIO_write(bio1, "hello", 5), 5)
        || !TEST_int_eq(BIO_read(bio2, buf, sizeof(buf)), 5)
        || !TEST_int_eq(BIO_write(bio2, "world", 5), 5)
        || !TEST_int_eq(BIO_read(bio1, buf, sizeof(buf)), 5))
        goto err;

    /* Destroying the pair on either half must detach both cleanly. */
    if (!TEST_true(BIO_destroy_bio_pair(idx == 0 ? bio1 : bio2))
        || !check_detached(bio1, idx == 0 ? BIO_R_UNINITIALIZED : BIO_R_BROKEN_PIPE)
        || !check_detached(bio2, idx == 0 ? BIO_R_BROKEN_PIPE : BIO_R_UNINITIALIZED)
        || !TEST_true(BIO_destroy_bio_pair(bio1))
        || !TEST_true(BIO_destroy_bio_pair(bio2)))
        goto err;

    /* Both halves are free to be paired again. */
    if (!TEST_true(BIO_make_bio_pair(bio1, bio2))
        || !TEST_int_eq(BIO_write(bio1, "again", 5), 5)
        || !TEST_int_eq(BIO_read(bio2, buf, sizeof(buf)), 5)
        || !TEST_mem_eq(buf, 5, "again", 5))
        goto err;

    testresult = 1;
err:
    BIO_free(bio1);
    BIO_free(bio2);
    return testresult;
}

#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
#include "threadstest.h"

static BIO *reader_bio;
static int reader_reason, reader_eof, reader_write;

/* Keeps receiving on its half until the peer is freed underneath it. */
static void free_race_reader(void)
{
    char buf[16];
    BIO_MSG msg;
    size_t num_processed;
    int r;

    memset(&msg, 0, sizeof(msg));
    msg.data = buf;
    msg.data_len = sizeof(buf);

    for (;;) {
        if (BIO_recvmmsg(reader_bio, &msg, sizeof(msg), 1, 0, &num_processed))
            continue;
        /* Writes look at the peer too, so keep them in the mix. */
        ERR_clear_error();
        r = BIO_write(reader_bio, "x", 1);
        if (r < 0 && !BIO_should_retry(reader_bio))
            break;
        ERR_clear_error();
        r = BIO_read(reader_bio, buf, sizeof(buf));
        if (r < 0 && !BIO_should_retry(reader_bio))
            break;
    }

    reader_reason = ERR_GET_REASON(ERR_peek_error());
    reader_eof = BIO_eof(reader_bio);
    reader_write = BIO_write(reader_bio, "x", 1);
    ERR_clear_error();
}

static int test_bio_dgram_pair_free_race(void)
{
    int testresult = 0, written = 0, r;
    BIO *bio1 = NULL, *bio2 = NULL;
    thread_t thread;

    if (!TEST_true(BIO_new_bio_dgram_pair(&bio1, 0, &bio2, 0)))
        goto err;

    reader_bio = bio2;
    if (!TEST_true(run_thread(&thread, free_race_reader)))
        goto err;

    /* Keep the reader busy, then pull its peer out from under it. */
    while (written < 1000) {
        r = BIO_write(bio1, "ping", 4);
        if (r == 4)
            written++;
        else if (!BIO_should_retry(bio1))
            break;
    }
    BIO_free(bio1);
    bio1 = NULL;

    if (!TEST_true(wait_for_thread(thread))
        || !TEST_int_eq(written, 1000)
        || !TEST_int_eq(reader_reason, BIO_R_BROKEN_PIPE)
        || !TEST_int_eq(reader_eof, 1)
        || !TEST_int_lt(reader_write, 0))
        goto err;

    testresult = 1;
err:
    BIO_free(bio1);
    BIO_free(bio2);
    return testresult;
}
#endif

static int test_bio_dgram_mfail(void)
{
    BIO *bio;

    MFAIL_start();
    bio = BIO_new(BIO_s_dgram_mem());
    MFAIL_end();

    if (bio == NULL)
        return 0;

    BIO_free(bio);
    return 1;
}

/*
 * UDP GSO (generic segmentation offload)
 * ======================================
 *
 * When BIO_sendmmsg() is called with the internal flag BIO_SENDMMSG_FLAG_GSO
 * on a socket that supports GSO, the datagram BIO hands the leading run of
 * messages that fit into one segmented send to the kernel in a single
 * sendmsg() and reports just that run as processed, leaving the messages after
 * it for the next call. So the number of messages each call processes shows
 * where the BIO ended a run, and what the peers receive shows whether the
 * kernel turned the run back into the datagrams that were sent.
 *
 * None of this can be checked where GSO is not used, or where it is used but
 * delivers the wrong datagrams (see test_dgram_gso_status() in testutil.h), so
 * these tests are skipped there.
 */
static const char *gso_skip_reason(void)
{
    switch (test_dgram_gso_status()) {
    case TEST_DGRAM_GSO_WORKS:
        return NULL;
    case TEST_DGRAM_GSO_MISDELIVERS:
        return "UDP GSO delivers the wrong datagrams here";
    default:
        return "UDP GSO is not used here";
    }
}

/*
 * Creates a UDP socket bound to a port of its own on the loopback address and
 * stores the address it got in |addr|. Returns -1 if the address family does
 * not seem to be available.
 */
static int gso_loopback_socket(int af, int *fd, BIO_ADDR *addr)
{
    struct in_addr ina;
#if OPENSSL_USE_IPV6
    struct in6_addr ina6;
#endif
    void *pina = &ina;
    size_t inal = sizeof(ina);
    union BIO_sock_info_u info;

    ina.s_addr = htonl(0x7f000001UL);
#if OPENSSL_USE_IPV6
    if (af == AF_INET6) {
        memset(&ina6, 0, sizeof(ina6));
        ina6.s6_addr[15] = 1;
        pina = &ina6;
        inal = sizeof(ina6);
    }
#endif

    if (!TEST_int_eq(BIO_ADDR_rawmake(addr, af, pina, inal, 0), 1))
        return 0;

    if ((*fd = BIO_socket(af, SOCK_DGRAM, IPPROTO_UDP, 0)) < 0
        || BIO_bind(*fd, addr, 0) <= 0)
        return -1;

    info.addr = addr;
    if (!TEST_int_gt(BIO_sock_info(*fd, BIO_SOCK_INFO_ADDRESS, &info), 0)
        || !TEST_int_gt(BIO_ADDR_rawport(addr), 0))
        return 0;

    return 1;
}

/*
 * Receives the next datagram from a non-blocking socket, giving it a while to
 * arrive, and checks that it is the one expected. |buf| must be larger than
 * |data_len|, so that a datagram which is too long is seen to be.
 */
static int gso_expect_dgram(BIO *b, int fd, const unsigned char *data,
    size_t data_len, unsigned char *buf, size_t buf_len)
{
    BIO_MSG m;
    size_t num_processed = 0;

    if (!TEST_int_gt(BIO_socket_wait(fd, 1, time(NULL) + 5), 0))
        return 0;

    m.data = buf;
    m.data_len = buf_len;
    m.peer = NULL;
    m.local = NULL;
    m.flags = 0;
    return TEST_true(BIO_recvmmsg(b, &m, sizeof(m), 1, 0, &num_processed))
        && TEST_size_t_eq(num_processed, 1)
        && TEST_mem_eq(m.data, m.data_len, data, data_len);
}

/* Checks that no datagram is waiting on a non-blocking socket. */
static int gso_expect_nothing(BIO *b, unsigned char *buf, size_t buf_len)
{
    BIO_MSG m;
    size_t num_processed = 0;
    int ok;

    m.data = buf;
    m.data_len = buf_len;
    m.peer = NULL;
    m.local = NULL;
    m.flags = 0;
    ERR_set_mark();
    ok = BIO_recvmmsg(b, &m, sizeof(m), 1, 0, &num_processed);
    ERR_pop_to_mark();
    return TEST_false(ok);
}

#define GSO_SEG 64 /* The usual datagram size here */
#define GSO_MAX_MSG 70 /* The most messages in one case */
#define GSO_MAX_GROUPS 3
#define GSO_MAX_CALLS 2
#define GSO_RX_BUF_LEN 65536 /* More than any UDP datagram holds */

#define GSO_TO_B (1 << 0) /* Send to the second receiver, not the first */
#define GSO_LOCAL (1 << 1) /* Name the local address to send from */
#define GSO_COPY (1 << 2) /* Name the first receiver by an equal copy */

struct gso_case {
    const char *desc;
    /* Whether to use a connected socket and not name the peer. */
    int connected;
    /* The batch: |count| messages of |len| bytes each, group after group. */
    struct {
        size_t count, len;
        int how;
    } group[GSO_MAX_GROUPS];
    /* How many messages each BIO_sendmmsg() call processes. */
    size_t calls[GSO_MAX_CALLS];
};

static const struct gso_case gso_cases[] = {
    { "messages of one size", 0,
        { { 16, GSO_SEG } }, { 16 } },
    { "shorter last message", 0,
        { { 3, GSO_SEG }, { 1, GSO_SEG / 4 } }, { 4 } },
    { "larger message after a run", 0,
        { { 3, GSO_SEG }, { 1, 2 * GSO_SEG } }, { 3, 1 } },
    { "shorter message inside a run", 0,
        { { 2, GSO_SEG }, { 1, GSO_SEG / 4 }, { 2, GSO_SEG } }, { 3, 2 } },
    { "larger first message", 0,
        { { 1, 2 * GSO_SEG }, { 2, GSO_SEG } }, { 2, 1 } },
    { "empty message inside a run", 0,
        { { 2, GSO_SEG }, { 1, 0 }, { 2, GSO_SEG } }, { 2, 3 } },
    { "empty first message", 0,
        { { 1, 0 }, { 2, GSO_SEG } }, { 3 } },
    { "empty last message", 0,
        { { 2, GSO_SEG }, { 1, 0 } }, { 2, 1 } },
    { "change of peer", 0,
        { { 2, GSO_SEG }, { 2, GSO_SEG, GSO_TO_B } }, { 2, 2 } },
    /* As in QUIC, where each message has its own copy of the address. */
    { "same peer in another address object", 0,
        { { 2, GSO_SEG }, { 2, GSO_SEG, GSO_COPY } }, { 4 } },
    { "local address inside a run", 0,
        { { 2, GSO_SEG }, { 1, GSO_SEG, GSO_LOCAL }, { 1, GSO_SEG } }, { 2, 2 } },
    { "local address on the first message", 0,
        { { 1, GSO_SEG, GSO_LOCAL }, { 2, GSO_SEG }, { 1, 2 * GSO_SEG } }, { 4 } },
    { "connected socket", 1,
        { { 4, GSO_SEG } }, { 4 } },
    /* A segmented send carries at most 61440 bytes. */
    { "more than one send carries, 2048 bytes each", 0,
        { { 40, 2048 } }, { 30, 10 } },
    { "more than one send carries, 4096 bytes each", 0,
        { { 20, 4096 } }, { 15, 5 } },
    /*
     * A segmented send carries at most 64 segments, and the IP and UDP headers
     * must fit into what those segments could hold as well, because older
     * kernels count them as data: so 68 bytes less than 64 times the size of
     * a segment. With 34 bytes, 62 segments and 68 bytes are exactly 64 times
     * 34 bytes.
     */
    { "more segments than one send carries, 16 bytes each", 0,
        { { 70, 16 } }, { 59, 11 } },
    { "more segments than one send carries, 34 bytes each", 0,
        { { 70, 34 } }, { 62, 8 } },
    { "more segments than one send carries, 64 bytes each", 0,
        { { 70, GSO_SEG } }, { 62, 8 } },
};

#if OPENSSL_USE_IPV6
#define GSO_NUM_AF 2
#else
#define GSO_NUM_AF 1
#endif

static int test_bio_dgram_gso(int idx)
{
    const struct gso_case *c = &gso_cases[idx % OSSL_NELEM(gso_cases)];
    int af = AF_INET;
    int testresult = 0, r, has_local = 0;
    const char *reason = gso_skip_reason();
    int fd_tx = -1, fd_rx[2] = { -1, -1 };
    BIO *b_tx = NULL, *b_rx[2] = { NULL, NULL };
    BIO_ADDR *addr_tx = NULL, *addr_rx[2] = { NULL, NULL }, *addr_copy = NULL;
    BIO_MSG msg[GSO_MAX_MSG];
    size_t len[GSO_MAX_MSG];
    int to_b[GSO_MAX_MSG];
    unsigned char *tx_buf = NULL, *rx_buf = NULL;
    size_t num_msg = 0, total = 0, done, call, num_processed, g, i;

    if (reason != NULL)
        return TEST_skip("%s", reason);

#if OPENSSL_USE_IPV6
    if (idx >= (int)OSSL_NELEM(gso_cases))
        af = AF_INET6;
#endif
    TEST_info("%s, %s", af == AF_INET ? "IPv4" : "IPv6", c->desc);

    if (!TEST_ptr(addr_tx = BIO_ADDR_new())
        || !TEST_ptr(addr_rx[0] = BIO_ADDR_new())
        || !TEST_ptr(addr_rx[1] = BIO_ADDR_new())
        || !TEST_ptr(rx_buf = OPENSSL_malloc(GSO_RX_BUF_LEN)))
        goto err;

    if ((r = gso_loopback_socket(af, &fd_tx, addr_tx)) > 0
        && (r = gso_loopback_socket(af, &fd_rx[0], addr_rx[0])) > 0)
        r = gso_loopback_socket(af, &fd_rx[1], addr_rx[1]);
    if (r < 0)
        testresult = TEST_skip("address family unavailable");
    if (r <= 0)
        goto err;

    if (c->connected && !TEST_true(BIO_connect(fd_tx, addr_rx[0], 0)))
        goto err;

    if (!TEST_true(BIO_socket_nbio(fd_rx[0], 1))
        || !TEST_true(BIO_socket_nbio(fd_rx[1], 1))
        || !TEST_ptr(addr_copy = BIO_ADDR_dup(addr_rx[0]))
        || !TEST_ptr(b_tx = BIO_new_dgram(fd_tx, BIO_NOCLOSE))
        || !TEST_ptr(b_rx[0] = BIO_new_dgram(fd_rx[0], BIO_NOCLOSE))
        || !TEST_ptr(b_rx[1] = BIO_new_dgram(fd_rx[1], BIO_NOCLOSE)))
        goto err;

    /* Lay the messages out one after another in a single buffer. */
    for (g = 0; g < GSO_MAX_GROUPS; ++g) {
        for (i = 0; i < c->group[g].count; ++i, ++num_msg) {
            if (!TEST_size_t_lt(num_msg, GSO_MAX_MSG))
                goto err;
            len[num_msg] = c->group[g].len;
            to_b[num_msg] = (c->group[g].how & GSO_TO_B) != 0;
            msg[num_msg].peer = c->connected ? NULL : addr_rx[to_b[num_msg]];
            if (!c->connected && (c->group[g].how & GSO_COPY) != 0)
                msg[num_msg].peer = addr_copy;
            msg[num_msg].local = NULL;
            if ((c->group[g].how & GSO_LOCAL) != 0) {
                msg[num_msg].local = addr_tx;
                has_local = 1;
            }
            total += len[num_msg];
        }
    }

    if (has_local) {
        if (!BIO_dgram_get_local_addr_cap(b_tx)) {
            testresult = TEST_skip("local address support unavailable");
            goto err;
        }
        if (!TEST_true(BIO_dgram_set_local_addr_enable(b_tx, 1)))
            goto err;
    }

    if (!TEST_ptr(tx_buf = OPENSSL_malloc(total)))
        goto err;
    for (i = 0; i < total; ++i)
        tx_buf[i] = (unsigned char)(i % 251);
    for (i = 0, total = 0; i < num_msg; total += len[i], ++i) {
        msg[i].data = tx_buf + total;
        msg[i].data_len = len[i];
        msg[i].flags = 0;
    }

    for (done = 0, call = 0; done < num_msg; done += num_processed, ++call) {
        if (!TEST_size_t_lt(call, GSO_MAX_CALLS)
            || !TEST_true(BIO_sendmmsg(b_tx, msg + done, sizeof(BIO_MSG),
                num_msg - done, BIO_SENDMMSG_FLAG_GSO, &num_processed))
            || !TEST_size_t_eq(num_processed, c->calls[call]))
            goto err;

        /* What this call sent must arrive just as it was handed in. */
        for (i = done; i < done + num_processed; ++i)
            if (!TEST_size_t_eq(msg[i].data_len, len[i])
                || !TEST_uint64_t_eq(msg[i].flags, 0)
                || !gso_expect_dgram(b_rx[to_b[i]], fd_rx[to_b[i]],
                    msg[i].data, len[i], rx_buf, GSO_RX_BUF_LEN))
                goto err;
    }

    /* All the calls expected were needed, and nothing else was sent. */
    if ((call < GSO_MAX_CALLS && !TEST_size_t_eq(c->calls[call], 0))
        || !gso_expect_nothing(b_rx[0], rx_buf, GSO_RX_BUF_LEN)
        || !gso_expect_nothing(b_rx[1], rx_buf, GSO_RX_BUF_LEN))
        goto err;

    testresult = 1;
err:
    BIO_free(b_tx);
    BIO_free(b_rx[0]);
    BIO_free(b_rx[1]);
    if (fd_tx >= 0)
        BIO_closesocket(fd_tx);
    if (fd_rx[0] >= 0)
        BIO_closesocket(fd_rx[0]);
    if (fd_rx[1] >= 0)
        BIO_closesocket(fd_rx[1]);
    BIO_ADDR_free(addr_tx);
    BIO_ADDR_free(addr_rx[0]);
    BIO_ADDR_free(addr_rx[1]);
    BIO_ADDR_free(addr_copy);
    OPENSSL_free(tx_buf);
    OPENSSL_free(rx_buf);
    return testresult;
}

/*
 * Sends two datagrams of one size followed by a larger one with the flags
 * |sflags|, and checks that all three arrive. The larger datagram cannot be
 * part of the same segmented send as the two before it, so the first
 * BIO_sendmmsg() call processes exactly two messages if it used GSO and all
 * three if it did not. That number is stored in |*first_call|, and the flags
 * which that call left in its first message in |*first_flags|. No other
 * message may come back with a flag.
 */
static int gso_send_three(BIO *b_tx, BIO_ADDR *peer, BIO *b_rx, int fd_rx,
    uint64_t sflags, size_t *first_call, uint64_t *first_flags)
{
    unsigned char data[4 * GSO_SEG], rx_buf[2 * sizeof(data)];
    BIO_MSG msg[3];
    size_t i, done, num_processed;

    for (i = 0; i < sizeof(data); ++i)
        data[i] = (unsigned char)(i % 251);

    for (i = 0; i < OSSL_NELEM(msg); ++i) {
        msg[i].data = data + i * GSO_SEG;
        msg[i].data_len = i < 2 ? GSO_SEG : 2 * GSO_SEG;
        msg[i].peer = peer;
        msg[i].local = NULL;
        msg[i].flags = 0;
    }

    for (done = 0; done < OSSL_NELEM(msg); done += num_processed) {
        if (!TEST_true(BIO_sendmmsg(b_tx, msg + done, sizeof(BIO_MSG),
                OSSL_NELEM(msg) - done, sflags, &num_processed))
            || !TEST_size_t_gt(num_processed, 0))
            return 0;
        if (done == 0) {
            *first_call = num_processed;
            *first_flags = msg[0].flags;
        }
        for (i = done == 0 ? 1 : done; i < done + num_processed; ++i)
            if (!TEST_uint64_t_eq(msg[i].flags, 0))
                return 0;
    }

    for (i = 0; i < OSSL_NELEM(msg); ++i)
        if (!gso_expect_dgram(b_rx, fd_rx, msg[i].data,
                i < 2 ? GSO_SEG : 2 * GSO_SEG, rx_buf, sizeof(rx_buf)))
            return 0;

    return gso_expect_nothing(b_rx, rx_buf, sizeof(rx_buf));
}

/*
 * BIO_dgram_set_gso() lets an application stop a datagram BIO from using GSO,
 * and BIO_dgram_get_gso() tells whether the BIO is going to use it.
 */
static int test_bio_dgram_gso_switch(void)
{
    int testresult = 0, r, dflt;
    int works = test_dgram_gso_status() == TEST_DGRAM_GSO_WORKS;
    int fd_tx = -1, fd_rx = -1;
    BIO *b_tx = NULL, *b_rx = NULL, *b_late = NULL;
    BIO_ADDR *addr_tx = NULL, *addr_rx = NULL;
    size_t first_call = 0;
    uint64_t first_flags = 0;

    if (!TEST_ptr(addr_tx = BIO_ADDR_new())
        || !TEST_ptr(addr_rx = BIO_ADDR_new()))
        goto err;

    if ((r = gso_loopback_socket(AF_INET, &fd_tx, addr_tx)) > 0)
        r = gso_loopback_socket(AF_INET, &fd_rx, addr_rx);
    if (r < 0)
        testresult = TEST_skip("address family unavailable");
    if (r <= 0)
        goto err;

    if (!TEST_true(BIO_socket_nbio(fd_rx, 1))
        || !TEST_ptr(b_tx = BIO_new_dgram(fd_tx, BIO_NOCLOSE))
        || !TEST_ptr(b_rx = BIO_new_dgram(fd_rx, BIO_NOCLOSE)))
        goto err;

    /*
     * GSO is allowed unless the application says otherwise, so by default the
     * BIO reports whether its socket can do it: it can where GSO is seen to be
     * used. Forbidding it always succeeds and is reported; allowing it again
     * brings back the default.
     */
    dflt = BIO_dgram_get_gso(b_tx);
    if (!TEST_true(dflt == 0 || dflt == 1)
        || (test_dgram_gso_status() != TEST_DGRAM_GSO_UNUSED
            && !TEST_int_eq(dflt, 1))
        || !TEST_int_eq(BIO_dgram_set_gso(b_tx, 0), 1)
        || !TEST_int_eq(BIO_dgram_get_gso(b_tx), 0)
        || !TEST_int_eq(BIO_dgram_set_gso(b_tx, 1), 1)
        || !TEST_int_eq(BIO_dgram_get_gso(b_tx), dflt))
        goto err;

    /*
     * The setting belongs to the BIO, not to the socket: it can be made before
     * the BIO is given a socket, and a BIO without a socket cannot use GSO.
     */
    if (!TEST_ptr(b_late = BIO_new(BIO_s_datagram()))
        || !TEST_int_eq(BIO_dgram_get_gso(b_late), 0)
        || !TEST_int_eq(BIO_dgram_set_gso(b_late, 0), 1)
        || !TEST_int_gt(BIO_set_fd(b_late, fd_tx, BIO_NOCLOSE), 0)
        || !TEST_int_eq(BIO_dgram_get_gso(b_late), 0)
        || !TEST_int_eq(BIO_dgram_set_gso(b_late, 1), 1)
        || !TEST_int_eq(BIO_dgram_get_gso(b_late), dflt))
        goto err;

    /*
     * A BIO which says that it may use GSO does try to: the kernel then either
     * takes the segmented send or refuses it, which the BIO reports. Where GSO
     * misdelivers, what arrives cannot be checked.
     */
    if (dflt == 1 && test_dgram_gso_status() != TEST_DGRAM_GSO_MISDELIVERS) {
        if (!gso_send_three(b_tx, addr_rx, b_rx, fd_rx, BIO_SENDMMSG_FLAG_GSO,
                &first_call, &first_flags))
            goto err;
        if ((first_call != 3 || first_flags != BIO_MSG_FLAG_GSO_REFUSED)
            && (!TEST_size_t_eq(first_call, 2)
                || !TEST_uint64_t_eq(first_flags, 0)))
            goto err;
    }

    /* Where GSO works, the setting decides whether a send uses it. */
    if (works) {
        if (!gso_send_three(b_tx, addr_rx, b_rx, fd_rx, BIO_SENDMMSG_FLAG_GSO,
                &first_call, &first_flags)
            || !TEST_size_t_eq(first_call, 2)
            || !TEST_uint64_t_eq(first_flags, 0)
            || !TEST_int_eq(BIO_dgram_set_gso(b_tx, 0), 1)
            || !gso_send_three(b_tx, addr_rx, b_rx, fd_rx,
                BIO_SENDMMSG_FLAG_GSO, &first_call, &first_flags)
            || !TEST_size_t_eq(first_call, 3)
            || !TEST_uint64_t_eq(first_flags, 0)
            || !TEST_int_eq(BIO_dgram_set_gso(b_tx, 1), 1)
            || !gso_send_three(b_tx, addr_rx, b_rx, fd_rx,
                BIO_SENDMMSG_FLAG_GSO, &first_call, &first_flags)
            || !TEST_size_t_eq(first_call, 2)
            || !TEST_uint64_t_eq(first_flags, 0))
            goto err;
    } else {
        TEST_note("UDP GSO is not in working order here: only the settings were checked");
    }

    testresult = 1;
err:
    BIO_free(b_tx);
    BIO_free(b_rx);
    BIO_free(b_late);
    if (fd_tx >= 0)
        BIO_closesocket(fd_tx);
    if (fd_rx >= 0)
        BIO_closesocket(fd_rx);
    BIO_ADDR_free(addr_tx);
    BIO_ADDR_free(addr_rx);
    return testresult;
}

#if defined(UDP_SEGMENT) && defined(SO_NO_CHECK)
/*
 * The kernel can refuse a segmented send of datagrams which it accepts when
 * they are sent one by one: it does so, for one, on a socket whose UDP
 * checksums have been turned off. The BIO then sends the datagrams one by one
 * in the same call, and tells the caller that asking for GSO was no use by
 * setting BIO_MSG_FLAG_GSO_REFUSED in the flags of the first message. It keeps
 * no memory of this itself. A send which fails both ways is an error like any
 * other, and is not put down to GSO.
 */
static int test_bio_dgram_gso_refused(void)
{
    int testresult = 0, r, on = 1, off = 0;
    int fd_tx = -1, fd_rx = -1;
    BIO *b_tx = NULL, *b_rx = NULL;
    BIO_ADDR *addr_tx = NULL, *addr_rx = NULL, *addr_port0 = NULL;
    struct in_addr ina;
    unsigned char data[2 * GSO_SEG] = { 0 }, rx_buf[4 * GSO_SEG];
    BIO_MSG msg[2];
    size_t i, first_call = 0, num_processed = 0;
    uint64_t first_flags = 0;
    const char *reason = gso_skip_reason();

    if (reason != NULL)
        return TEST_skip("%s", reason);

    ina.s_addr = htonl(0x7f000001UL);
    if (!TEST_ptr(addr_tx = BIO_ADDR_new())
        || !TEST_ptr(addr_rx = BIO_ADDR_new())
        || !TEST_ptr(addr_port0 = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(addr_port0, AF_INET, &ina, sizeof(ina),
            0)))
        goto err;

    if ((r = gso_loopback_socket(AF_INET, &fd_tx, addr_tx)) > 0)
        r = gso_loopback_socket(AF_INET, &fd_rx, addr_rx);
    if (r < 0)
        testresult = TEST_skip("address family unavailable");
    if (r <= 0)
        goto err;

    if (!TEST_true(BIO_socket_nbio(fd_rx, 1))
        || !TEST_ptr(b_tx = BIO_new_dgram(fd_tx, BIO_NOCLOSE))
        || !TEST_ptr(b_rx = BIO_new_dgram(fd_rx, BIO_NOCLOSE)))
        goto err;

    /*
     * Refused: all three datagrams go out in the first call, by the ordinary
     * path, and arrive, and the first message says why GSO did not happen. The
     * BIO goes on believing that its socket can do GSO, and so a second call
     * fares the same.
     */
    if (!TEST_int_eq(setsockopt(fd_tx, SOL_SOCKET, SO_NO_CHECK, &on,
                         sizeof(on)),
            0))
        goto err;

    for (i = 0; i < 2; ++i)
        if (!gso_send_three(b_tx, addr_rx, b_rx, fd_rx, BIO_SENDMMSG_FLAG_GSO,
                &first_call, &first_flags)
            || !TEST_size_t_eq(first_call, 3)
            || !TEST_uint64_t_eq(first_flags, BIO_MSG_FLAG_GSO_REFUSED)
            || !TEST_int_eq(BIO_dgram_get_gso(b_tx), 1))
            goto err;

    /* Nothing is reported to a caller who did not ask for GSO. */
    if (!gso_send_three(b_tx, addr_rx, b_rx, fd_rx, 0, &first_call,
            &first_flags)
        || !TEST_size_t_eq(first_call, 3)
        || !TEST_uint64_t_eq(first_flags, 0))
        goto err;

    /* With the checksums back on, the same BIO uses GSO again. */
    if (!TEST_int_eq(setsockopt(fd_tx, SOL_SOCKET, SO_NO_CHECK, &off,
                         sizeof(off)),
            0)
        || !gso_send_three(b_tx, addr_rx, b_rx, fd_rx, BIO_SENDMMSG_FLAG_GSO,
            &first_call, &first_flags)
        || !TEST_size_t_eq(first_call, 2)
        || !TEST_uint64_t_eq(first_flags, 0))
        goto err;

    /*
     * Nothing can be sent to port 0, with GSO or without. The kernel answers
     * both attempts with an error which it also uses to refuse GSO, but as the
     * ordinary path fails too, this is an error and no refusal of GSO.
     */
    for (i = 0; i < OSSL_NELEM(msg); ++i) {
        msg[i].data = data + i * GSO_SEG;
        msg[i].data_len = GSO_SEG;
        msg[i].peer = addr_port0;
        msg[i].local = NULL;
        msg[i].flags = 0;
    }

    ERR_set_mark();
    r = BIO_sendmmsg(b_tx, msg, sizeof(BIO_MSG), OSSL_NELEM(msg),
        BIO_SENDMMSG_FLAG_GSO, &num_processed);
    ERR_pop_to_mark();
    if (!TEST_false(r)
        || !TEST_size_t_eq(num_processed, 0)
        || !TEST_uint64_t_eq(msg[0].flags, 0)
        || !gso_expect_nothing(b_rx, rx_buf, sizeof(rx_buf)))
        goto err;

    testresult = 1;
err:
    BIO_free(b_tx);
    BIO_free(b_rx);
    if (fd_tx >= 0)
        BIO_closesocket(fd_tx);
    if (fd_rx >= 0)
        BIO_closesocket(fd_rx);
    BIO_ADDR_free(addr_tx);
    BIO_ADDR_free(addr_rx);
    BIO_ADDR_free(addr_port0);
    return testresult;
}
#endif

#ifdef UDP_SEGMENT
/*
 * Verify that GSO sends do not clobber the application's UDP_SEGMENT socket
 * option: the per-send segment size must be supplied via a control message, not
 * by reconfiguring the caller's socket.
 */
static int test_bio_dgram_gso_segsize(void)
{
    int testresult = 0;
    BIO *b1 = NULL, *b2 = NULL;
    int fd1 = -1, fd2 = -1;
    BIO_ADDR *addr1 = NULL, *addr2 = NULL;
    struct in_addr ina;
    union BIO_sock_info_u info2 = { 0 };
    BIO_MSG tx_msg[4];
    unsigned char tx_buf[4][128], rx_buf[2048]; /* more than is ever sent */
    const int sentinel = 1400;
    int segnow = -1;
    socklen_t sl = sizeof(segnow);
    size_t i, num_processed = 0;
    const char *reason = gso_skip_reason();

    if (reason != NULL)
        return TEST_skip("%s", reason);

    memset(&ina, 0, sizeof(ina));
    ina.s_addr = htonl(0x7f000001UL);

    if (!TEST_ptr(addr1 = BIO_ADDR_new())
        || !TEST_ptr(addr2 = BIO_ADDR_new()))
        goto err;
    if (!TEST_int_eq(BIO_ADDR_rawmake(addr1, AF_INET, &ina, sizeof(ina), 0), 1)
        || !TEST_int_eq(BIO_ADDR_rawmake(addr2, AF_INET, &ina, sizeof(ina), 0), 1))
        goto err;

    fd1 = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    fd2 = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(fd1, 0) || !TEST_int_ge(fd2, 0))
        goto err;

    if (BIO_bind(fd1, addr1, 0) <= 0 || BIO_bind(fd2, addr2, 0) <= 0) {
        testresult = TEST_skip("BIO_bind() failed - address family unavailable");
        goto err;
    }

    if (setsockopt(fd1, SOL_UDP, UDP_SEGMENT, &sentinel, sizeof(sentinel)) != 0) {
        testresult = TEST_skip("UDP_SEGMENT unsupported - GSO not available");
        goto err;
    }

    info2.addr = addr2;
    if (!TEST_int_gt(BIO_sock_info(fd2, BIO_SOCK_INFO_ADDRESS, &info2), 0))
        goto err;

    if (!TEST_true(BIO_socket_nbio(fd2, 1))
        || !TEST_ptr(b1 = BIO_new_dgram(fd1, 0))
        || !TEST_ptr(b2 = BIO_new_dgram(fd2, 0)))
        goto err;

    for (i = 0; i < 4; ++i) {
        memset(tx_buf[i], (int)i + 1, 128);
        tx_msg[i].data = tx_buf[i];
        tx_msg[i].data_len = 128;
        tx_msg[i].peer = addr2;
        tx_msg[i].local = NULL;
        tx_msg[i].flags = 0;
    }
    /* One call, one segmented send of all four. */
    if (!TEST_true(BIO_sendmmsg(b1, tx_msg, sizeof(BIO_MSG), OSSL_NELEM(tx_msg),
            BIO_SENDMMSG_FLAG_GSO, &num_processed))
        || !TEST_size_t_eq(num_processed, OSSL_NELEM(tx_msg)))
        goto err;

    /*
     * Each datagram arrives as itself: the segment size came with the send.
     * Had the socket's 1400 been used, all four would arrive as one.
     */
    for (i = 0; i < OSSL_NELEM(tx_msg); ++i)
        if (!gso_expect_dgram(b2, fd2, tx_buf[i], sizeof(tx_buf[i]), rx_buf,
                sizeof(rx_buf)))
            goto err;
    if (!gso_expect_nothing(b2, rx_buf, sizeof(rx_buf)))
        goto err;

    /* The sending socket's UDP_SEGMENT default must be unchanged. */
    if (!TEST_int_eq(getsockopt(fd1, SOL_UDP, UDP_SEGMENT, &segnow, &sl), 0)
        || !TEST_int_eq(segnow, sentinel))
        goto err;

    testresult = 1;
err:
    BIO_free(b1);
    BIO_free(b2);
    if (fd1 >= 0)
        BIO_closesocket(fd1);
    if (fd2 >= 0)
        BIO_closesocket(fd2);
    BIO_ADDR_free(addr1);
    BIO_ADDR_free(addr2);
    return testresult;
}

/*
 * A socket that is not a UDP socket must never be given a segmented send, even
 * when BIO_SENDMMSG_FLAG_GSO is passed: the kernel silently ignores the request
 * on, e.g., a Unix datagram socket and delivers the whole run as one datagram.
 * Check that two messages arrive as two datagrams.
 */
static int test_bio_dgram_gso_nonudp(void)
{
    int testresult = 0;
    int sv[2] = { -1, -1 };
    BIO *b1 = NULL, *b2 = NULL;
    BIO_MSG tx[2];
    unsigned char data[2][4] = { { 'a', 'a', 'a', 'a' }, { 'b', 'b', 'b', 'b' } };
    unsigned char rx_buf[4 * sizeof(data[0])];
    size_t i, done, num_processed = 0;

    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
        testresult = TEST_skip("AF_UNIX SOCK_DGRAM socketpair unavailable");
        goto err;
    }
    if (!TEST_true(BIO_socket_nbio(sv[1], 1))
        || !TEST_ptr(b1 = BIO_new_dgram(sv[0], 0))
        || !TEST_ptr(b2 = BIO_new_dgram(sv[1], 0)))
        goto err;

    /* Allowing GSO does not make it available. */
    if (!TEST_int_eq(BIO_dgram_get_gso(b1), 0)
        || !TEST_int_eq(BIO_dgram_set_gso(b1, 1), 1)
        || !TEST_int_eq(BIO_dgram_get_gso(b1), 0))
        goto err;

    for (i = 0; i < OSSL_NELEM(tx); ++i) {
        tx[i].data = data[i];
        tx[i].data_len = sizeof(data[i]);
        tx[i].peer = NULL;
        tx[i].local = NULL;
        tx[i].flags = 0;
    }

    for (done = 0; done < OSSL_NELEM(tx); done += num_processed)
        if (!TEST_true(BIO_sendmmsg(b1, tx + done, sizeof(BIO_MSG),
                OSSL_NELEM(tx) - done, BIO_SENDMMSG_FLAG_GSO,
                &num_processed))
            || !TEST_size_t_gt(num_processed, 0))
            goto err;

    for (i = 0; i < OSSL_NELEM(tx); ++i)
        if (!gso_expect_dgram(b2, sv[1], data[i], sizeof(data[i]),
                rx_buf, sizeof(rx_buf)))
            goto err;

    if (!gso_expect_nothing(b2, rx_buf, sizeof(rx_buf)))
        goto err;

    testresult = 1;
err:
    BIO_free(b1);
    BIO_free(b2);
    if (sv[0] >= 0)
        BIO_closesocket(sv[0]);
    if (sv[1] >= 0)
        BIO_closesocket(sv[1]);
    return testresult;
}

/*
 * Asks the kernel itself, without the datagram BIO, to send two datagrams over
 * the loopback interface with one segmented sendmsg(). Returns 1 if both
 * arrive as sent, 0 if the kernel does not take the request or what arrives is
 * something else, and -1 on error.
 */
static int gso_kernel_works(void)
{
    int ret = -1, r, i;
    int fd_tx = -1, fd_rx = -1;
    BIO_ADDR *addr_tx = NULL, *addr_rx = NULL;
    struct msghdr mh;
    struct iovec iov;
    unsigned char data[2 * 8], rx_buf[4 * sizeof(data)];
    unsigned char control[CMSG_SPACE(sizeof(uint16_t))];
    struct cmsghdr *cmsg;
    uint16_t seg = sizeof(data) / 2;

    if (!TEST_ptr(addr_tx = BIO_ADDR_new())
        || !TEST_ptr(addr_rx = BIO_ADDR_new()))
        goto err;

    if ((r = gso_loopback_socket(AF_INET, &fd_tx, addr_tx)) > 0)
        r = gso_loopback_socket(AF_INET, &fd_rx, addr_rx);
    if (r <= 0) {
        ret = r < 0 ? 0 : -1;
        goto err;
    }

    for (i = 0; i < (int)sizeof(data); ++i)
        data[i] = (unsigned char)(i + 1);
    iov.iov_base = data;
    iov.iov_len = sizeof(data);

    memset(&mh, 0, sizeof(mh));
    mh.msg_name = &addr_rx->s_in;
    mh.msg_namelen = sizeof(addr_rx->s_in);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    memset(control, 0, sizeof(control));
    mh.msg_control = control;
    mh.msg_controllen = sizeof(control);
    cmsg = CMSG_FIRSTHDR(&mh);
    cmsg->cmsg_level = SOL_UDP;
    cmsg->cmsg_type = UDP_SEGMENT;
    cmsg->cmsg_len = CMSG_LEN(sizeof(seg));
    memcpy(CMSG_DATA(cmsg), &seg, sizeof(seg));

    ret = 0;
    if (sendmsg(fd_tx, &mh, 0) != (ossl_ssize_t)sizeof(data))
        goto err;

    for (i = 0; i < 2; ++i)
        if (BIO_socket_wait(fd_rx, 1, time(NULL) + 2) <= 0
            || recv(fd_rx, rx_buf, sizeof(rx_buf), 0) != (ossl_ssize_t)seg
            || memcmp(rx_buf, data + i * seg, seg) != 0)
            goto err;

    ret = 1;
err:
    if (fd_tx >= 0)
        BIO_closesocket(fd_tx);
    if (fd_rx >= 0)
        BIO_closesocket(fd_rx);
    BIO_ADDR_free(addr_tx);
    BIO_ADDR_free(addr_rx);
    return ret;
}

/*
 * The tests above are skipped where GSO is not used, so on their own they
 * cannot tell a datagram BIO that fails to use GSO from a kernel that does not
 * offer it. Close that gap: where the kernel does a segmented send correctly
 * when asked directly, a datagram BIO has to say that it may use GSO, and use
 * it when asked to. The one exception is a build whose datagram BIO sends one
 * datagram per call, as it does where sendmmsg() is not used: GSO is part of
 * the sendmmsg() path, so such a BIO must say that it does not use GSO.
 */
static int test_bio_dgram_gso_used(void)
{
    int testresult = 0, r, kernel = gso_kernel_works();
    int fd_tx = -1, fd_rx = -1;
    BIO *b_tx = NULL, *b_rx = NULL;
    BIO_ADDR *addr_tx = NULL, *addr_rx = NULL;
    size_t first_call = 0;
    uint64_t first_flags = 0;

    if (kernel < 0)
        return 0;
    if (kernel == 0)
        return TEST_skip("the kernel does not do UDP GSO here, or not correctly");

    if (!TEST_ptr(addr_tx = BIO_ADDR_new())
        || !TEST_ptr(addr_rx = BIO_ADDR_new()))
        goto err;

    if ((r = gso_loopback_socket(AF_INET, &fd_tx, addr_tx)) > 0)
        r = gso_loopback_socket(AF_INET, &fd_rx, addr_rx);
    if (r <= 0)
        goto err;

    if (!TEST_true(BIO_socket_nbio(fd_rx, 1))
        || !TEST_ptr(b_tx = BIO_new_dgram(fd_tx, BIO_NOCLOSE))
        || !TEST_ptr(b_rx = BIO_new_dgram(fd_rx, BIO_NOCLOSE)))
        goto err;

    /* How many datagrams does this BIO send in one call without GSO? */
    if (!gso_send_three(b_tx, addr_rx, b_rx, fd_rx, 0, &first_call,
            &first_flags))
        goto err;

    if (first_call == 1) {
        if (TEST_int_eq(BIO_dgram_get_gso(b_tx), 0)
            && TEST_int_eq(test_dgram_gso_status(), TEST_DGRAM_GSO_UNUSED))
            testresult = TEST_skip("the datagram BIO sends one datagram per call");
        goto err;
    }

    testresult = TEST_size_t_eq(first_call, 3)
        && TEST_int_eq(BIO_dgram_get_gso(b_tx), 1)
        && TEST_int_eq(test_dgram_gso_status(), TEST_DGRAM_GSO_WORKS);
err:
    BIO_free(b_tx);
    BIO_free(b_rx);
    if (fd_tx >= 0)
        BIO_closesocket(fd_tx);
    if (fd_rx >= 0)
        BIO_closesocket(fd_rx);
    BIO_ADDR_free(addr_tx);
    BIO_ADDR_free(addr_rx);
    return testresult;
}
#endif /* UDP_SEGMENT */

#endif /* !defined(OPENSSL_NO_DGRAM) && !defined(OPENSSL_NO_SOCK) */

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

#if !defined(OPENSSL_NO_DGRAM) && !defined(OPENSSL_NO_SOCK)
#if defined(SO_RCVTIMEO)
    ADD_TEST(test_bio_dgram_recv_timeout);
#endif
    ADD_ALL_TESTS(test_bio_dgram, OSSL_NELEM(bio_dgram_cases));
    ADD_ALL_TESTS(test_bio_dgram_gso, OSSL_NELEM(gso_cases) * GSO_NUM_AF);
    ADD_TEST(test_bio_dgram_gso_switch);
#if defined(UDP_SEGMENT) && defined(SO_NO_CHECK)
    ADD_TEST(test_bio_dgram_gso_refused);
#endif
#ifdef UDP_SEGMENT
    ADD_TEST(test_bio_dgram_gso_used);
    ADD_TEST(test_bio_dgram_gso_segsize);
    ADD_TEST(test_bio_dgram_gso_nonudp);
#endif
#if !defined(OPENSSL_NO_CHACHA)
    ADD_ALL_TESTS(test_bio_dgram_pair, 3);
#endif
    ADD_TEST(test_bio_dgram_pair_free_half);
    ADD_ALL_TESTS(test_bio_dgram_pair_destroy, 2);
#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
    ADD_TEST(test_bio_dgram_pair_free_race);
#endif
    ADD_MFAIL_TEST(test_bio_dgram_mfail);
#endif

    return 1;
}
