/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Tests that BIO_get_line() does not lose the start of a line when a
 * nonblocking read needs to be retried after some bytes of the line have
 * already been read, that hard errors are still reported as errors, and that
 * BIO_gets() on a connect BIO does not return partial lines on retry to
 * callers such as OBJ_create_objects() and a2i_ASN1_INTEGER().
 */

#include <string.h>
#include <time.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/objects.h>
#ifndef OPENSSL_NO_HTTP
#include <openssl/http.h>
#endif
#include "testutil.h"
#ifndef OPENSSL_NO_SOCK
#include "internal/sockets.h"
#endif

#define PART1 "hello "
#define PART2 "world\n"
#define WHOLE PART1 PART2

/* A line split over two writes into a BIO pair must not lose its start */
static int test_get_line_pair_split(void)
{
    BIO *reader = NULL, *writer = NULL;
    char buf[64];
    int ret = 0;

    if (!TEST_true(BIO_new_bio_pair(&reader, 0, &writer, 0)))
        goto err;

    if (!TEST_int_eq(BIO_write(writer, PART1, sizeof(PART1) - 1), sizeof(PART1) - 1))
        goto err;
    /* All available bytes must be returned, not -1 */
    if (!TEST_int_eq(BIO_get_line(reader, buf, sizeof(buf)), sizeof(PART1) - 1)
        || !TEST_str_eq(buf, PART1))
        goto err;

    /* Nothing more is available yet, so this must ask for a retry */
    if (!TEST_int_eq(BIO_get_line(reader, buf, sizeof(buf)), -1)
        || !TEST_true(BIO_should_retry(reader))
        || !TEST_str_eq(buf, ""))
        goto err;

    if (!TEST_int_eq(BIO_write(writer, PART2, sizeof(PART2) - 1), sizeof(PART2) - 1))
        goto err;
    if (!TEST_int_eq(BIO_get_line(reader, buf, sizeof(buf)), sizeof(PART2) - 1)
        || !TEST_str_eq(buf, PART2))
        goto err;

    ret = 1;
err:
    BIO_free(reader);
    BIO_free(writer);
    return ret;
}

/* Existing behaviour that must be kept */
static int test_get_line_pair_unchanged(void)
{
    BIO *reader = NULL, *writer = NULL;
    char buf[64];
    int ret = 0;

    if (!TEST_true(BIO_new_bio_pair(&reader, 0, &writer, 0)))
        goto err;

    /* A retry before any data arrives still returns -1 */
    if (!TEST_int_eq(BIO_get_line(reader, buf, sizeof(buf)), -1)
        || !TEST_true(BIO_should_retry(reader)))
        goto err;

    /* A whole line is returned at once */
    if (!TEST_int_eq(BIO_write(writer, WHOLE, sizeof(WHOLE) - 1), sizeof(WHOLE) - 1)
        || !TEST_int_eq(BIO_get_line(reader, buf, sizeof(buf)), sizeof(WHOLE) - 1)
        || !TEST_str_eq(buf, WHOLE))
        goto err;

    /* A partial line followed by EOF is returned, then EOF gives 0 */
    if (!TEST_int_eq(BIO_write(writer, PART1, sizeof(PART1) - 1), sizeof(PART1) - 1)
        || !TEST_int_eq(BIO_shutdown_wr(writer), 1)
        || !TEST_int_eq(BIO_get_line(reader, buf, sizeof(buf)), sizeof(PART1) - 1)
        || !TEST_str_eq(buf, PART1)
        || !TEST_int_eq(BIO_get_line(reader, buf, sizeof(buf)), 0))
        goto err;

    ret = 1;
err:
    BIO_free(reader);
    BIO_free(writer);
    return ret;
}

/*
 * A source BIO that returns the bytes of PART1 one at a time, then fails
 * with an error that is not retriable.
 */
static int err_after_data_read(BIO *bio, char *buf, int len)
{
    size_t *pos = BIO_get_data(bio);

    BIO_clear_retry_flags(bio);
    if (len <= 0 || *pos >= sizeof(PART1) - 1)
        return -1;
    *buf = PART1[(*pos)++];
    return 1;
}

static long err_after_data_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
    return 0;
}

/* A hard error after some data must be reported as an error */
static int test_get_line_hard_error(void)
{
    BIO_METHOD *meth = NULL;
    BIO *bio = NULL;
    size_t pos = 0;
    char buf[64];
    int ret = 0;

    if (!TEST_ptr(meth = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "err after data"))
        || !TEST_true(BIO_meth_set_read(meth, err_after_data_read))
        || !TEST_true(BIO_meth_set_ctrl(meth, err_after_data_ctrl))
        || !TEST_ptr(bio = BIO_new(meth)))
        goto err;
    BIO_set_data(bio, &pos);
    BIO_set_init(bio, 1);

    if (!TEST_int_eq(BIO_get_line(bio, buf, sizeof(buf)), -1)
        || !TEST_false(BIO_should_retry(bio)))
        goto err;

    ret = 1;
err:
    BIO_free(bio);
    BIO_meth_free(meth);
    return ret;
}

#ifndef OPENSSL_NO_SOCK
enum conn_read_mode {
    CONN_NONBLOCKING,
    CONN_BLOCKING_TIMEOUT,
    CONN_AT_EOF
};

static int open_conn_input(const char *first, enum conn_read_mode mode,
    BIO **reader_out, BIO **writer_out)
{
    BIO *abio = NULL, *cbio = NULL, *sbio = NULL;
    const char *port;
    char peek[128];
    size_t len = strlen(first), got = 0;
    int fd = -1, n;
    time_t deadline;

    *reader_out = NULL;
    *writer_out = NULL;
    if (!TEST_size_t_gt(len, 0) || !TEST_size_t_le(len, sizeof(peek)))
        return 0;

    /* Skip if IPv4 loopback is not available on this host */
    if ((abio = BIO_new_accept("127.0.0.1:0")) == NULL
        || BIO_do_accept(abio) <= 0 /* bind and listen */
        || (port = BIO_get_accept_port(abio)) == NULL
        || strcmp(port, "0") == 0) {
        BIO_free(abio);
        return -1;
    }

    if (!TEST_ptr(cbio = BIO_new_connect("127.0.0.1"))
        || !TEST_long_gt(BIO_set_conn_port(cbio, port), 0)
        || !TEST_int_gt(BIO_do_connect(cbio), 0)
        || !TEST_int_gt(BIO_do_accept(abio), 0)
        || !TEST_ptr(sbio = BIO_pop(abio))
        || !TEST_int_ge(BIO_get_fd(cbio, &fd), 0))
        goto err;
    BIO_free(abio);
    abio = NULL;

#if defined(SO_RCVTIMEO) && !defined(OPENSSL_SYS_WINDOWS)
    {
        struct timeval timeout = { 0, 200000 };

        if (!TEST_int_ge(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                             &timeout, sizeof(timeout)),
                0))
            goto err;
    }
#endif

    if (!TEST_int_eq(BIO_write(sbio, first, (int)len), (int)len))
        goto err;

    /* Ensure the entire first write is queued without consuming any bytes */
    deadline = time(NULL) + 5;
    while (got < len) {
        if (!TEST_int_gt(BIO_socket_wait(fd, 1, deadline), 0))
            goto err;
        n = (int)recv(fd, peek, (int)len, MSG_PEEK);
        if (n < 0) {
            if (BIO_sock_should_retry(n))
                continue;
            TEST_error("recv(MSG_PEEK) failed");
            goto err;
        }
        if (n == 0) {
            TEST_error("unexpected EOF while peeking");
            goto err;
        }
        got = (size_t)n;
        if (got < len && time(NULL) >= deadline) {
            TEST_error("timed out waiting for queued input");
            goto err;
        }
    }
    if (!TEST_mem_eq(peek, len, first, len))
        goto err;

    if (mode == CONN_NONBLOCKING && !TEST_true(BIO_socket_nbio(fd, 1)))
        goto err;
    if (mode == CONN_AT_EOF) {
        BIO_free(sbio);
        sbio = NULL;
    }
    *reader_out = cbio;
    *writer_out = sbio;
    return 1;

err:
    BIO_free(sbio);
    BIO_free(cbio);
    BIO_free(abio);
    return 0;
}

/*
 * Connecting is not reading: with room for no data at all, BIO_gets() on a
 * new connect BIO must connect and then report 0 bytes, not 1.
 */
static int test_conn_gets_connect_only(void)
{
    BIO *abio = NULL, *cbio = NULL;
    const char *port;
    char buf[1];
    int ret = 0;

    if ((abio = BIO_new_accept("127.0.0.1:0")) == NULL
        || BIO_do_accept(abio) <= 0
        || (port = BIO_get_accept_port(abio)) == NULL) {
        BIO_free(abio);
        return TEST_skip("IPv4 loopback is not available");
    }

    if (!TEST_ptr(cbio = BIO_new_connect("127.0.0.1"))
        || !TEST_long_gt(BIO_set_conn_port(cbio, port), 0)
        || !TEST_int_eq(BIO_gets(cbio, buf, 1), 0))
        goto err;

    ret = 1;
err:
    BIO_free(cbio);
    BIO_free(abio);
    return ret;
}

/*
 * OBJ_create_objects() assumes a positive BIO_gets() return ends with '\n'
 * and overwrites buf[i - 1]. A line split before '\n' on a connect BIO must
 * fail to register rather than truncating the long name.
 */
static int test_conn_gets_oid(int split)
{
    const char *name = split ? "ReviewSplit" : "ReviewWhole";
    const char *long_name = split ? "Sample label" : "Control label";
    const char *first = split
        ? "1.3.6.1.4.1.32473.75 ReviewSplit Sample label"
        : "1.3.6.1.4.1.32473.74 ReviewWhole Control label\n";
    BIO *reader = NULL, *writer = NULL;
    int opened, count, nid, ret = 0;

    opened = open_conn_input(first, CONN_NONBLOCKING, &reader, &writer);
    if (opened < 0)
        return TEST_skip("IPv4 loopback is not available");
    if (!opened)
        goto err;

    if (!TEST_int_eq(OBJ_sn2nid(name), NID_undef)
        || !TEST_int_eq(OBJ_ln2nid(long_name), NID_undef))
        goto err;

    count = OBJ_create_objects(reader);
    nid = OBJ_sn2nid(name);
    if (split) {
        if (!TEST_int_eq(BIO_write(writer, "\n", 1), 1)
            || !TEST_int_eq(count, 0)
            || !TEST_int_eq(nid, NID_undef))
            goto err;
    } else {
        if (!TEST_int_eq(count, 1)
            || !TEST_int_ne(nid, NID_undef)
            || !TEST_str_eq(OBJ_nid2ln(nid), long_name))
            goto err;
    }

    ret = 1;
err:
    BIO_free(writer);
    BIO_free(reader);
    return ret;
}

static const struct {
    const char *label;
    const char *first;
    const char *rest;
    enum conn_read_mode mode;
} conn_int_cases[] = {
    { "whole", "1234\n", NULL, CONN_NONBLOCKING },
    { "split, nonblocking", "12", "34\n", CONN_NONBLOCKING },
#if defined(SO_RCVTIMEO) && !defined(OPENSSL_SYS_WINDOWS)
    { "split, blocking timeout", "12", "34\n", CONN_BLOCKING_TIMEOUT },
#endif
    { "final line at EOF", "1234", NULL, CONN_AT_EOF },
};

/*
 * a2i_ASN1_INTEGER() treats a positive BIO_gets() return as a complete
 * integer line. On a connect BIO, a split line must fail with retry set
 * instead of succeeding early with the prefix.
 */
static int test_conn_gets_integer(int idx)
{
    BIO *reader = NULL, *writer = NULL;
    ASN1_INTEGER *integer = NULL;
    char buf[64];
    int opened, rv, retry, ret = 0;

    TEST_info("integer case: %s", conn_int_cases[idx].label);
    opened = open_conn_input(conn_int_cases[idx].first,
        conn_int_cases[idx].mode, &reader, &writer);
    if (opened < 0)
        return TEST_skip("IPv4 loopback is not available");
    if (!opened || !TEST_ptr(integer = ASN1_INTEGER_new()))
        goto err;

    rv = a2i_ASN1_INTEGER(reader, integer, buf, sizeof(buf));
    retry = BIO_should_retry(reader) != 0;
    if (conn_int_cases[idx].rest != NULL) {
        size_t rlen = strlen(conn_int_cases[idx].rest);

        if (!TEST_int_eq(BIO_write(writer, conn_int_cases[idx].rest, (int)rlen),
                (int)rlen)
            || !TEST_int_eq(rv, 0)
            || !TEST_true(retry))
            goto err;
    } else {
        if (!TEST_int_eq(rv, 1)
            || !TEST_long_eq(ASN1_INTEGER_get(integer), 0x1234)
            || !TEST_false(retry))
            goto err;
        if (conn_int_cases[idx].mode == CONN_AT_EOF
            && !TEST_int_eq(BIO_eof(reader), 1))
            goto err;
    }

    ret = 1;
err:
    ASN1_INTEGER_free(integer);
    BIO_free(writer);
    BIO_free(reader);
    return ret;
}
#endif

#ifndef OPENSSL_NO_HTTP
/* An HTTP response whose status line is split over two writes */
static int test_http_split_status_line(void)
{
    static const char resp1[] = "HTTP/1.0 2";
    static const char resp2[] = "00 OK\r\nContent-Length: 6\r\n\r\nhello\n";
    BIO *client = NULL, *server = NULL;
    OSSL_HTTP_REQ_CTX *rctx = NULL;
    char buf[256];
    int i, rv = -1, sent2 = 0, ret = 0;

    if (!TEST_true(BIO_new_bio_pair(&client, 0, &server, 0))
        || !TEST_ptr(rctx = OSSL_HTTP_REQ_CTX_new(client, client, 0))
        || !TEST_true(OSSL_HTTP_REQ_CTX_set_request_line(rctx, 0, NULL, NULL,
            "/"))
        || !TEST_true(OSSL_HTTP_REQ_CTX_set_expected(rctx, NULL, 0, 0, 0)))
        goto err;

    if (!TEST_int_eq(BIO_write(server, resp1, sizeof(resp1) - 1), sizeof(resp1) - 1))
        goto err;

    for (i = 0; i < 10; i++) {
        /* Discard the request sent by the client */
        while (BIO_read(server, buf, sizeof(buf)) > 0)
            continue;
        if ((rv = OSSL_HTTP_REQ_CTX_nbio(rctx)) != -1)
            break;
        if (!sent2) {
            if (!TEST_int_eq(BIO_write(server, resp2, sizeof(resp2) - 1),
                    sizeof(resp2) - 1))
                goto err;
            sent2 = 1;
        }
    }

    /* The split must have caused a retry, and the response must succeed */
    if (!TEST_true(sent2)
        || !TEST_int_eq(rv, 1)
        || !TEST_int_eq(BIO_read(client, buf, sizeof(buf)), 6)
        || !TEST_mem_eq(buf, 6, "hello\n", 6))
        goto err;

    ret = 1;
err:
    OSSL_HTTP_REQ_CTX_free(rctx);
    BIO_free(client);
    BIO_free(server);
    return ret;
}
#endif

int setup_tests(void)
{
    ADD_TEST(test_get_line_pair_split);
    ADD_TEST(test_get_line_pair_unchanged);
    ADD_TEST(test_get_line_hard_error);
#ifndef OPENSSL_NO_SOCK
    ADD_TEST(test_conn_gets_connect_only);
    ADD_ALL_TESTS(test_conn_gets_oid, 2);
    ADD_ALL_TESTS(test_conn_gets_integer, OSSL_NELEM(conn_int_cases));
#endif
#ifndef OPENSSL_NO_HTTP
    ADD_TEST(test_http_split_status_line);
#endif
    return 1;
}
