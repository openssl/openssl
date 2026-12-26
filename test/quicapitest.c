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

/* We need RAND_set_rand_method() to make RAND_bytes() fail */
#define OPENSSL_SUPPRESS_DEPRECATED

#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <stdint.h>

#include <openssl/opensslconf.h>
#include <openssl/quic.h>
#include <openssl/rand.h>

#include "helpers/ssltestlib.h"
#include "helpers/quictestlib.h"
#include "testutil.h"
#include "testutil/output.h"
#include "../ssl/ssl_local.h"
#include "../ssl/quic/quic_channel_local.h"
#include "internal/quic_error.h"
#include "internal/quic_ssl.h"
#include "internal/quic_port.h"
#include "internal/quic_txp.h"
#include "internal/quic_cc.h"
#include "internal/bio_addr.h"

static OSSL_LIB_CTX *libctx = NULL;
static char *propq = NULL;
static OSSL_PROVIDER *defctxnull = NULL;
static char *certsdir = NULL;
static char *cert = NULL;
static char *ccert = NULL;
static char *cauthca = NULL;
static char *privkey = NULL;
static char *cprivkey = NULL;
static char *datadir = NULL;

static int is_fips = 0;

static BIO_ADDR *create_addr(struct in_addr *ina, short int port);
#if OPENSSL_USE_IPV6
static BIO_ADDR *create_addr6(struct in6_addr *ina, short int port);
#endif
static int bio_addr_bind(BIO *bio, BIO_ADDR *addr);
static SSL *ql_create(SSL_CTX *ssl_ctx, BIO *bio);
static SSL_CTX *create_server_ctx(void);
static SSL_CTX *create_client_ctx(void);
static int create_quic_ssl_objects(SSL_CTX *sctx, SSL_CTX *cctx,
    SSL **lssl, SSL **cssl);
static void quic_advance_time(SSL *clientssl, SSL *serverssl);
static int qc_init(SSL *qconn, BIO_ADDR *dst_addr);

/* The ssltrace test assumes some options are switched on/off */
#if !defined(OPENSSL_NO_SSL_TRACE)                                \
    && defined(OPENSSL_NO_BROTLI) && defined(OPENSSL_NO_ZSTD)     \
    && !defined(OPENSSL_NO_ECX) && !defined(OPENSSL_NO_DH)        \
    && !defined(OPENSSL_NO_ML_DSA) && !defined(OPENSSL_NO_ML_KEM) \
    && !defined(OPENSSL_NO_SLH_DSA) && !defined(OPENSSL_NO_SM2)
#define DO_SSL_TRACE_TEST
#endif

/*
 * Test that we read what we've written.
 * Test 0: Non-blocking
 * Test 1: Blocking
 * Test 2: Blocking, introduce socket error, test error handling.
 */
static int test_quic_write_read(int idx)
{
    SSL_CTX *cctx = NULL;
    SSL_CTX *sctx = NULL;
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int j, k, ret = 0;
    unsigned char buf[20], scratch[64];
    static char *msg = "A test message";
    size_t msglen = strlen(msg);
    size_t numbytes = 0;
    int ssock = 0, csock = 0;
    SSL_SESSION *sess = NULL;

    if (idx >= 1 && !qtest_supports_blocking())
        return TEST_skip("Blocking tests not supported in this build");

    cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    for (k = 0; k < 2; k++) {
        if (!TEST_ptr(cctx)
            || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, sctx,
                cert, privkey,
                idx >= 1
                    ? QTEST_FLAG_BLOCK
                    : 0,
                &listener, &clientquic,
                NULL, NULL))
            || !TEST_true(SSL_set_tlsext_host_name(clientquic, "localhost")))
            goto end;

        if (sess != NULL && !TEST_true(SSL_set_session(clientquic, sess)))
            goto end;

        if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
                &serverquic)))
            goto end;

        if (idx >= 1) {
            if (!TEST_true(BIO_get_fd(SSL_get_rbio(listener), &ssock)))
                goto end;
            if (!TEST_int_gt(csock = SSL_get_rfd(clientquic), 0))
                goto end;
        }

        for (j = 0; j < 2; j++) {
            /* Check that sending and receiving app data is ok */
            if (!TEST_true(SSL_write_ex(clientquic, msg, msglen, &numbytes))
                || !TEST_size_t_eq(numbytes, msglen))
                goto end;
            if (idx >= 1) {
                do {
                    if (!TEST_true(wait_until_sock_readable(ssock)))
                        goto end;

                    SSL_handle_events(listener);

                    if (!SSL_read_ex(serverquic, buf, sizeof(buf), &numbytes)) {
                        if (!TEST_int_eq(SSL_get_error(serverquic, 0),
                                SSL_ERROR_WANT_READ))
                            goto end;
                        numbytes = 0;
                    }
                } while (numbytes == 0);
            } else {
                SSL_handle_events(listener);
                if (!TEST_true(SSL_read_ex(serverquic, buf, sizeof(buf),
                        &numbytes)))
                    goto end;
            }
            if (!TEST_mem_eq(buf, numbytes, msg, msglen))
                goto end;

            if (idx >= 2 && j > 0)
                /* Introduce permanent socket error */
                BIO_closesocket(csock);

            if (!TEST_true(SSL_write_ex(serverquic, msg, msglen, &numbytes)))
                goto end;
            SSL_handle_events(listener);
            SSL_handle_events(clientquic);

            if (idx >= 2 && j > 0) {
                if (!TEST_false(SSL_read_ex(clientquic, buf, 1, &numbytes))
                    || !TEST_int_eq(SSL_get_error(clientquic, 0),
                        SSL_ERROR_SYSCALL)
                    || !TEST_false(SSL_write_ex(clientquic, msg, msglen,
                        &numbytes))
                    || !TEST_int_eq(SSL_get_error(clientquic, 0),
                        SSL_ERROR_SYSCALL))
                    goto end;
                break;
            }

            /*
             * In blocking mode the SSL_read_ex call will block until the socket
             * is readable and has our data. In non-blocking mode we're doing
             * everything in memory, so it should be immediately available
             */
            if (!TEST_true(SSL_read_ex(clientquic, buf, 1, &numbytes))
                || !TEST_size_t_eq(numbytes, 1)
                || !TEST_true(SSL_has_pending(clientquic))
                || !TEST_int_eq(SSL_pending(clientquic), (int)(msglen - 1))
                || !TEST_true(SSL_read_ex(clientquic, buf + 1,
                    sizeof(buf) - 1, &numbytes))
                || !TEST_mem_eq(buf, numbytes + 1, msg, msglen))
                goto end;
        }

        /* Test that exporters work. */
        if (!TEST_true(SSL_export_keying_material(clientquic, scratch,
                sizeof(scratch), "test", 4, (unsigned char *)"ctx", 3,
                1)))
            goto end;

        if (sess == NULL) {
            /* We didn't supply a session so we're not expecting resumption */
            if (!TEST_false(SSL_session_reused(clientquic)))
                goto end;
            /* We should have a session ticket by now */
            sess = SSL_get1_session(clientquic);
            if (!TEST_ptr(sess))
                goto end;
        } else {
            /* We supplied a session so we should have resumed */
            if (!TEST_true(SSL_session_reused(clientquic)))
                goto end;
        }

        if (!TEST_true(qtest_shutdown_ssl(listener, clientquic)))
            goto end;

        if (sctx == NULL) {
            sctx = SSL_get_SSL_CTX(listener);
            if (!TEST_true(SSL_CTX_up_ref(sctx))) {
                sctx = NULL;
                goto end;
            }
        }
        SSL_free(serverquic);
        serverquic = NULL;
        SSL_free(listener);
        listener = NULL;
        SSL_free(clientquic);
        clientquic = NULL;

        if (idx >= 2)
            break;
    }

    ret = 1;

end:
    SSL_SESSION_free(sess);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);

    return ret;
}

static int test_ssl_read_key_update_mfail(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    QUIC_CHANNEL *sch = NULL;
    int ret = 0, i;
    const char *msg = "ping";
    size_t msglen = strlen(msg);
    size_t numbytes = 0;
    unsigned char buf[64];

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "localhost")))
        goto err;

    /* Send ClientHello and server retry. */
    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    serverssl = SSL_accept_connection(qlistener, 0);
    if (!TEST_ptr(serverssl)
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto err;

    if (!TEST_ptr(sch = ossl_quic_conn_get_channel(serverssl)))
        goto err;

    /* Open the default stream so the server has something to write back on. */
    if (!TEST_true(SSL_write_ex(clientssl, msg, msglen, &numbytes))
        || !TEST_size_t_eq(numbytes, msglen))
        goto err;

    /* Route the datagram to the server connection and let it consume it. */
    SSL_handle_events(qlistener);
    SSL_handle_events(serverssl);
    if (!TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &numbytes)))
        goto err;

    /*
     * Force the server's TX side to rotate keys. Its next outgoing packet
     * will carry the flipped Key Phase bit. When the client decrypts that
     * packet, qrx_key_update_initiated -> rxku_detected -> ch_trigger_txku
     * fires on the client.
     */
    if (!TEST_true(ossl_qtx_trigger_key_update(sch->qtx)))
        goto err;

    if (!TEST_true(SSL_write_ex(serverssl, msg, msglen, &numbytes))
        || !TEST_size_t_eq(numbytes, msglen))
        goto err;

    /*
     * Process the inbound packet (carrying the new Key Phase) under mfail.
     * SSL_read_ex ticks the client, reads the datagram off its BIO and
     * decrypts it, which is where the key update handling runs.
     */
    MFAIL_start();
    ret = SSL_read_ex(clientssl, buf, sizeof(buf), &numbytes);
    MFAIL_end();

    ret = (ret > 0);

err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return ret;
}

/*
 * Test that sending FIN with no data to a client blocking in SSL_read_ex() will
 * wake up the client.
 */
static int test_fin_only_blocking(void)
{
    SSL_CTX *cctx = NULL;
    SSL_CTX *sctx = NULL;
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    SSL *sstream = NULL;
    const char *msg = "Hello World";
    size_t numbytes;
    unsigned char buf[32];
    int ret = 0;
    OSSL_TIME timer, timediff;

    if (!qtest_supports_blocking())
        return TEST_skip("Blocking tests not supported in this build");

    cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, sctx,
            cert, privkey,
            QTEST_FLAG_BLOCK,
            &listener, &clientquic,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientquic, "localhost")))
        goto end;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto end;

    if (!TEST_ptr(sstream = SSL_new_stream(serverquic, 0))
        || !TEST_true(SSL_write_ex(sstream, msg, strlen(msg), &numbytes))
        || !TEST_size_t_eq(strlen(msg), numbytes))
        goto end;

    SSL_handle_events(listener);

    if (!TEST_true(SSL_read_ex(clientquic, buf, sizeof(buf), &numbytes))
        || !TEST_mem_eq(msg, strlen(msg), buf, numbytes))

        goto end;

    if (!TEST_true(SSL_stream_conclude(sstream, 0)))
        goto end;
    SSL_handle_events(listener);

    timer = ossl_time_now();
    if (!TEST_false(SSL_read_ex(clientquic, buf, sizeof(buf), &numbytes)))
        goto end;
    timediff = ossl_time_subtract(ossl_time_now(), timer);

    if (!TEST_int_eq(SSL_get_error(clientquic, 0), SSL_ERROR_ZERO_RETURN)
        /*
         * We expect the SSL_read_ex to not have blocked so this should
         * be very fast. 40ms should be plenty.
         */
        || !TEST_uint64_t_le(ossl_time2ms(timediff), 40))
        goto end;

    if (!TEST_true(qtest_shutdown_ssl(listener, clientquic)))
        goto end;

    ret = 1;

end:
    SSL_free(sstream);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);

    return ret;
}

/* Test that a vanilla QUIC SSL object has the expected ciphersuites available */
static int test_ciphersuites(void)
{
    SSL_CTX *ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *ssl = NULL;
    int testresult = 0;
    const STACK_OF(SSL_CIPHER) *ciphers = NULL;
    const SSL_CIPHER *cipher;
    /* We expect this exact list of ciphersuites by default */
    int cipherids[] = {
        TLS1_3_CK_AES_256_GCM_SHA384,
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
        TLS1_3_CK_CHACHA20_POLY1305_SHA256,
#endif
        TLS1_3_CK_AES_128_GCM_SHA256
    };
    size_t i;
    int j;

    if (!TEST_ptr(ctx))
        return 0;

    /*
     * Attempting to set TLSv1.2 ciphersuites should succeed, even though they
     * aren't used in QUIC.
     */
    if (!TEST_true(SSL_CTX_set_cipher_list(ctx, "DEFAULT")))
        goto err;

    ssl = SSL_new(ctx);
    if (!TEST_ptr(ssl))
        goto err;

    if (!TEST_true(SSL_set_cipher_list(ssl, "DEFAULT")))
        goto err;

    ciphers = SSL_get_ciphers(ssl);

    for (i = 0, j = 0; i < OSSL_NELEM(cipherids); i++) {
        if (cipherids[i] == TLS1_3_CK_CHACHA20_POLY1305_SHA256 && is_fips)
            continue;
        cipher = sk_SSL_CIPHER_value(ciphers, j++);
        if (!TEST_ptr(cipher))
            goto err;
        if (!TEST_uint_eq(SSL_CIPHER_get_id(cipher), cipherids[i]))
            goto err;
    }

    /* We should have checked all the ciphers in the stack */
    if (!TEST_int_eq(sk_SSL_CIPHER_num(ciphers), j))
        goto err;

    testresult = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    return testresult;
}

/* SSL_send_fatal_alert() is not supported on QUIC objects */
static int test_send_fatal_alert(void)
{
    SSL_CTX *ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *ssl = NULL;
    int testresult = 0;

    if (!TEST_ptr(ctx)
        || !TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    ERR_clear_error();
    if (!TEST_int_eq(SSL_send_fatal_alert(ssl, SSL_AD_INTERNAL_ERROR), -1)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_WRONG_SSL_VERSION))
        goto err;

    testresult = 1;
err:
    ERR_clear_error();
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    return testresult;
}

static int test_cipher_find(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL;
    struct {
        const unsigned char *cipherbytes;
        int ok;
    } testciphers[] = {
        { TLS13_AES_128_GCM_SHA256_BYTES, 1 },
        { TLS13_AES_256_GCM_SHA384_BYTES, 1 },
        { TLS13_CHACHA20_POLY1305_SHA256_BYTES, 1 },
        { TLS13_AES_128_CCM_SHA256_BYTES, 0 },
        { TLS13_AES_128_CCM_8_SHA256_BYTES, 0 },
#if !defined(OPENSSL_NO_INTEGRITY_ONLY_CIPHERS)
        { TLS13_SHA256_SHA256_BYTES, 0 },
        { TLS13_SHA384_SHA384_BYTES, 0 }
#endif
    };
    size_t i;
    int testresult = 0;

    if (!TEST_ptr(cctx))
        goto err;

    clientquic = SSL_new(cctx);
    if (!TEST_ptr(clientquic))
        goto err;

    for (i = 0; i < OSSL_NELEM(testciphers); i++)
        if (testciphers[i].ok) {
            if (!TEST_ptr(SSL_CIPHER_find(clientquic,
                    testciphers[i].cipherbytes)))
                goto err;
        } else {
            if (!TEST_ptr_null(SSL_CIPHER_find(clientquic,
                    testciphers[i].cipherbytes)))
                goto err;
        }

    testresult = 1;
err:
    SSL_free(clientquic);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test that SSL_version, SSL_get_version, SSL_is_quic, SSL_is_tls and
 * SSL_is_dtls return the expected results for a QUIC connection. Compare with
 * test_version() in sslapitest.c which does the same thing for TLS/DTLS
 * connections.
 */
static int test_version(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, 0, &listener,
            &clientquic, NULL, NULL))
        || !TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    if (!TEST_int_eq(SSL_version(clientquic), OSSL_QUIC1_VERSION)
        || !TEST_str_eq(SSL_get_version(clientquic), "QUICv1"))
        goto err;

    if (!TEST_true(SSL_is_quic(clientquic))
        || !TEST_false(SSL_is_tls(clientquic))
        || !TEST_false(SSL_is_dtls(clientquic)))
        goto err;

    testresult = 1;
err:
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);

    return testresult;
}

#if defined(DO_SSL_TRACE_TEST)
/*
 * Tests that the SSL_trace() msg_callback works as expected with a QUIC
 * connection. This also provides testing of the msg_callback at the same time.
 */
static int test_ssl_trace(void)
{
    SSL_CTX *cctx = NULL;
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    BIO *bio = NULL;
    char *reffile = NULL;

    if (!TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method()))
        || !TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey,
            QTEST_FLAG_FAKE_TIME,
            &listener,
            &clientquic, NULL, NULL)))
        goto err;

    SSL_set_msg_callback(clientquic, SSL_trace);
    SSL_set_msg_callback_arg(clientquic, bio);

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    /* Skip the comparison of the trace when the fips provider is used. */
    if (is_fips) {
        /* Check whether there was something written. */
        if (!TEST_int_gt(BIO_pending(bio), 0))
            goto err;
    } else {

#ifdef OPENSSL_NO_ZLIB
        reffile = test_mk_file_path(datadir, "ssltraceref.txt");
#else
        reffile = test_mk_file_path(datadir, "ssltraceref-zlib.txt");
#endif
        if (!TEST_true(compare_with_reference_file(bio, reffile)))
            goto err;
    }

    testresult = 1;
err:
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);
    BIO_free(bio);
    OPENSSL_free(reffile);

    return testresult;
}
#endif

#ifndef OPENSSL_NO_SSL_TRACE
enum {
    INITIAL = 0,
    GATHER_TOKEN = 1,
    CHECK_TOKEN = 2,
    SUCCESS = 3,
    FAILED = 4
};

static int find_new_token_data(BIO *membio)
{
    char buf[1024];
    int state = INITIAL;
    char *tmpstring;
    char *tokenval = NULL;
    /*
     * This is a state machine, in which we traverse the ssl trace
     * looking for a sequence of items
     * The states are:
     * +---Current State---|----------Action-------------|---Next State---+
     * |      INITIAL      | "Received Frame: New token" | GATHER_TOKEN   |
     * |                   | !"Received Frame: New token"| INITIAL        |
     * |-------------------|-----------------------------|----------------|
     * |    GATHER_TOKEN   | "Token: <TOKENVAL>"         | CHECK_TOKEN    |
     * |                   | !"Token: <TOKENVAL>"        | FAILED         |
     * |-------------------|-----------------------------|----------------|
     * |    CHECK_TOKEN    | "Token: <TOKENVAL>"         | SUCCESS        |
     * |                   | EOF                         | FAILED         |
     * +-------------------|-----------------------------|----------------|
     */

    while (state != SUCCESS
        && state != FAILED
        && BIO_gets(membio, buf, sizeof(buf)) > 0) {
        switch (state) {
        case INITIAL:
            if (strstr(buf, "Received Frame: New token"))
                state = GATHER_TOKEN;
            break;
        case GATHER_TOKEN:
            TEST_info("Found New Token Marker\n");
            tmpstring = strstr(buf, "Token: ");
            if (tmpstring == NULL) {
                TEST_info("Next line did not contain a new token\n");
                state = FAILED;
            } else {
                if (!TEST_ptr(tokenval = OPENSSL_strdup(tmpstring)))
                    return 0;
                state = CHECK_TOKEN;
                TEST_info("Recorded Token %s\n", tokenval);
            }
            break;
        case CHECK_TOKEN:
            tmpstring = strstr(buf, "Token: ");
            if (tmpstring != NULL
                && !strcmp(tmpstring, tokenval)) {
                state = SUCCESS;
                TEST_info("Matched next connection token %s\n", tmpstring);
            }
        default:
            break;
        }
    }

    OPENSSL_free(tokenval);
    return (state == SUCCESS);
}

static int test_new_token(void)
{
    SSL_CTX *cctx = NULL;
    SSL *clientquic = NULL;
    SSL *clientquic2 = NULL;
    SSL *listener = NULL, *serverquic = NULL;
    SSL *listener2 = NULL, *serverquic2 = NULL;
    int testresult = 0;
    BIO *bio = NULL;
    char msg[] = "The Quic Brown Fox";
    size_t written;

    if (!TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method()))
        || !TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey,
            QTEST_FLAG_FAKE_TIME,
            &listener,
            &clientquic, NULL, NULL)))

        goto err;

    SSL_set_msg_callback(clientquic, SSL_trace);
    SSL_set_msg_callback_arg(clientquic, bio);

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    /* Send data from the client */
    if (!SSL_write_ex(clientquic, msg, sizeof(msg), &written))
        goto err;

    if (written != sizeof(msg))
        goto err;

    /* Receive data at the server */
    SSL_handle_events(listener);

    if (!TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey,
            QTEST_FLAG_FAKE_TIME,
            &listener2,
            &clientquic2, NULL, NULL)))
        goto err;

    SSL_set_msg_callback(clientquic2, SSL_trace);
    SSL_set_msg_callback_arg(clientquic2, bio);

    /* once we have our new token, create the subsequent connection */
    if (!TEST_true(qtest_create_quic_connection_ssl(listener2, clientquic2,
            &serverquic2)))
        goto err;

    /* Skip the comparison of the trace when the fips provider is used. */
    if (!TEST_true(find_new_token_data(bio)))
        goto err;

    testresult = 1;
err:
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(serverquic2);
    SSL_free(listener2);
    SSL_free(clientquic);
    SSL_free(clientquic2);
    SSL_CTX_free(cctx);
    BIO_free(bio);

    return testresult;
}
#endif

static int ensure_valid_ciphers(const STACK_OF(SSL_CIPHER) *ciphers)
{
    int i;

    /* Ensure ciphersuite list is suitably subsetted. */
    for (i = 0; i < sk_SSL_CIPHER_num(ciphers); ++i) {
        const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(ciphers, i);

        switch (SSL_CIPHER_get_id(cipher)) {
        case TLS1_3_CK_AES_128_GCM_SHA256:
        case TLS1_3_CK_AES_256_GCM_SHA384:
        case TLS1_3_CK_CHACHA20_POLY1305_SHA256:
            break;
        default:
            TEST_error("forbidden cipher: %s", SSL_CIPHER_get_name(cipher));
            return 0;
        }
    }

    return 1;
}

/*
 * Test that handshake-layer APIs which shouldn't work don't work with QUIC.
 */
static int test_quic_forbidden_apis_ctx(void)
{
    int testresult = 0;
    SSL_CTX *ctx = NULL;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method())))
        goto err;

#ifndef OPENSSL_NO_SRTP
    /* This function returns 0 on success and 1 on error, and should fail. */
    if (!TEST_true(SSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AEAD_AES_128_GCM")))
        goto err;
#endif

    /*
     * List of ciphersuites we do and don't allow in QUIC.
     */
#define QUIC_CIPHERSUITES     \
    "TLS_AES_128_GCM_SHA256:" \
    "TLS_AES_256_GCM_SHA384:" \
    "TLS_CHACHA20_POLY1305_SHA256"

#define NON_QUIC_CIPHERSUITES   \
    "TLS_AES_128_CCM_SHA256:"   \
    "TLS_AES_256_CCM_SHA384:"   \
    "TLS_AES_128_CCM_8_SHA256:" \
    "TLS_SHA256_SHA256:"        \
    "TLS_SHA384_SHA384"

    /* Set TLSv1.3 ciphersuite list for the SSL_CTX. */
    if (!TEST_true(SSL_CTX_set_ciphersuites(ctx,
            QUIC_CIPHERSUITES ":" NON_QUIC_CIPHERSUITES)))
        goto err;

    /*
     * Forbidden ciphersuites should show up in SSL_CTX accessors, they are only
     * filtered in SSL_get1_supported_ciphers, so we don't check for
     * non-inclusion here.
     */

    testresult = 1;
err:
    SSL_CTX_free(ctx);
    return testresult;
}

static int test_quic_forbidden_apis(void)
{
    int testresult = 0;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    STACK_OF(SSL_CIPHER) *ciphers = NULL;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method())))
        goto err;

    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

#ifndef OPENSSL_NO_SRTP
    /* This function returns 0 on success and 1 on error, and should fail. */
    if (!TEST_true(SSL_set_tlsext_use_srtp(ssl, "SRTP_AEAD_AES_128_GCM")))
        goto err;
#endif

    /* Set TLSv1.3 ciphersuite list for the SSL_CTX. */
    if (!TEST_true(SSL_set_ciphersuites(ssl,
            QUIC_CIPHERSUITES ":" NON_QUIC_CIPHERSUITES)))
        goto err;

    /* Non-QUIC ciphersuites must not appear in supported ciphers list. */
    if (!TEST_ptr(ciphers = SSL_get1_supported_ciphers(ssl))
        || !TEST_true(ensure_valid_ciphers(ciphers)))
        goto err;

    testresult = 1;
err:
    sk_SSL_CIPHER_free(ciphers);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return testresult;
}

static int test_quic_forbidden_options(void)
{
    int testresult = 0;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    char buf[16];
    size_t len;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method())))
        goto err;

    /* QUIC options restrictions do not affect SSL_CTX */
    SSL_CTX_set_options(ctx, UINT64_MAX);

    if (!TEST_uint64_t_eq(SSL_CTX_get_options(ctx), UINT64_MAX))
        goto err;

    /* Set options on CTX which should not be inherited (tested below). */
    SSL_CTX_set_read_ahead(ctx, 1);
    SSL_CTX_set_max_early_data(ctx, 1);
    SSL_CTX_set_recv_max_early_data(ctx, 1);
    SSL_CTX_set_quiet_shutdown(ctx, 1);

    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    /* Only permitted options get transferred to SSL object */
    if (!TEST_uint64_t_eq(SSL_get_options(ssl), OSSL_QUIC_PERMITTED_OPTIONS))
        goto err;

    /* Try again using SSL_set_options */
    SSL_set_options(ssl, UINT64_MAX);

    if (!TEST_uint64_t_eq(SSL_get_options(ssl), OSSL_QUIC_PERMITTED_OPTIONS))
        goto err;

    /* Clear everything */
    SSL_clear_options(ssl, UINT64_MAX);

    if (!TEST_uint64_t_eq(SSL_get_options(ssl), 0))
        goto err;

    /* Readahead */
    if (!TEST_false(SSL_get_read_ahead(ssl)))
        goto err;

    SSL_set_read_ahead(ssl, 1);
    if (!TEST_false(SSL_get_read_ahead(ssl)))
        goto err;

    /* Block padding */
    if (!TEST_true(SSL_set_block_padding(ssl, 0))
        || !TEST_true(SSL_set_block_padding(ssl, 1))
        || !TEST_false(SSL_set_block_padding(ssl, 2)))
        goto err;

    /* Max fragment length */
    if (!TEST_true(SSL_set_tlsext_max_fragment_length(ssl, TLSEXT_max_fragment_length_DISABLED))
        || !TEST_false(SSL_set_tlsext_max_fragment_length(ssl, TLSEXT_max_fragment_length_512)))
        goto err;

    /* Max early data */
    if (!TEST_false(SSL_set_recv_max_early_data(ssl, 1))
        || !TEST_false(SSL_set_max_early_data(ssl, 1)))
        goto err;

    /* Read/Write */
    if (!TEST_false(SSL_read_early_data(ssl, buf, sizeof(buf), &len))
        || !TEST_false(SSL_write_early_data(ssl, buf, sizeof(buf), &len)))
        goto err;

    /* Buffer Management */
    if (!TEST_true(SSL_alloc_buffers(ssl))
        || !TEST_false(SSL_free_buffers(ssl)))
        goto err;

    /* Pipelining */
    if (!TEST_false(SSL_set_max_send_fragment(ssl, 2))
        || !TEST_false(SSL_set_split_send_fragment(ssl, 2))
        || !TEST_false(SSL_set_max_pipelines(ssl, 2)))
        goto err;

    /* HRR */
    if (!TEST_false(SSL_stateless(ssl)))
        goto err;

    /* Quiet Shutdown */
    if (!TEST_false(SSL_get_quiet_shutdown(ssl)))
        goto err;

    /* No duplication */
    if (!TEST_ptr_null(SSL_dup(ssl)))
        goto err;

    /* No clear */
    if (!TEST_false(SSL_clear(ssl)))
        goto err;

    testresult = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return testresult;
}

static int test_quic_set_fd(int idx)
{
    int testresult = 0;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int fd = -1, resfd = -1;
    BIO *bio = NULL;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method())))
        goto err;

    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    if (!TEST_int_ge(fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0), 0))
        goto err;

    if (idx == 0) {
        if (!TEST_true(SSL_set_fd(ssl, fd)))
            goto err;
        if (!TEST_ptr(bio = SSL_get_rbio(ssl)))
            goto err;
        if (!TEST_ptr_eq(bio, SSL_get_wbio(ssl)))
            goto err;
    } else if (idx == 1) {
        if (!TEST_true(SSL_set_rfd(ssl, fd)))
            goto err;
        if (!TEST_ptr(bio = SSL_get_rbio(ssl)))
            goto err;
        if (!TEST_ptr_null(SSL_get_wbio(ssl)))
            goto err;
    } else {
        if (!TEST_true(SSL_set_wfd(ssl, fd)))
            goto err;
        if (!TEST_ptr(bio = SSL_get_wbio(ssl)))
            goto err;
        if (!TEST_ptr_null(SSL_get_rbio(ssl)))
            goto err;
    }

    if (!TEST_int_eq(BIO_method_type(bio), BIO_TYPE_DGRAM))
        goto err;

    if (!TEST_true(BIO_get_fd(bio, &resfd))
        || !TEST_int_eq(resfd, fd))
        goto err;

    testresult = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (fd >= 0)
        BIO_closesocket(fd);
    return testresult;
}

#define MAXLOOPS 1000

static int test_bio_ssl(void)
{
    /*
     * We just use OSSL_QUIC_client_method() rather than
     * OSSL_QUIC_client_thread_method(). We will never leave the connection idle
     * so we will always be implicitly handling time events anyway via other
     * IO calls.
     */
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *stream = NULL;
    SSL *listener = NULL, *serverquic = NULL, *sstream = NULL;
    int testresult = 0;
    BIO *cbio = NULL, *strbio = NULL, *thisbio;
    const char *msg = "Hello world";
    int abortctr = 0, err, clienterr = 0, servererr = 0, retc = 0, rets = 0;
    size_t written, readbytes, msglen;
    int i;
    unsigned char buf[80];

    if (!TEST_ptr(cctx))
        goto err;

    cbio = BIO_new_ssl(cctx, 1);
    if (!TEST_ptr(cbio))
        goto err;

    /*
     * We must configure the ALPN/peer address etc so we get the SSL object in
     * order to pass it to qtest_create_quic_objects_ex for configuration.
     */
    if (!TEST_int_eq(BIO_get_ssl(cbio, &clientquic), 1))
        goto err;

    if (!TEST_true(qtest_create_quic_objects_ex(libctx, NULL, NULL, cert,
            privkey, QTEST_FLAG_FAKE_TIME, &listener,
            &clientquic, NULL, NULL)))
        goto err;

    msglen = strlen(msg);

    do {
        err = BIO_FLAGS_WRITE;
        while (!clienterr && !retc && err == BIO_FLAGS_WRITE) {
            retc = BIO_write_ex(cbio, msg, msglen, &written);
            if (!retc) {
                if (BIO_should_retry(cbio))
                    err = BIO_retry_type(cbio);
                else
                    err = 0;
            }
        }

        if (!clienterr && retc <= 0 && err != BIO_FLAGS_READ) {
            TEST_info("BIO_write_ex() failed %d, %d", retc, err);
            TEST_openssl_errors();
            clienterr = 1;
        }

        if (!servererr && rets <= 0) {
            SSL_handle_events(listener);
            qtest_add_time(100);
            if (serverquic == NULL)
                serverquic = SSL_accept_connection(listener, 0);
            if (serverquic != NULL) {
                QUIC_CHANNEL *ch = ossl_quic_conn_get_channel(serverquic);

                servererr = ossl_quic_channel_is_term_any(ch);
                if (!servererr)
                    rets = ossl_quic_channel_is_handshake_confirmed(ch);
            }
        }

        if (clienterr && servererr)
            goto err;

        if (++abortctr == MAXLOOPS) {
            TEST_info("No progress made");
            goto err;
        }
    } while ((!retc && !clienterr) || (rets <= 0 && !servererr));

    /* Accept each client stream on the server with SSL_accept_stream() */
    if (!TEST_true(SSL_set_default_stream_mode(serverquic,
            SSL_DEFAULT_STREAM_MODE_NONE)))
        goto err;

    /*
     * 2 loops: The first using the default stream, and the second using a new
     * client initiated bidi stream.
     */
    for (i = 0, thisbio = cbio; i < 2; i++) {
        SSL_free(sstream);
        if (!TEST_ptr(sstream = SSL_accept_stream(serverquic, 0))
            || !TEST_true(SSL_read_ex(sstream, buf, sizeof(buf), &readbytes))
            || !TEST_mem_eq(msg, msglen, buf, readbytes))
            goto err;

        if (!TEST_true(SSL_write_ex(sstream, msg, msglen, &written)))
            goto err;
        SSL_handle_events(listener);

        if (!TEST_true(BIO_read_ex(thisbio, buf, sizeof(buf), &readbytes))
            || !TEST_mem_eq(msg, msglen, buf, readbytes))
            goto err;

        if (i == 1)
            break;

        if (!TEST_true(SSL_set_mode(clientquic, 0)))
            goto err;

        /* Now create a new stream and repeat */
        stream = SSL_new_stream(clientquic, 0);
        if (!TEST_ptr(stream))
            goto err;

        if (!TEST_true(SSL_set_mode(stream, 0)))
            goto err;

        thisbio = strbio = BIO_new(BIO_f_ssl());
        if (!TEST_ptr(strbio))
            goto err;

        if (!TEST_int_eq(BIO_set_ssl(thisbio, stream, BIO_CLOSE), 1))
            goto err;
        stream = NULL;

        if (!TEST_true(BIO_write_ex(thisbio, msg, msglen, &written)))
            goto err;

        SSL_handle_events(listener);
    }

    testresult = 1;
err:
    BIO_free_all(cbio);
    BIO_free_all(strbio);
    SSL_free(stream);
    SSL_free(sstream);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_CTX_free(cctx);

    return testresult;
}

#define BACK_PRESSURE_NUM_LOOPS 10000
/*
 * Test that sending data from the client to the server faster than the server
 * can process it eventually results in back pressure on the client.
 */
static int test_back_pressure(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    unsigned char *msg = NULL;
    const size_t msglen = 1024;
    unsigned char buf[64];
    size_t readbytes, written;
    int i;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, 0, &listener,
            &clientquic, NULL, NULL))
        || !TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    msg = OPENSSL_malloc(msglen);
    if (!TEST_ptr(msg))
        goto err;
    if (!TEST_int_eq(RAND_bytes_ex(libctx, msg, msglen, 0), 1))
        goto err;

    /*
     * Limit to 10000 loops. If we've not seen any back pressure after that
     * we're going to run out of memory, so abort.
     */
    for (i = 0; i < BACK_PRESSURE_NUM_LOOPS; i++) {
        /* Send data from the client */
        if (!SSL_write_ex(clientquic, msg, msglen, &written)) {
            /* Check if we are seeing back pressure */
            if (SSL_get_error(clientquic, 0) == SSL_ERROR_WANT_WRITE)
                break;
            TEST_error("Unexpected client failure");
            goto err;
        }

        /* Receive data at the server */
        SSL_handle_events(listener);
        if (!TEST_true(SSL_read_ex(serverquic, buf, sizeof(buf), &readbytes)))
            goto err;
    }

    if (i == BACK_PRESSURE_NUM_LOOPS) {
        TEST_error("No back pressure seen");
        goto err;
    }

    testresult = 1;
err:
    SSL_free(clientquic);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    OPENSSL_free(msg);

    return testresult;
}

static int dgram_ctr = 0;

static void dgram_cb(int write_p, int version, int content_type,
    const void *buf, size_t msglen, SSL *ssl, void *arg)
{
    if (!write_p)
        return;

    if (content_type != SSL3_RT_QUIC_DATAGRAM)
        return;

    dgram_ctr++;
}

/* Test that we send multiple datagrams in one go when appropriate */
static int test_multiple_dgrams(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    unsigned char *buf;
    const size_t buflen = 1400;
    size_t written;

    buf = OPENSSL_zalloc(buflen);

    if (!TEST_ptr(cctx)
        || !TEST_ptr(buf)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, 0, &listener,
            &clientquic, NULL, NULL))
        || !TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    dgram_ctr = 0;
    SSL_set_msg_callback(clientquic, dgram_cb);
    if (!TEST_true(SSL_write_ex(clientquic, buf, buflen, &written))
        || !TEST_size_t_eq(written, buflen)
        /* We wrote enough data for 2 datagrams */
        || !TEST_int_eq(dgram_ctr, 2))
        goto err;

    testresult = 1;
err:
    OPENSSL_free(buf);
    SSL_free(clientquic);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_CTX_free(cctx);

    return testresult;
}

static int non_io_retry_cert_verify_cb(X509_STORE_CTX *ctx, void *arg)
{
    int idx = SSL_get_ex_data_X509_STORE_CTX_idx();
    SSL *ssl;
    const int *allow = (int *)arg;

    /* this should not happen but check anyway */
    if (idx < 0
        || (ssl = X509_STORE_CTX_get_ex_data(ctx, idx)) == NULL)
        return 0;

    /* If this is our first attempt then retry */
    if (*allow == 0)
        return SSL_set_retry_verify(ssl);

    /* Otherwise do nothing - verification succeeds. Continue as normal */
    return 1;
}

/* Test that we can handle a non-io related retry error
 * Test 0: Non-blocking
 * Test 1: Blocking
 */
static int test_non_io_retry(int idx)
{
    SSL_CTX *cctx;
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    int flags = 0, allow = 0;

    if (idx >= 1 && !qtest_supports_blocking())
        return TEST_skip("Blocking tests not supported in this build");

    cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    if (!TEST_ptr(cctx))
        goto err;

    SSL_CTX_set_cert_verify_callback(cctx, non_io_retry_cert_verify_cb, &allow);

    flags = (idx >= 1) ? QTEST_FLAG_BLOCK : 0;
    if (!TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, flags, &listener, &clientquic, NULL,
            NULL))
        || !TEST_true(qtest_create_quic_connection_ssl_ex(listener, clientquic,
            &serverquic, SSL_ERROR_WANT_RETRY_VERIFY))
        || !TEST_int_eq(SSL_want(clientquic), SSL_RETRY_VERIFY))
        goto err;

    allow = 1;
    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    testresult = 1;
err:
    SSL_free(clientquic);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_CTX_free(cctx);

    return testresult;
}

/* A failure before accept must return with the worker already joined. */
static int test_blocking_quic_connect_failure(int idx)
{
    SSL_CTX *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *server = NULL;
    int ret = 0;

    if (!qtest_supports_blocking())
        return TEST_skip("Blocking tests not supported in this build");

    if (!TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method()))
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, QTEST_FLAG_BLOCK, &listener, &client, NULL, NULL))
        || !TEST_true(SSL_get_blocking_mode(client)))
        goto end;

    if (idx == 0) {
        /* Fail SSL_connect() locally without sending an Initial. */
        if (!TEST_true(SSL_set1_initial_peer_addr(client, NULL)))
            goto end;
    } else {
        /* Fail the listener before it has a channel to report the error. */
        ossl_quic_port_raise_net_error(ossl_quic_listener_get_port(listener),
            NULL);
        ERR_clear_error();
    }

    if (!TEST_false(qtest_create_quic_connection_ssl(listener, client, &server))
        || !TEST_ptr_null(server))
        goto end;
    if (idx == 1) {
        SSL_CONN_CLOSE_INFO info;

        if (!TEST_true(SSL_get_conn_close_info(client, &info, sizeof(info)))
            || !TEST_str_eq(info.reason, "QUIC test server handshake failed"))
            goto end;
    }
    ret = 1;
end:
    SSL_free(server);
    SSL_free(listener);
    SSL_free(client);
    SSL_CTX_free(cctx);
    return ret;
}

static int use_session_cb_cnt = 0;
static int find_session_cb_cnt = 0;
static const char *pskid = "Identity";
static SSL_SESSION *serverpsk = NULL, *clientpsk = NULL;

static int use_session_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
    size_t *idlen, SSL_SESSION **sess)
{
    use_session_cb_cnt++;

    if (clientpsk == NULL || !SSL_SESSION_up_ref(clientpsk))
        return 0;

    *sess = clientpsk;
    *id = (const unsigned char *)pskid;
    *idlen = strlen(pskid);

    return 1;
}

/*
 * The server random as observed from within find_session_cb(). Prior to the
 * fix for issue #26404 the server random was generated only after the
 * ClientHello extensions had been processed, so a PSK callback observed an
 * all-zero value.
 */
static unsigned char cb_server_random[SSL3_RANDOM_SIZE];
static size_t cb_server_random_len;

static int find_session_cb(SSL *ssl, const unsigned char *identity,
    size_t identity_len, SSL_SESSION **sess)
{
    find_session_cb_cnt++;

    memset(cb_server_random, 0, sizeof(cb_server_random));
    cb_server_random_len = SSL_get_server_random(ssl, cb_server_random,
        sizeof(cb_server_random));

    if (serverpsk == NULL || !SSL_SESSION_up_ref(serverpsk))
        return 0;

    /* Identity should match that set by the client */
    if (strlen(pskid) != identity_len
        || strncmp(pskid, (const char *)identity, identity_len) != 0) {
        SSL_SESSION_free(serverpsk);
        return 0;
    }

    *sess = serverpsk;

    return 1;
}

static int test_quic_psk(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL_CTX *sctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method());
    SSL *c = NULL, *listener = NULL, *serverquic = NULL;
    SSL *stream = NULL;
    unsigned char zeros[SSL3_RANDOM_SIZE] = { 0 };
    unsigned char snonce[SSL3_RANDOM_SIZE];
    unsigned char cnonce[SSL3_RANDOM_SIZE];
    int testresult = 0;

    if (!TEST_ptr(cctx)
        || !TEST_ptr(sctx)
        /* No cert or private key for the server, i.e. PSK only */
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, sctx, NULL,
            NULL, 0, &listener, &c, NULL, NULL)))
        goto end;

    SSL_set_psk_use_session_callback(c, use_session_cb);
    SSL_CTX_set_psk_find_session_callback(sctx, find_session_cb);
    use_session_cb_cnt = 0;
    find_session_cb_cnt = 0;

    clientpsk = serverpsk = create_a_psk(c, SHA384_DIGEST_LENGTH);
    /* We already had one ref. Add another one */
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, c, &serverquic))
        || !TEST_int_eq(1, find_session_cb_cnt)
        || !TEST_int_eq(1, use_session_cb_cnt)
        /* Check that we actually used the PSK */
        || !TEST_true(SSL_session_reused(c)))
        goto end;

    /*
     * The server PSK callback must have observed the server random actually
     * used in the handshake. The client side SSL object is a QUIC connection
     * object, on which SSL_get_server_random() and SSL_get_client_random()
     * report the values from the underlying TLS handshake.
     */
    if (!TEST_size_t_eq(cb_server_random_len, SSL3_RANDOM_SIZE)
        || !TEST_mem_ne(cb_server_random, sizeof(cb_server_random),
            zeros, sizeof(zeros))
        || !TEST_size_t_eq(SSL_get_server_random(c, snonce, sizeof(snonce)),
            SSL3_RANDOM_SIZE)
        || !TEST_mem_eq(cb_server_random, sizeof(cb_server_random),
            snonce, sizeof(snonce))
        || !TEST_size_t_eq(SSL_get_client_random(c, cnonce, sizeof(cnonce)),
            SSL3_RANDOM_SIZE))
        goto end;

    /* On a QUIC stream object the getters are not applicable and return 0 */
    if (!TEST_ptr(stream = SSL_new_stream(c, 0))
        || !TEST_size_t_eq(SSL_get_server_random(stream, snonce, sizeof(snonce)), 0)
        || !TEST_size_t_eq(SSL_get_client_random(stream, cnonce, sizeof(cnonce)), 0))
        goto end;

    testresult = 1;

end:
    SSL_free(stream);
    SSL_free(c);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;

    return testresult;
}

static int test_client_auth(int idx)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL_CTX *sctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    unsigned char buf[20];
    static char *msg = "A test message";
    size_t msglen = strlen(msg);
    size_t numbytes = 0;

    if (!TEST_ptr(cctx) || !TEST_ptr(sctx))
        goto err;

    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT | SSL_VERIFY_CLIENT_ONCE, NULL);

    if (!TEST_true(SSL_CTX_load_verify_file(sctx, cauthca)))
        goto err;

    if (idx > 0
        && (!TEST_true(SSL_CTX_use_certificate_chain_file(cctx, ccert))
            || !TEST_true(SSL_CTX_use_PrivateKey_file(cctx, cprivkey,
                SSL_FILETYPE_PEM))))
        goto err;

    if (!TEST_true(qtest_create_quic_objects_ex(libctx, cctx, sctx, cert,
            privkey, 0, &listener,
            &clientquic, NULL, NULL)))
        goto err;

    if (idx > 1) {
        if (!TEST_true(ssl_ctx_add_large_cert_chain(libctx, cctx, ccert))
            || !TEST_true(ssl_ctx_add_large_cert_chain(libctx, sctx, cert)))
            goto err;
    }

    if (idx == 0) {
        if (!TEST_false(qtest_create_quic_connection_ssl(listener, clientquic,
                &serverquic)))
            goto err;

        /* negative test passed */
        testresult = 1;
        goto err;
    }

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    /* Check that sending and receiving app data is ok */
    if (!TEST_true(SSL_write_ex(clientquic, msg, msglen, &numbytes))
        || !TEST_size_t_eq(numbytes, msglen))
        goto err;

    SSL_handle_events(listener);
    if (!TEST_true(SSL_read_ex(serverquic, buf, sizeof(buf), &numbytes))
        || !TEST_mem_eq(buf, numbytes, msg, msglen)
        || !TEST_true(SSL_write_ex(serverquic, msg, msglen, &numbytes)))
        goto err;

    SSL_handle_events(listener);
    SSL_handle_events(clientquic);

    if (!TEST_true(SSL_read_ex(clientquic, buf, sizeof(buf), &numbytes))
        || !TEST_size_t_eq(numbytes, msglen)
        || !TEST_mem_eq(buf, numbytes, msg, msglen))
        goto err;

    if (!TEST_true(qtest_shutdown_ssl(listener, clientquic)))
        goto err;

    testresult = 1;

err:
    SSL_free(clientquic);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test that we correctly handle ALPN supplied by the application
 * Test 0: ALPN is provided
 * Test 1: No ALPN is provided
 */
static int test_alpn(int idx)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    int ret;

    /*
     * Ensure we only configure ciphersuites that are available with both the
     * default and fips providers to get the same output in both cases
     */
    if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256")))
        goto err;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey,
            QTEST_FLAG_FAKE_TIME,
            &listener,
            &clientquic, NULL, NULL)))
        goto err;

    if (idx == 0) {
        /*
         * Clear the ALPN we set in qtest_create_quic_objects. We use TEST_false
         * because SSL_set_alpn_protos returns 0 for success.
         */
        if (!TEST_false(SSL_set_alpn_protos(clientquic, NULL, 0)))
            goto err;
    }

    ret = SSL_connect(clientquic);
    if (!TEST_int_le(ret, 0))
        goto err;
    if (idx == 0) {
        /* We expect an immediate error due to lack of ALPN */
        if (!TEST_int_eq(SSL_get_error(clientquic, ret), SSL_ERROR_SSL))
            goto err;
    } else {
        /* ALPN was provided so we expect the connection to succeed */
        if (!TEST_int_eq(SSL_get_error(clientquic, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
                &serverquic)))
            goto err;
    }

    testresult = 1;
err:
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test SSL_get_shutdown() behavior.
 */
static int test_get_shutdown(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey,
            QTEST_FLAG_FAKE_TIME,
            &listener, &clientquic,
            NULL, NULL))
        || !TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    if (!TEST_int_eq(SSL_get_shutdown(clientquic), 0))
        goto err;

    if (!TEST_int_eq(SSL_shutdown(clientquic), 0))
        goto err;

    if (!TEST_int_eq(SSL_get_shutdown(clientquic), SSL_SENT_SHUTDOWN))
        goto err;

    do {
        SSL_handle_events(listener);
        qtest_add_time(100);
    } while (SSL_shutdown(clientquic) == 0);

    if (!TEST_int_eq(SSL_get_shutdown(clientquic),
            SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN))
        goto err;

    testresult = 1;
err:
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);

    return testresult;
}

#define MAX_LOOPS 2000

/* Deliver every queued server datagram through the public injection API. */
static int inject_server_datagrams(SSL *client, BIO *network)
{
    unsigned char buf[UINT16_MAX];

    while (BIO_pending(network) > 0) {
        BIO_MSG msg = { 0 };
        size_t processed;

        msg.data = buf;
        msg.data_len = sizeof(buf);
        if (!TEST_true(BIO_recvmmsg(network, &msg, sizeof(msg), 1, 0,
                &processed))
            || !TEST_size_t_eq(processed, 1)
            || !TEST_true(SSL_inject_net_dgram(client, buf, msg.data_len,
                NULL, NULL)))
            return 0;
    }
    return 1;
}

/*
 * Inject the handshake, application data and FIN with the client rbio idle.
 * Run with a regular client, a thread-assisted client, and a thread-assisted
 * client with fake time.
 */
static int test_inject_net_dgram(int idx)
{
    const SSL_METHOD *method = OSSL_QUIC_client_method();
    SSL_CTX *cctx = NULL;
    SSL *client = NULL, *listener = NULL, *server = NULL;
    BIO *network, *idle;
    static const char msg[] = "Injected stream data";
    unsigned char buf[sizeof(msg)];
    size_t n, received = 0;
    int i, rc, err, connected = 0, result = 0;
    int flags = idx == 2 ? QTEST_FLAG_FAKE_TIME : 0;

    if (idx != 0) {
#if defined(OPENSSL_NO_QUIC_THREAD_ASSIST) || !defined(OPENSSL_THREADS)
        TEST_skip("thread-assisted mode not available");
        return 1;
#else
        method = OSSL_QUIC_client_thread_method();
#endif
    }

    if (!TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, method))
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL,
            cert, privkey, flags, &listener, &client, NULL, NULL))
        || !TEST_ptr(network = SSL_get_wbio(client))
        || !TEST_ptr(idle = BIO_new(BIO_s_dgram_mem())))
        goto end;

    /* The client still sends on the pair. The test alone reads its replies. */
    SSL_set0_rbio(client, idle);

    for (i = 0; i < MAX_LOOPS; i++) {
        if (!connected) {
            rc = SSL_connect(client);
            if (rc == 1)
                connected = 1;
            else if (!TEST_int_eq(SSL_get_error(client, rc), SSL_ERROR_WANT_READ))
                goto end;
        }
        if (!TEST_true(SSL_handle_events(listener))
            || !inject_server_datagrams(client, network))
            goto end;
        if (server == NULL)
            server = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        if (connected && server != NULL)
            break;
        qtest_add_time(1);
    }

    if (!TEST_true(connected) || !TEST_ptr(server)
        || !TEST_true(SSL_write_ex2(server, msg, sizeof(msg) - 1,
            SSL_WRITE_FLAG_CONCLUDE, &n))
        || !TEST_size_t_eq(n, sizeof(msg) - 1))
        goto end;

    for (i = 0; i < MAX_LOOPS; i++) {
        if (!TEST_true(SSL_handle_events(listener))
            || !inject_server_datagrams(client, network))
            goto end;
        rc = SSL_read_ex(client, buf + received, sizeof(buf) - received, &n);
        if (rc == 1) {
            received += n;
            if (!TEST_size_t_lt(received, sizeof(buf)))
                goto end;
        } else {
            err = SSL_get_error(client, rc);
            if (err == SSL_ERROR_ZERO_RETURN)
                break;
            if (!TEST_int_eq(err, SSL_ERROR_WANT_READ))
                goto end;
        }
        qtest_add_time(1);
    }

    if (!TEST_int_lt(i, MAX_LOOPS)
        || !TEST_mem_eq(buf, received, msg, sizeof(msg) - 1))
        goto end;
    result = 1;
end:
    SSL_free(server);
    SSL_free(listener);
    SSL_free(client);
    SSL_CTX_free(cctx);
    return result;
}

/*
 * Keep retrying SSL_read_ex until it succeeds or we give up. Accept a stream
 * if we don't already have one
 */
static int unreliable_client_read(SSL *clientquic, SSL **stream, void *buf,
    size_t buflen, size_t *readbytes,
    SSL *listener)
{
    int abortctr;

    /* We just do this in a loop with a sleep for simplicity */
    for (abortctr = 0; abortctr < MAX_LOOPS; abortctr++) {
        if (*stream == NULL) {
            SSL_handle_events(clientquic);
            *stream = SSL_accept_stream(clientquic, 0);
        }

        if (*stream != NULL) {
            if (SSL_read_ex(*stream, buf, buflen, readbytes))
                return 1;
            if (!TEST_int_eq(SSL_get_error(*stream, 0), SSL_ERROR_WANT_READ))
                return 0;
        }
        SSL_handle_events(listener);
        qtest_add_time(1);
        qtest_wait_for_timeout_ssl(clientquic, listener);
    }

    TEST_error("No progress made");
    return 0;
}

/* Keep retrying SSL_read_ex on a server stream until it succeeds or we give up */
static int unreliable_server_read(SSL *listener, SSL *sstream,
    void *buf, size_t buflen, size_t *readbytes,
    SSL *clientquic)
{
    int abortctr;

    /* We just do this in a loop with a sleep for simplicity */
    for (abortctr = 0; abortctr < MAX_LOOPS; abortctr++) {
        if (SSL_read_ex(sstream, buf, buflen, readbytes)
            && *readbytes > 1)
            return 1;
        SSL_handle_events(listener);
        SSL_handle_events(clientquic);
        qtest_add_time(1);
        qtest_wait_for_timeout_ssl(clientquic, listener);
    }

    TEST_error("No progress made");
    return 0;
}

/*
 * Create a connection and send data using an unreliable transport. We introduce
 * random noise to drop, delay and duplicate datagrams.
 * Test 0: Introduce random noise to datagrams
 * Test 1: As with test 0 but also split datagrams containing multiple packets
 *         into individual datagrams so that individual packets can be affected
 *         by noise - not just a whole datagram.
 */
static int test_noisy_dgram(int idx)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *stream[2] = { NULL, NULL };
    SSL *listener = NULL, *serverquic = NULL, *sstream[2] = { NULL, NULL };
    int testresult = 0;
    char *msg = "Hello world!";
    size_t msglen = strlen(msg), written, readbytes, i, j;
    unsigned char buf[80];
    int flags = QTEST_FLAG_NOISE | QTEST_FLAG_FAKE_TIME;
    QTEST_FAULT *fault = NULL;

    if (idx == 1)
        flags |= QTEST_FLAG_PACKET_SPLIT;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, flags,
            &listener,
            &clientquic, &fault, NULL)))
        goto err;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    if (!TEST_true(SSL_set_incoming_stream_policy(clientquic,
            SSL_INCOMING_STREAM_POLICY_ACCEPT,
            0))
        || !TEST_true(SSL_set_default_stream_mode(clientquic,
            SSL_DEFAULT_STREAM_MODE_NONE)))
        goto err;

    for (j = 0; j < 2; j++) {
        if (!TEST_ptr(sstream[j] = SSL_new_stream(serverquic, 0)))
            goto err;
        SSL_handle_events(listener);
        qtest_add_time(1);

        /*
         * Send data from the server to the client. Some datagrams may get
         * lost, modified, dropped or re-ordered. We repeat 20 times to ensure
         * we are sending enough datagrams for problems to be noticed.
         */
        for (i = 0; i < 20; i++) {
            if (!TEST_true(SSL_write_ex(sstream[j], msg, msglen, &written))
                || !TEST_size_t_eq(msglen, written))
                goto err;
            SSL_handle_events(listener);
            qtest_add_time(1);

            /*
             * Since the underlying BIO is now noisy we may get failures that
             * need to be retried - so we use unreliable_client_read() to
             * handle that
             */
            if (!TEST_true(unreliable_client_read(clientquic, &stream[j], buf,
                    sizeof(buf), &readbytes,
                    listener))
                || !TEST_mem_eq(msg, msglen, buf, readbytes))
                goto err;
        }

        /* Send data from the client to the server */
        for (i = 0; i < 20; i++) {
            if (!TEST_true(SSL_write_ex(stream[j], (unsigned char *)msg,
                    msglen, &written))
                || !TEST_size_t_eq(msglen, written))
                goto err;

            SSL_handle_events(listener);
            qtest_add_time(1);

            /*
             * Since the underlying BIO is now noisy we may get failures that
             * need to be retried - so we use unreliable_server_read() to
             * handle that
             */
            if (!TEST_true(unreliable_server_read(listener, sstream[j], buf,
                    sizeof(buf), &readbytes, clientquic))
                || !TEST_mem_eq(msg, msglen, buf, readbytes))
                goto err;
        }
    }

    testresult = 1;
err:
    SSL_free(sstream[0]);
    SSL_free(sstream[1]);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(stream[0]);
    SSL_free(stream[1]);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);
    qtest_fault_free(fault);

    return testresult;
}

/*
 * Create a connection and send some big data using a transport with limited bandwidth.
 */

#define TEST_TRANSFER_DATA_SIZE (2 * 1024 * 1024) /* 2 MBytes */
#define TEST_SINGLE_WRITE_SIZE (16 * 1024) /* 16 kBytes */
#define TEST_BW_LIMIT 1000 /* 1000 Bytes/ms */
static int test_bw_limit(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    unsigned char *msg = NULL, *recvbuf = NULL;
    size_t sendlen = TEST_TRANSFER_DATA_SIZE;
    size_t recvlen = TEST_TRANSFER_DATA_SIZE;
    size_t written, readbytes;
    int flags = QTEST_FLAG_NOISE | QTEST_FLAG_FAKE_TIME;
    QTEST_FAULT *fault = NULL;
    uint64_t real_bw;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, flags,
            &listener,
            &clientquic, &fault, NULL)))
        goto err;

    if (!TEST_ptr(msg = OPENSSL_zalloc(TEST_SINGLE_WRITE_SIZE))
        || !TEST_ptr(recvbuf = OPENSSL_zalloc(TEST_SINGLE_WRITE_SIZE)))
        goto err;

    /* Set BW to 1000 Bytes/ms -> 1MByte/s both ways */
    if (!TEST_true(qtest_fault_set_bw_limit(fault, 1000, 1000, 0)))
        goto err;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    qtest_start_stopwatch();

    while (recvlen > 0) {
        qtest_add_time(1);

        if (sendlen > 0) {
            if (!SSL_write_ex(clientquic, msg,
                    sendlen > TEST_SINGLE_WRITE_SIZE ? TEST_SINGLE_WRITE_SIZE
                                                     : sendlen,
                    &written)) {
                TEST_info("Retrying to send: %zu", sendlen);
                if (!TEST_int_eq(SSL_get_error(clientquic, 0), SSL_ERROR_WANT_WRITE))
                    goto err;
            } else {
                sendlen -= written;
                TEST_info("Remaining to send: %zu", sendlen);
            }
        } else {
            SSL_handle_events(clientquic);
        }

        if (SSL_read_ex(serverquic, recvbuf,
                recvlen > TEST_SINGLE_WRITE_SIZE ? TEST_SINGLE_WRITE_SIZE
                                                 : recvlen,
                &readbytes)
            && readbytes > 1) {
            recvlen -= readbytes;
            TEST_info("Remaining to recv: %zu", recvlen);
        } else {
            TEST_info("No progress on recv: %zu", recvlen);
        }
        SSL_handle_events(listener);
    }
    real_bw = TEST_TRANSFER_DATA_SIZE / qtest_get_stopwatch_time();

    TEST_info("BW limit: %d Bytes/ms Real bandwidth reached: %llu Bytes/ms",
        TEST_BW_LIMIT, (unsigned long long)real_bw);

    if (!TEST_uint64_t_lt(real_bw, TEST_BW_LIMIT))
        goto err;

    testresult = 1;
err:
    OPENSSL_free(msg);
    OPENSSL_free(recvbuf);
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);
    qtest_fault_free(fault);

    return testresult;
}

enum {
    TPARAM_OP_DUP,
    TPARAM_OP_DROP,
    TPARAM_OP_INJECT,
    TPARAM_OP_INJECT_TWICE,
    TPARAM_OP_INJECT_RAW,
    TPARAM_OP_DROP_INJECT,
    TPARAM_OP_MUTATE
};

/* clang-format off */
#define TPARAM_CHECK_DUP(name, reason) \
    { QUIC_TPARAM_##name, TPARAM_OP_DUP, (reason) }
#define TPARAM_CHECK_DROP(name, reason) \
    { QUIC_TPARAM_##name, TPARAM_OP_DROP, (reason) }
#define TPARAM_CHECK_INJECT(name, buf, buf_len, reason) \
    { QUIC_TPARAM_##name, TPARAM_OP_INJECT, (reason),   \
        (buf), (buf_len) }
#define TPARAM_CHECK_INJECT_A(name, buf, reason) \
    TPARAM_CHECK_INJECT(name, buf, sizeof(buf), reason)
#define TPARAM_CHECK_DROP_INJECT(name, buf, buf_len, reason) \
    { QUIC_TPARAM_##name, TPARAM_OP_DROP_INJECT, (reason),   \
        (buf), (buf_len) }
#define TPARAM_CHECK_DROP_INJECT_A(name, buf, reason) \
    TPARAM_CHECK_DROP_INJECT(name, buf, sizeof(buf), reason)
#define TPARAM_CHECK_INJECT_TWICE(name, buf, buf_len, reason) \
    { QUIC_TPARAM_##name, TPARAM_OP_INJECT_TWICE, (reason),   \
        (buf), (buf_len) }
#define TPARAM_CHECK_INJECT_TWICE_A(name, buf, reason) \
    TPARAM_CHECK_INJECT_TWICE(name, buf, sizeof(buf), reason)
#define TPARAM_CHECK_INJECT_RAW(buf, buf_len, reason) \
    { 0, TPARAM_OP_INJECT_RAW, (reason),              \
        (buf), (buf_len) }
#define TPARAM_CHECK_INJECT_RAW_A(buf, reason) \
    TPARAM_CHECK_INJECT_RAW(buf, sizeof(buf), reason)
#define TPARAM_CHECK_MUTATE(name, reason) \
    { QUIC_TPARAM_##name, TPARAM_OP_MUTATE, (reason) }
#define TPARAM_CHECK_INT(name, reason)                   \
    TPARAM_CHECK_DROP_INJECT(name, NULL, 0, reason),     \
    TPARAM_CHECK_DROP_INJECT_A(name, bogus_int, reason), \
    TPARAM_CHECK_DROP_INJECT_A(name, int_with_trailer, reason)
/* clang-format on */

struct tparam_test {
    uint64_t id;
    int op;
    const char *expect_fail; /* substring to expect in reason */
    const void *buf;
    size_t buf_len;
};

static const unsigned char disable_active_migration_1[] = {
    0x00
};

static const unsigned char malformed_stateless_reset_token_1[] = {
    0x02, 0xff
};

static const unsigned char malformed_stateless_reset_token_2[] = {
    0x01
};

static const unsigned char malformed_stateless_reset_token_3[15] = { 0 };

static const unsigned char malformed_stateless_reset_token_4[17] = { 0 };

static const unsigned char malformed_preferred_addr_1[] = {
    0x0d, 0xff
};

static const unsigned char malformed_preferred_addr_2[42] = {
    0x0d, 0x28 /* too short */
};

static const unsigned char malformed_preferred_addr_3[64] = {
    0x0d, 0x3e /* too long */
};

static const unsigned char malformed_preferred_addr_4[] = {
    /* TPARAM too short for CID length indicated */
    0x0d, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x55,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static const unsigned char malformed_unknown_1[] = {
    0xff
};

static const unsigned char malformed_unknown_2[] = {
    0x55, 0x55
};

static const unsigned char malformed_unknown_3[] = {
    0x55, 0x55, 0x01
};

static const unsigned char ack_delay_exp[] = {
    0x03
};

static const unsigned char stateless_reset_token[16] = { 0x42 };

static const unsigned char preferred_addr[] = {
    0x44, 0x44, 0x44, 0x44,
    0x55, 0x55,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x77, 0x77,
    0x02, 0xAA, 0xBB,
    0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99,
    0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99
};

static const unsigned char long_cid[21] = { 0x42 };

static const unsigned char excess_ack_delay_exp[] = {
    0x15
};

static const unsigned char excess_max_ack_delay[] = {
    0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00
};

static const unsigned char excess_initial_max_streams[] = {
    0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

static const unsigned char undersize_udp_payload_size[] = {
    0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xaf
};

static const unsigned char undersize_active_conn_id_limit[] = {
    0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

static const unsigned char bogus_int[9] = { 0 };

static const unsigned char int_with_trailer[2] = { 0x01 };

#define QUIC_TPARAM_UNKNOWN_1 0xf1f1

/* clang-format off */
static const struct tparam_test tparam_tests[] = {
    TPARAM_CHECK_DUP(ORIG_DCID,
                     "ORIG_DCID appears multiple times"),
    TPARAM_CHECK_DUP(INITIAL_SCID,
                     "INITIAL_SCID appears multiple times"),
    TPARAM_CHECK_DUP(INITIAL_MAX_DATA,
                     "INITIAL_MAX_DATA appears multiple times"),
    TPARAM_CHECK_DUP(INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                     "INITIAL_MAX_STREAM_DATA_BIDI_LOCAL appears multiple times"),
    TPARAM_CHECK_DUP(INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                     "INITIAL_MAX_STREAM_DATA_BIDI_REMOTE appears multiple times"),
    TPARAM_CHECK_DUP(INITIAL_MAX_STREAM_DATA_UNI,
                     "INITIAL_MAX_STREAM_DATA_UNI appears multiple times"),
    TPARAM_CHECK_DUP(INITIAL_MAX_STREAMS_BIDI,
                     "INITIAL_MAX_STREAMS_BIDI appears multiple times"),
    TPARAM_CHECK_DUP(INITIAL_MAX_STREAMS_UNI,
                     "INITIAL_MAX_STREAMS_UNI appears multiple times"),
    TPARAM_CHECK_DUP(MAX_IDLE_TIMEOUT,
                     "MAX_IDLE_TIMEOUT appears multiple times"),
    TPARAM_CHECK_DUP(MAX_UDP_PAYLOAD_SIZE,
                     "MAX_UDP_PAYLOAD_SIZE appears multiple times"),
    TPARAM_CHECK_DUP(ACTIVE_CONN_ID_LIMIT,
                     "ACTIVE_CONN_ID_LIMIT appears multiple times"),
    TPARAM_CHECK_DUP(DISABLE_ACTIVE_MIGRATION,
                     "DISABLE_ACTIVE_MIGRATION appears multiple times"),

    TPARAM_CHECK_DROP(INITIAL_SCID,
                      "INITIAL_SCID was not sent but is required"),
    TPARAM_CHECK_DROP(ORIG_DCID,
                      "ORIG_DCID was not sent but is required"),

    TPARAM_CHECK_DROP_INJECT_A(DISABLE_ACTIVE_MIGRATION, disable_active_migration_1,
                               "DISABLE_ACTIVE_MIGRATION is malformed"),
    TPARAM_CHECK_INJECT(UNKNOWN_1, NULL, 0,
                        NULL),
    TPARAM_CHECK_INJECT_RAW_A(malformed_stateless_reset_token_1,
                              "STATELESS_RESET_TOKEN is malformed"),
    TPARAM_CHECK_INJECT_A(STATELESS_RESET_TOKEN,
                          malformed_stateless_reset_token_2,
                          "STATELESS_RESET_TOKEN is malformed"),
    TPARAM_CHECK_INJECT_A(STATELESS_RESET_TOKEN,
                          malformed_stateless_reset_token_3,
                          "STATELESS_RESET_TOKEN is malformed"),
    TPARAM_CHECK_INJECT_A(STATELESS_RESET_TOKEN,
                          malformed_stateless_reset_token_4,
                          "STATELESS_RESET_TOKEN is malformed"),
    TPARAM_CHECK_INJECT(STATELESS_RESET_TOKEN,
                        NULL, 0,
                        "STATELESS_RESET_TOKEN is malformed"),
    TPARAM_CHECK_INJECT_RAW_A(malformed_preferred_addr_1,
                              "PREFERRED_ADDR is malformed"),
    TPARAM_CHECK_INJECT_RAW_A(malformed_preferred_addr_2,
                              "PREFERRED_ADDR is malformed"),
    TPARAM_CHECK_INJECT_RAW_A(malformed_preferred_addr_3,
                              "PREFERRED_ADDR is malformed"),
    TPARAM_CHECK_INJECT_RAW_A(malformed_preferred_addr_4,
                              "PREFERRED_ADDR is malformed"),
    TPARAM_CHECK_INJECT_RAW_A(malformed_unknown_1,
                              "bad transport parameter"),
    TPARAM_CHECK_INJECT_RAW_A(malformed_unknown_2,
                              "bad transport parameter"),
    TPARAM_CHECK_INJECT_RAW_A(malformed_unknown_3,
                              "bad transport parameter"),

    TPARAM_CHECK_INJECT_A(ACK_DELAY_EXP, excess_ack_delay_exp,
                          "ACK_DELAY_EXP is malformed"),
    TPARAM_CHECK_INJECT_A(MAX_ACK_DELAY, excess_max_ack_delay,
                          "MAX_ACK_DELAY is malformed"),
    TPARAM_CHECK_DROP_INJECT_A(INITIAL_MAX_STREAMS_BIDI, excess_initial_max_streams,
                               "INITIAL_MAX_STREAMS_BIDI is malformed"),
    TPARAM_CHECK_DROP_INJECT_A(INITIAL_MAX_STREAMS_UNI, excess_initial_max_streams,
                               "INITIAL_MAX_STREAMS_UNI is malformed"),

    TPARAM_CHECK_DROP_INJECT_A(MAX_UDP_PAYLOAD_SIZE, undersize_udp_payload_size,
                               "MAX_UDP_PAYLOAD_SIZE is malformed"),
    TPARAM_CHECK_DROP_INJECT_A(ACTIVE_CONN_ID_LIMIT, undersize_active_conn_id_limit,
                               "ACTIVE_CONN_ID_LIMIT is malformed"),

    TPARAM_CHECK_INJECT_TWICE_A(ACK_DELAY_EXP, ack_delay_exp,
                                "ACK_DELAY_EXP appears multiple times"),
    TPARAM_CHECK_INJECT_TWICE_A(MAX_ACK_DELAY, ack_delay_exp,
                                "MAX_ACK_DELAY appears multiple times"),
    TPARAM_CHECK_INJECT_TWICE_A(STATELESS_RESET_TOKEN, stateless_reset_token,
                                "STATELESS_RESET_TOKEN appears multiple times"),
    TPARAM_CHECK_INJECT_TWICE_A(PREFERRED_ADDR, preferred_addr,
                                "PREFERRED_ADDR appears multiple times"),

    TPARAM_CHECK_MUTATE(ORIG_DCID,
                        "ORIG_DCID does not match expected value"),
    TPARAM_CHECK_MUTATE(INITIAL_SCID,
                        "INITIAL_SCID does not match expected value"),

    TPARAM_CHECK_DROP_INJECT_A(ORIG_DCID, long_cid,
                               "ORIG_DCID is malformed"),
    TPARAM_CHECK_DROP_INJECT_A(INITIAL_SCID, long_cid,
                               "INITIAL_SCID is malformed"),

    TPARAM_CHECK_INT(INITIAL_MAX_DATA,
                     "INITIAL_MAX_DATA is malformed"),
    TPARAM_CHECK_INT(INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                     "INITIAL_MAX_STREAM_DATA_BIDI_LOCAL is malformed"),
    TPARAM_CHECK_INT(INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                     "INITIAL_MAX_STREAM_DATA_BIDI_REMOTE is malformed"),
    TPARAM_CHECK_INT(INITIAL_MAX_STREAM_DATA_UNI,
                     "INITIAL_MAX_STREAM_DATA_UNI is malformed"),
    TPARAM_CHECK_INT(ACK_DELAY_EXP,
                     "ACK_DELAY_EXP is malformed"),
    TPARAM_CHECK_INT(MAX_ACK_DELAY,
                     "MAX_ACK_DELAY is malformed"),
    TPARAM_CHECK_INT(INITIAL_MAX_STREAMS_BIDI,
                     "INITIAL_MAX_STREAMS_BIDI is malformed"),
    TPARAM_CHECK_INT(INITIAL_MAX_STREAMS_UNI,
                     "INITIAL_MAX_STREAMS_UNI is malformed"),
    TPARAM_CHECK_INT(MAX_IDLE_TIMEOUT,
                     "MAX_IDLE_TIMEOUT is malformed"),
    TPARAM_CHECK_INT(MAX_UDP_PAYLOAD_SIZE,
                     "MAX_UDP_PAYLOAD_SIZE is malformed"),
    TPARAM_CHECK_INT(ACTIVE_CONN_ID_LIMIT,
                     "ACTIVE_CONN_ID_LIMIT is malformed"),
};
/* clang-format on */

struct tparam_ctx {
    const struct tparam_test *t;
};

static int tparam_handle(struct tparam_ctx *ctx,
    uint64_t id, unsigned char *data,
    size_t data_len,
    WPACKET *wpkt)
{
    const struct tparam_test *t = ctx->t;

    switch (t->op) {
    case TPARAM_OP_DUP:
        if (!TEST_ptr(ossl_quic_wire_encode_transport_param_bytes(wpkt, id,
                data, data_len)))
            return 0;

        /*
         * If this is the matching ID, write it again, duplicating the TPARAM.
         */
        if (id == t->id
            && !TEST_ptr(ossl_quic_wire_encode_transport_param_bytes(wpkt, id,
                data, data_len)))
            return 0;

        return 1;

    case TPARAM_OP_DROP:
    case TPARAM_OP_DROP_INJECT:
        /* Pass through unless ID matches. */
        if (id != t->id
            && !TEST_ptr(ossl_quic_wire_encode_transport_param_bytes(wpkt, id,
                data, data_len)))
            return 0;

        return 1;

    case TPARAM_OP_INJECT:
    case TPARAM_OP_INJECT_TWICE:
    case TPARAM_OP_INJECT_RAW:
        /* Always pass through. */
        if (!TEST_ptr(ossl_quic_wire_encode_transport_param_bytes(wpkt, id,
                data, data_len)))
            return 0;

        return 1;

    case TPARAM_OP_MUTATE:
        if (id == t->id) {
            if (!TEST_size_t_gt(data_len, 0))
                return 0;

            data[0] ^= 1;
        }

        if (!TEST_ptr(ossl_quic_wire_encode_transport_param_bytes(wpkt, id,
                data, data_len)))
            return 0;

        if (id == t->id)
            data[0] ^= 1;

        return 1;

    default:
        return 0;
    }
}

static int tparam_on_enc_ext(QTEST_FAULT *qtf, QTEST_ENCRYPTED_EXTENSIONS *ee,
    size_t ee_len, void *arg)
{
    int rc = 0;
    struct tparam_ctx *ctx = arg;
    PACKET pkt = { 0 };
    WPACKET wpkt;
    int have_wpkt = 0;
    BUF_MEM *old_bufm = NULL, *new_bufm = NULL;
    unsigned char *tp_p;
    size_t tp_len, written, old_len, eb_len;
    uint64_t id;

    if (!TEST_ptr(old_bufm = BUF_MEM_new()))
        goto err;

    /*
     * Delete transport parameters TLS extension and capture the contents of the
     * extension which was removed.
     */
    if (!TEST_true(qtest_fault_delete_extension(qtf, TLSEXT_TYPE_quic_transport_parameters,
            ee->extensions, &ee->extensionslen,
            old_bufm)))
        goto err;

    if (!TEST_true(PACKET_buf_init(&pkt, (unsigned char *)old_bufm->data, old_bufm->length))
        || !TEST_ptr(new_bufm = BUF_MEM_new())
        || !TEST_true(WPACKET_init(&wpkt, new_bufm)))
        goto err;

    have_wpkt = 1;

    /*
     * Open transport parameters TLS extension:
     *
     *   u16  Extension ID (quic_transport_parameters)
     *   u16  Extension Data Length
     *   ...  Extension Data
     *
     */
    if (!TEST_true(WPACKET_put_bytes_u16(&wpkt,
            TLSEXT_TYPE_quic_transport_parameters))
        || !TEST_true(WPACKET_start_sub_packet_u16(&wpkt)))
        goto err;

    for (; PACKET_remaining(&pkt) > 0;) {
        tp_p = (unsigned char *)ossl_quic_wire_decode_transport_param_bytes(&pkt,
            &id,
            &tp_len);
        if (!TEST_ptr(tp_p)) {
            TEST_mem_eq(PACKET_data(&pkt), PACKET_remaining(&pkt), NULL, 0);
            goto err;
        }

        if (!TEST_true(tparam_handle(ctx, id, tp_p, tp_len, &wpkt)))
            goto err;
    }

    if (ctx->t->op == TPARAM_OP_INJECT || ctx->t->op == TPARAM_OP_DROP_INJECT
        || ctx->t->op == TPARAM_OP_INJECT_TWICE) {
        if (!TEST_ptr(ossl_quic_wire_encode_transport_param_bytes(&wpkt, ctx->t->id,
                ctx->t->buf,
                ctx->t->buf_len)))
            goto err;

        if (ctx->t->op == TPARAM_OP_INJECT_TWICE
            && !TEST_ptr(ossl_quic_wire_encode_transport_param_bytes(&wpkt, ctx->t->id,
                ctx->t->buf,
                ctx->t->buf_len)))
            goto err;
    } else if (ctx->t->op == TPARAM_OP_INJECT_RAW) {
        if (!TEST_true(WPACKET_memcpy(&wpkt, ctx->t->buf, ctx->t->buf_len)))
            goto err;
    }

    if (!TEST_true(WPACKET_close(&wpkt))) /* end extension data, set length */
        goto err;

    if (!TEST_true(WPACKET_get_total_written(&wpkt, &written)))
        goto err;

    WPACKET_finish(&wpkt);
    have_wpkt = 0;

    /*
     * Append the constructed extension blob to the extension block.
     */
    old_len = ee->extensionslen;

    if (!qtest_fault_resize_message(qtf, ee->extensionslen + written))
        goto err;

    memcpy(ee->extensions + old_len, new_bufm->data, written);

    /* Fixup the extension block header (u16 length of entire block). */
    eb_len = (((uint16_t)ee->extensions[0]) << 8) + (uint16_t)ee->extensions[1];
    eb_len += written;
    ee->extensions[0] = (unsigned char)((eb_len >> 8) & 0xFF);
    ee->extensions[1] = (unsigned char)(eb_len & 0xFF);

    rc = 1;
err:
    if (have_wpkt)
        WPACKET_cleanup(&wpkt);
    BUF_MEM_free(old_bufm);
    BUF_MEM_free(new_bufm);
    return rc;
}

static int test_tparam(int idx)
{
    int testresult = 0;
    SSL_CTX *c_ctx = NULL;
    SSL *c_ssl = NULL, *listener = NULL, *s_ssl = NULL;
    QTEST_FAULT *qtf = NULL;
    struct tparam_ctx ctx = { 0 };

    ctx.t = &tparam_tests[idx];

    if (!TEST_ptr(c_ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method())))
        goto err;

    if (!TEST_true(qtest_create_quic_objects_ex(libctx, c_ctx, NULL, cert,
            privkey, 0, &listener,
            &c_ssl, &qtf, NULL)))
        goto err;

    if (!TEST_true(qtest_fault_set_hand_enc_ext_listener(qtf, tparam_on_enc_ext,
            &ctx)))
        goto err;

    if (!TEST_true(qtest_create_quic_connection_ssl_ex(listener, c_ssl, &s_ssl,
            ctx.t->expect_fail != NULL)))
        goto err;

    if (ctx.t->expect_fail != NULL) {
        SSL_CONN_CLOSE_INFO info = { 0 };

        if (!TEST_true(SSL_get_conn_close_info(c_ssl, &info, sizeof(info))))
            goto err;

        if (!TEST_true((info.flags & SSL_CONN_CLOSE_FLAG_TRANSPORT) != 0)
            || !TEST_uint64_t_eq(info.error_code, OSSL_QUIC_ERR_TRANSPORT_PARAMETER_ERROR)
            || !TEST_ptr(strstr(info.reason, ctx.t->expect_fail))) {
            TEST_error("expected connection closure information mismatch"
                       " during TPARAM test: flags=%llu ec=%llu reason='%s'",
                (unsigned long long)info.flags,
                (unsigned long long)info.error_code,
                info.reason);
            goto err;
        }
    }

    testresult = 1;
err:
    if (!testresult) {
        if (ctx.t->expect_fail != NULL)
            TEST_info("failed during test for id=%llu, op=%d, bl=%zu, "
                      "expected failure='%s'",
                (unsigned long long)ctx.t->id,
                ctx.t->op, ctx.t->buf_len, ctx.t->expect_fail);
        else
            TEST_info("failed during test for id=%llu, op=%d, bl=%zu",
                (unsigned long long)ctx.t->id, ctx.t->op, ctx.t->buf_len);
    }

    SSL_free(s_ssl);
    SSL_free(listener);
    SSL_free(c_ssl);
    SSL_CTX_free(c_ctx);
    qtest_fault_free(qtf);
    return testresult;
}

static int new_called = 0;
static SSL *cbssl = NULL;

static int new_session_cb(SSL *ssl, SSL_SESSION *sess)
{
    new_called++;
    /*
     * Remember the SSL ref we were called with. No need to up-ref this. It
     * should remain valid for the duration of the test.
     */
    cbssl = ssl;
    /*
     * sess has been up-refed for us, but we don't actually need it so free it
     * immediately.
     */
    SSL_SESSION_free(sess);
    return 1;
}

/* Test using a new_session_cb with a QUIC SSL object works as expected */
static int test_session_cb(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;

    if (!TEST_ptr(cctx))
        goto err;

    new_called = 0;
    cbssl = NULL;
    SSL_CTX_sess_set_new_cb(cctx, new_session_cb);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);

    if (!TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey,
            QTEST_FLAG_FAKE_TIME,
            &listener, &clientquic,
            NULL, NULL)))
        goto err;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    /* Process the pending NewSessionTickets */
    if (!TEST_true(SSL_handle_events(clientquic)))
        goto err;

    if (!TEST_int_eq(SSL_shutdown(clientquic), 0))
        goto err;

    /*
     * Check the callback was called twice (we expect 2 tickets), and with the
     * correct SSL reference
     */
    if (!TEST_int_eq(new_called, 2)
        || !TEST_ptr_eq(clientquic, cbssl))
        goto err;

    testresult = 1;
err:
    cbssl = NULL;
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);

    return testresult;
}

static SSL *gen_sid_expected_ssl = NULL;
static int gen_sid_called = 0;
static int gen_sid_arg_error = 0;
static int gen_sid_idx = -1;
static const char gen_sid_marker[] = "gen-sid-marker";

static int generate_session_id_user_ssl(SSL *ssl, unsigned char *id,
    unsigned int *id_len)
{
    unsigned int i;

    gen_sid_called++;
    if (ssl != gen_sid_expected_ssl
        || !SSL_is_quic(ssl)
        || SSL_get_ex_data(ssl, gen_sid_idx) != (void *)gen_sid_marker) {
        gen_sid_arg_error = 1;
        return 0;
    }

    if (*id_len == 0)
        return 0;
    for (i = 0; i < *id_len; i++)
        id[i] = (unsigned char)(0xa0 + i);
    return !SSL_has_matching_session_id(ssl, id, *id_len);
}

/*
 * generate_session_id must be invoked with the SSL the application holds,
 * not the inner handshake-layer object. Ordinary TLS 1.3 QUIC handshake
 * tickets reach the callback after tls_finish_handshake() clears
 * ticket_expected; no explicit extra ticket is required.
 */
static int test_generate_session_id_user_ssl(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    int testresult = 0;
    int ret, i;

    if (gen_sid_idx < 0) {
        gen_sid_idx = SSL_get_ex_new_index(0, "gen sid", NULL, NULL, NULL);
        if (!TEST_int_ge(gen_sid_idx, 0))
            return 0;
    }

    gen_sid_called = 0;
    gen_sid_arg_error = 0;
    gen_sid_expected_ssl = NULL;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    /* Send ClientHello and server retry */
    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    serverssl = SSL_accept_connection(qlistener, 0);
    if (!TEST_ptr(serverssl) || !TEST_false(SSL_is_init_finished(serverssl)))
        goto err;

    gen_sid_expected_ssl = serverssl;
    if (!TEST_true(SSL_set_ex_data(serverssl, gen_sid_idx,
            (void *)gen_sid_marker))
        || !TEST_true(SSL_set_generate_session_id(serverssl,
            generate_session_id_user_ssl)))
        goto err;

    if (!TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto err;

    /*
     * Ordinary TLS 1.3 tickets are constructed after the handshake finishes.
     * Drive both endpoints until the callback has run; do not request an
     * extra ticket.
     */
    for (i = 0; i < 20 && gen_sid_called == 0; i++) {
        if (!TEST_true(SSL_handle_events(serverssl))
            || !TEST_true(SSL_handle_events(clientssl)))
            goto err;
    }

    if (!TEST_int_gt(gen_sid_called, 0) || !TEST_int_eq(gen_sid_arg_error, 0))
        goto err;

    testresult = 1;
err:
    gen_sid_expected_ssl = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_domain_flags(void)
{
    int testresult = 0;
    SSL_CTX *ctx = NULL;
    SSL *inherited_domain = NULL, *domain = NULL, *listener = NULL;
    SSL *listener_conn = NULL;
    SSL *other_conn = NULL;
    uint64_t domain_flags = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method()))
        || !TEST_true(SSL_CTX_get_domain_flags(ctx, &domain_flags))
        || !TEST_uint64_t_ne(domain_flags, 0)
        || !TEST_uint64_t_ne(domain_flags & (SSL_DOMAIN_FLAG_SINGLE_THREAD | SSL_DOMAIN_FLAG_MULTI_THREAD), 0)
        || !TEST_uint64_t_ne(domain_flags & SSL_DOMAIN_FLAG_LEGACY_BLOCKING, 0)
        || !TEST_true(SSL_CTX_set_domain_flags(ctx, SSL_DOMAIN_FLAG_MULTI_THREAD))
        || !TEST_true(SSL_CTX_get_domain_flags(ctx, &domain_flags))
        || !TEST_uint64_t_eq(domain_flags, SSL_DOMAIN_FLAG_MULTI_THREAD)
        || !TEST_ptr(inherited_domain = SSL_new_domain(ctx, 0))
        || !TEST_true(SSL_get_domain_flags(inherited_domain, &domain_flags))
        || !TEST_uint64_t_eq(domain_flags, SSL_DOMAIN_FLAG_MULTI_THREAD)
        || !TEST_ptr(domain = SSL_new_domain(ctx,
                         SSL_DOMAIN_FLAG_SINGLE_THREAD))
        || !TEST_true(SSL_get_domain_flags(domain, &domain_flags))
        || !TEST_uint64_t_eq(domain_flags, SSL_DOMAIN_FLAG_SINGLE_THREAD)
        || !TEST_true(other_conn = SSL_new(ctx))
        || !TEST_true(SSL_get_domain_flags(other_conn, &domain_flags))
        || !TEST_uint64_t_eq(domain_flags, SSL_DOMAIN_FLAG_MULTI_THREAD)
        || !TEST_true(SSL_is_domain(domain))
        || !TEST_false(SSL_is_domain(other_conn))
        || !TEST_ptr_eq(SSL_get0_domain(domain), domain)
        || !TEST_ptr_null(SSL_get0_domain(other_conn))
        || !TEST_ptr(listener = SSL_new_listener_from(domain, 0))
        || !TEST_true(SSL_is_listener(listener))
        || !TEST_false(SSL_is_domain(listener))
        || !TEST_ptr_eq(SSL_get0_domain(listener), domain)
        || !TEST_ptr_eq(SSL_get0_listener(listener), listener)
        || !TEST_true(SSL_get_domain_flags(listener, &domain_flags))
        || !TEST_uint64_t_eq(domain_flags, SSL_DOMAIN_FLAG_SINGLE_THREAD)
        || !TEST_ptr(listener_conn = SSL_new_from_listener(listener, 0))
        || !TEST_ptr_eq(SSL_get0_domain(listener_conn), domain)
        || !TEST_ptr_eq(SSL_get0_listener(listener_conn), listener)
        || !TEST_true(SSL_get_domain_flags(listener_conn, &domain_flags))
        || !TEST_uint64_t_eq(domain_flags, SSL_DOMAIN_FLAG_SINGLE_THREAD))
        goto err;

    testresult = 1;
err:
    SSL_free(listener_conn);
    SSL_free(listener);
    SSL_free(domain);
    SSL_free(inherited_domain);
    SSL_free(other_conn);
    SSL_CTX_free(ctx);
    return testresult;
}

/*
 * Test that calling SSL_handle_events() early behaves as expected
 */
static int test_early_ticks(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    int testresult = 0;
    struct timeval tv;
    int inf = 0;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL, cert,
            privkey, QTEST_FLAG_FAKE_TIME,
            &listener,
            &clientquic, NULL, NULL)))
        goto err;

    if (!TEST_true(SSL_in_before(clientquic)))
        goto err;

    if (!TEST_true(SSL_handle_events(clientquic)))
        goto err;

    if (!TEST_true(SSL_get_event_timeout(clientquic, &tv, &inf))
        || !TEST_true(inf))
        goto err;

    if (!TEST_false(SSL_has_pending(clientquic))
        || !TEST_int_eq(SSL_pending(clientquic), 0))
        goto err;

    if (!TEST_true(SSL_in_before(clientquic)))
        goto err;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;

    if (!TEST_false(SSL_in_before(clientquic)))
        goto err;

    testresult = 1;
err:
    SSL_free(clientquic);
    SSL_CTX_free(cctx);
    SSL_free(serverquic);
    SSL_free(listener);
    return testresult;
}

static int select_alpn(SSL *ssl, const unsigned char **out,
    unsigned char *out_len, const unsigned char *in,
    unsigned int in_len, void *arg)
{
    static unsigned char alpn[] = { 8, 'o', 's', 's', 'l', 't', 'e', 's', 't' };

    if (SSL_select_next_proto((unsigned char **)out, out_len, alpn, sizeof(alpn),
            in, in_len)
        == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static SSL_CTX *create_client_ctx(void)
{
    SSL_CTX *ssl_ctx;

    if (!TEST_ptr(ssl_ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method()))) {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = NULL;
    }

    return ssl_ctx;
}

static SSL_CTX *create_server_ctx(void)
{
    SSL_CTX *ssl_ctx;

    if (!TEST_ptr(ssl_ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method()))
        || !TEST_true(SSL_CTX_use_certificate_file(ssl_ctx, cert, SSL_FILETYPE_PEM))
        || !TEST_true(SSL_CTX_use_PrivateKey_file(ssl_ctx, privkey, SSL_FILETYPE_PEM))) {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = NULL;
    } else {
        SSL_CTX_set_alpn_select_cb(ssl_ctx, select_alpn, NULL);
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);
    }

    return ssl_ctx;
}

static BIO_ADDR *create_addr(struct in_addr *ina, short int port)
{
    BIO_ADDR *addr = NULL;

    if (!TEST_ptr(addr = BIO_ADDR_new()))
        return NULL;

    if (!TEST_true(BIO_ADDR_rawmake(addr, AF_INET, ina, sizeof(struct in_addr),
            htons(port)))) {
        BIO_ADDR_free(addr);
        return NULL;
    }

    return addr;
}

#if OPENSSL_USE_IPV6
static BIO_ADDR *create_addr6(struct in6_addr *ina, short int port)
{
    BIO_ADDR *addr = NULL;

    if (!TEST_ptr(addr = BIO_ADDR_new()))
        return NULL;

    if (!TEST_true(BIO_ADDR_rawmake(addr, AF_INET6, ina, sizeof(struct in6_addr),
            htons(port)))) {
        BIO_ADDR_free(addr);
        return NULL;
    }

    return addr;
}
#endif

static int bio_addr_bind(BIO *bio, BIO_ADDR *addr)
{
    int bio_caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR;

    if (!TEST_true(BIO_dgram_set_caps(bio, bio_caps)))
        return 0;

    if (!TEST_int_eq(BIO_dgram_set0_local_addr(bio, addr), 1))
        return 0;

    return 1;
}

static SSL *ql_create(SSL_CTX *ssl_ctx, BIO *bio)
{
    SSL *qserver;

    if (!TEST_ptr(qserver = SSL_new_listener(ssl_ctx, 0))) {
        BIO_free(bio);
        return NULL;
    }

    SSL_set_bio(qserver, bio, bio);

    if (!TEST_true(SSL_listen(qserver))) {
        SSL_free(qserver);
        return NULL;
    }

    return qserver;
}

static int qc_init(SSL *qconn, BIO_ADDR *dst_addr)
{
    static unsigned char alpn[] = { 8, 'o', 's', 's', 'l', 't', 'e', 's', 't' };

    if (!TEST_true(SSL_set1_initial_peer_addr(qconn, dst_addr)))
        return 0;

    if (!TEST_false(SSL_set_alpn_protos(qconn, alpn, sizeof(alpn))))
        return 0;

    return 1;
}

#if !defined(OPENSSL_NO_DEPRECATED_3_0)
/** @brief Set until rand_fail_bytes() has failed the 32-byte key request */
static int rand_fail_key_once;

/**
 * @brief RAND_METHOD bytes() callback that fails the token key request once.
 * RAND_bytes() returns -1 when a RAND_METHOD fails it.
 * @param buf buffer to fill with random bytes
 * @param num number of bytes requested
 * @returns -1 for the first 32-byte request while rand_fail_key_once is set,
 * otherwise the result of EVP_RAND_generate() on the test's library context
 */
static int rand_fail_bytes(unsigned char *buf, int num)
{
    if (num == 32 && rand_fail_key_once) {
        rand_fail_key_once = 0;
        return -1;
    }
    /* The test's library context, not the global one (null provider) */
    return EVP_RAND_generate(RAND_get0_public(libctx), buf, num, 0, 0, NULL, 0);
}

static int rand_fail_status(void)
{
    return 1;
}

/**
 * @brief Check that a listener fails when its token key cannot be generated.
 * A listener must not come up when the random key encrypting its address
 * validation tokens could not be generated: RAND_priv_bytes_ex() failing
 * with -1 left the key as uninitialised memory, so anyone able to guess it
 * could forge tokens.
 * @returns 1 if the test passed, 0 otherwise
 */
static int test_listener_token_key_rand_failure(void)
{
    RAND_METHOD meth = { NULL, rand_fail_bytes, NULL, NULL, rand_fail_bytes,
        rand_fail_status };
    const RAND_METHOD *saved = RAND_get_rand_method();
    SSL_CTX *sctx = NULL;
    SSL *qlistener = NULL;
    BIO *lbio = NULL, *pbio = NULL;
    int testresult = 0, listened = 0;

    if (!TEST_ptr(saved)
        || !TEST_ptr(sctx = create_server_ctx())
        || !TEST_true(BIO_new_bio_dgram_pair(&lbio, 0, &pbio, 0))
        || !TEST_true(RAND_set_rand_method(&meth)))
        goto err;

    rand_fail_key_once = 1;
    qlistener = SSL_new_listener(sctx, 0);
    if (qlistener != NULL) {
        SSL_set_bio(qlistener, lbio, lbio);
        lbio = NULL;
        listened = SSL_listen(qlistener);
    }
    /* The key request failed, and so did the listener */
    if (!TEST_false(rand_fail_key_once)
        || !TEST_false(listened))
        goto err;

    testresult = 1;
err:
    RAND_set_rand_method(saved);
    ERR_clear_error();
    SSL_free(qlistener);
    BIO_free(lbio);
    BIO_free(pbio);
    SSL_CTX_free(sctx);
    return testresult;
}
#endif /* !defined(OPENSSL_NO_DEPRECATED_3_0) */

static int test_ssl_new_from_listener(void)
{
    SSL_CTX *lctx = NULL, *sctx = NULL;
    SSL *qlistener = NULL, *qserver = NULL, *qconn = 0;
    int testresult = 0;
    int chk;
    BIO *lbio = NULL, *sbio = NULL;
    BIO_ADDR *addr = NULL;
    struct in_addr ina;

    ina.s_addr = htonl(0x1f000001);
    if (!TEST_ptr(lctx = create_server_ctx())
        || !TEST_ptr(sctx = create_server_ctx())
        || !TEST_true(BIO_new_bio_dgram_pair(&lbio, 0, &sbio, 0)))
        goto err;

    if (!TEST_ptr(addr = create_addr(&ina, 8040)))
        goto err;

    if (!TEST_true(bio_addr_bind(lbio, addr)))
        goto err;
    addr = NULL;

    if (!TEST_ptr(addr = create_addr(&ina, 4080)))
        goto err;

    if (!TEST_true(bio_addr_bind(sbio, addr)))
        goto err;
    addr = NULL;

    qlistener = ql_create(lctx, lbio);
    lbio = NULL;
    if (!TEST_ptr(qlistener))
        goto err;

    qserver = ql_create(sctx, sbio);
    sbio = NULL;
    if (!TEST_ptr(qserver))
        goto err;

    if (!TEST_ptr(qconn = SSL_new_from_listener(qlistener, 0)))
        goto err;

    if (!TEST_ptr(addr = create_addr(&ina, 4080)))
        goto err;

    chk = qc_init(qconn, addr);
    if (!TEST_true(chk))
        goto err;

    while ((chk = SSL_do_handshake(qconn)) == -1) {
        SSL_handle_events(qserver);
        SSL_handle_events(qlistener);
    }

    if (!TEST_int_gt(chk, 0)) {
        TEST_info("SSL_do_handshake() failed\n");
        goto err;
    }

    testresult = 1;
err:
    SSL_free(qconn);
    SSL_free(qlistener);
    SSL_free(qserver);
    BIO_free(lbio);
    BIO_free(sbio);
    SSL_CTX_free(sctx);
    SSL_CTX_free(lctx);
    BIO_ADDR_free(addr);

    return testresult;
}

/*
 * Verify that the SSL* received in the info callback after SSL_new_from_listener
 * is the outer QUIC connection object, not the inner TLS SSL.
 */
static SSL *new_from_listener_info_cb_ssl = NULL;

static void new_from_listener_info_cb(const SSL *ssl, int type, int val)
{
    if (type == SSL_CB_HANDSHAKE_DONE)
        new_from_listener_info_cb_ssl = (SSL *)ssl;
}

static int test_ssl_new_from_listener_user_ssl(void)
{
    SSL_CTX *lctx = NULL, *sctx = NULL;
    SSL *qlistener = NULL, *qserver = NULL, *qconn = NULL;
    BIO *lbio = NULL, *sbio = NULL;
    BIO_ADDR *addr = NULL;
    struct in_addr ina;
    int ret = 0, chk;

    ina.s_addr = htonl(0x1f000001);
    new_from_listener_info_cb_ssl = NULL;

    if (!TEST_ptr(lctx = create_server_ctx())
        || !TEST_ptr(sctx = create_server_ctx())
        || !TEST_true(BIO_new_bio_dgram_pair(&lbio, 0, &sbio, 0)))
        goto err;

    /*
     * Register an info callback on the listener CTX. The inner TLS connection
     * created by ossl_quic_new_from_listener inherits this CTX, so when the TLS
     * handshake completes it invokes the callback with user_ssl. That must be
     * qconn (the outer QUIC object), not the inner TLS SSL object.
     */
    SSL_CTX_set_info_callback(lctx, new_from_listener_info_cb);

    if (!TEST_ptr(addr = create_addr(&ina, 8041))
        || !TEST_true(bio_addr_bind(lbio, addr)))
        goto err;
    addr = NULL;

    if (!TEST_ptr(addr = create_addr(&ina, 4081))
        || !TEST_true(bio_addr_bind(sbio, addr)))
        goto err;
    addr = NULL;

    qlistener = ql_create(lctx, lbio);
    lbio = NULL;
    qserver = ql_create(sctx, sbio);
    sbio = NULL;
    if (!TEST_ptr(qlistener) || !TEST_ptr(qserver)
        || !TEST_ptr(qconn = SSL_new_from_listener(qlistener, 0))
        || !TEST_ptr(addr = create_addr(&ina, 4081))
        || !TEST_true(qc_init(qconn, addr)))
        goto err;

    while ((chk = SSL_do_handshake(qconn)) == -1) {
        SSL_handle_events(qserver);
        SSL_handle_events(qlistener);
    }

    ret = TEST_int_gt(chk, 0)
        && TEST_ptr(new_from_listener_info_cb_ssl)
        && TEST_ptr_eq(new_from_listener_info_cb_ssl, qconn);

err:
    SSL_free(qconn);
    SSL_free(qlistener);
    SSL_free(qserver);
    BIO_free(lbio);
    BIO_free(sbio);
    SSL_CTX_free(sctx);
    SSL_CTX_free(lctx);
    BIO_ADDR_free(addr);
    return ret;
}

static int test_server_method_with_ssl_new(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int ret = 0;
    unsigned long err;

    /* Create a new SSL_CTX using the QUIC server method */
    ctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method());
    if (!TEST_ptr(ctx))
        goto end;

    /* Try to create a new SSL object - this should fail */
    ssl = SSL_new(ctx);

    /* Check that SSL_new() returned NULL */
    if (!TEST_ptr_null(ssl))
        goto end;

    /* Check for the expected error */
    err = ERR_peek_error();
    if (!TEST_true(ERR_GET_LIB(err) == ERR_LIB_SSL && ERR_GET_REASON(err) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED))
        goto end;

    ret = 1;

end:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ret;
}

/* Fake clock for tests that advance QUIC time without consuming real time. */
static OSSL_TIME fake_now;

static OSSL_TIME fake_now_cb(void *arg)
{
    return fake_now;
}

static int create_quic_ssl_objects_ex(SSL_CTX *sctx, SSL_CTX *cctx,
    SSL *domain, SSL **lssl, SSL **cssl, int use_fake_time)
{
    BIO_ADDR *addr = NULL;
    struct in_addr ina;
    BIO *cbio = NULL, *sbio = NULL;
    int ret = 0;

    *cssl = *lssl = NULL;
    ina.s_addr = htonl(0x1f000001);

    if (!TEST_true(BIO_new_bio_dgram_pair(&cbio, 0, &sbio, 0)))
        goto err;

    if (!TEST_ptr(addr = create_addr(&ina, 8040)))
        goto err;

    if (!TEST_true(bio_addr_bind(sbio, addr)))
        goto err;
    addr = NULL;

    if (domain == NULL) {
        *lssl = ql_create(sctx, sbio);
        sbio = NULL;
        if (!TEST_ptr(*lssl))
            goto err;
    } else {
        if (!TEST_ptr(*lssl = SSL_new_listener_from(domain, 0)))
            goto err;
        SSL_set_bio(*lssl, sbio, sbio);
        sbio = NULL;
        if (!TEST_true(SSL_listen(*lssl)))
            goto err;
    }

    if (!TEST_ptr(*cssl = SSL_new(cctx)))
        goto err;

    if (!TEST_ptr(addr = create_addr(&ina, 8040)))
        goto err;
    if (!TEST_true(bio_addr_bind(cbio, addr)))
        goto err;

    if (!TEST_true(qc_init(*cssl, addr))) {
        addr = NULL;
        goto err;
    }
    addr = NULL;
    SSL_set_bio(*cssl, cbio, cbio);
    cbio = NULL;

    if (use_fake_time) {
        /*
         * The base value does not matter but must be nonzero, as the ACK
         * manager reads a zero packet timestamp as unset. Use real time to
         * match the clock the engines were created with.
         */
        fake_now = ossl_time_now();
        if (!TEST_true(ossl_quic_set_override_now_cb(*lssl, fake_now_cb, NULL))
            || !TEST_true(ossl_quic_set_override_now_cb(*cssl, fake_now_cb, NULL)))
            goto err;
    }

    ret = 1;

err:
    if (!ret) {
        SSL_free(*cssl);
        SSL_free(*lssl);
        *cssl = *lssl = NULL;
    }
    BIO_free(cbio);
    BIO_free(sbio);
    BIO_ADDR_free(addr);

    return ret;
}

static int create_quic_ssl_objects(SSL_CTX *sctx, SSL_CTX *cctx,
    SSL **lssl, SSL **cssl)
{
    return create_quic_ssl_objects_ex(sctx, cctx, NULL, lssl, cssl, 0);
}

static int queue_incoming_connection(SSL *qlistener, SSL *clientssl)
{
    int i, ret;

    for (i = 0; i < 5; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            return 0;

        SSL_handle_events(qlistener);
        if (SSL_get_accept_connection_queue_len(qlistener) == 1)
            break;
    }

    return TEST_size_t_eq(SSL_get_accept_connection_queue_len(qlistener), 1);
}

static SSL *listen_ex_msg_cb_ssl;
static char listen_ex_msg_cb_arg;
static unsigned int listen_ex_tls_msg_count;
static unsigned int listen_ex_quic_msg_count;
static int listen_ex_msg_cb_mismatch;

static void listen_ex_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    (void)write_p;
    (void)version;
    (void)buf;
    (void)len;

    if (ssl != listen_ex_msg_cb_ssl || arg != &listen_ex_msg_cb_arg)
        listen_ex_msg_cb_mismatch = 1;

    if (content_type == SSL3_RT_HANDSHAKE)
        ++listen_ex_tls_msg_count;

    switch (content_type) {
    case SSL3_RT_QUIC_DATAGRAM:
    case SSL3_RT_QUIC_PACKET:
    case SSL3_RT_QUIC_FRAME_FULL:
    case SSL3_RT_QUIC_FRAME_HEADER:
    case SSL3_RT_QUIC_FRAME_PADDING:
        ++listen_ex_quic_msg_count;
        break;
    default:
        break;
    }
}

static int listen_ex_rejects_new_conn(SSL *qlistener, SSL *new_conn)
{
    int ret = SSL_listen_ex(qlistener, new_conn);
    unsigned long err = ERR_get_error();
    int ok = TEST_int_eq(ret, -1)
        && TEST_int_eq(ERR_GET_REASON(err), ERR_R_PASSED_INVALID_ARGUMENT)
        && TEST_size_t_eq(SSL_get_accept_connection_queue_len(qlistener), 1);

    ERR_clear_error();
    return ok;
}

static int test_ssl_client_as_ossl_quic_method(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    SSL *testssl = NULL;
    int testresult = 0;
    int ret, i;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_method())))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    /* Calling SSL_accept() on a listener is expected to fail */
    ret = SSL_accept(qlistener);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(qlistener, ret), SSL_ERROR_SSL))
        goto err;

    /* Send ClientHello and server retry */
    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    /* We expect a server SSL object which has not yet completed its handshake */
    serverssl = SSL_accept_connection(qlistener, 0);
    if (!TEST_ptr(serverssl) || !TEST_false(SSL_is_init_finished(serverssl)))
        goto err;

    /* Call SSL_accept() and SSL_connect() until we are connected */
    if (!TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto err;

    /*
     * Now that we have used SSL_accept_connection, make sure that SSL_listen_ex
     * returns an error to us
     */
    testssl = SSL_new(cctx);
    if (!TEST_ptr(testssl))
        goto err;
    if (!TEST_int_eq(SSL_listen_ex(qlistener, testssl), -1))
        goto err;
    if (!TEST_true((ERR_GET_REASON(ERR_get_error())) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED))
        goto err;
    ERR_clear_error();

    testresult = 1;

err:
    SSL_free(serverssl);
    SSL_free(testssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int test_ssl_listen_ex(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL, *qmctx = NULL, *threadctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    SSL *domain = NULL;
    SSL *preconf = NULL, *prestream = NULL, *threadssl = NULL;
    SSL *cstream = NULL, *sstream = NULL;
    BIO *confbio = NULL;
    unsigned char buf[16], msg[] = "Hello, World!";
    size_t readbytes, written;
    uint64_t listener_domain_flags, target_domain_flags;
    uint64_t connection_domain_flags, stream_domain_flags;
    uint64_t event_handling_mode;
    long listener_mode, target_mode;
    int testresult = 0;
    int ret = 0, i;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx())
        || !TEST_true(SSL_CTX_set_domain_flags(sctx,
            SSL_DOMAIN_FLAG_MULTI_THREAD)))
        goto err;

    listener_mode = SSL_CTX_set_mode(sctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
    SSL_CTX_set_msg_callback(sctx, listen_ex_msg_cb);
    SSL_CTX_set_msg_callback_arg(sctx, &listen_ex_msg_cb_arg);

    if (!TEST_ptr(domain = SSL_new_domain(sctx,
                      SSL_DOMAIN_FLAG_MULTI_THREAD))
        || !create_quic_ssl_objects_ex(sctx, cctx, domain,
            &qlistener, &clientssl, 1))
        goto err;

    qmctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_method());
    if (!TEST_ptr(qmctx)
        || !TEST_true(SSL_CTX_set_domain_flags(qmctx,
            SSL_DOMAIN_FLAG_SINGLE_THREAD)))
        goto err;

    SSL_CTX_set_mode(qmctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    serverssl = SSL_new(qmctx);
    if (!TEST_ptr(serverssl))
        goto err;

    SSL_clear_mode(serverssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
    if (!TEST_true(SSL_set_event_handling_mode(serverssl,
            SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT)))
        goto err;
    target_mode = SSL_get_mode(serverssl);
    listen_ex_msg_cb_ssl = serverssl;
    listen_ex_tls_msg_count = 0;
    listen_ex_quic_msg_count = 0;
    listen_ex_msg_cb_mismatch = 0;

    if (!TEST_int_eq(SSL_listen_ex(NULL, serverssl), -1)
        || !TEST_true(ERR_GET_REASON(ERR_get_error())
            == ERR_R_PASSED_INVALID_ARGUMENT)
        || !TEST_int_eq(SSL_listen_ex(qlistener, serverssl), 0)
        || !queue_incoming_connection(qlistener, clientssl)
        || !TEST_true(SSL_get_domain_flags(qlistener,
            &listener_domain_flags))
        || !TEST_true(SSL_get_domain_flags(serverssl,
            &target_domain_flags))
        || !TEST_uint64_t_ne(listener_domain_flags, target_domain_flags)
        || !TEST_long_ne(listener_mode, target_mode))
        goto err;
    ERR_clear_error();

#if defined(OPENSSL_THREADS) && !defined(OPENSSL_NO_THREAD_POOL) \
    && !defined(OPENSSL_NO_QUIC_THREAD_ASSIST)
    /* Thread assistance can't be transferred to an accepted connection. */
    threadctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_method());
    if (!TEST_ptr(threadctx)
        || !TEST_true(SSL_CTX_set_domain_flags(threadctx,
            SSL_DOMAIN_FLAG_THREAD_ASSISTED | SSL_DOMAIN_FLAG_BLOCKING))
        || !TEST_ptr(threadssl = SSL_new(threadctx))
        || !listen_ex_rejects_new_conn(qlistener, threadssl))
        goto err;

    SSL_free(threadssl);
    threadssl = NULL;
#endif

    /* A connection which has already been started is not fresh. */
    if (!listen_ex_rejects_new_conn(qlistener, clientssl))
        goto err;

    /* A connection which belongs to this listener isn't standalone. */
    preconf = SSL_new_from_listener(qlistener, 0);
    if (!TEST_ptr(preconf)
        || !listen_ex_rejects_new_conn(qlistener, preconf))
        goto err;

    SSL_free(preconf);
    preconf = NULL;

    /* Network BIOs may not already be attached. */
    preconf = SSL_new(qmctx);
    if (!TEST_ptr(preconf)
        || !TEST_ptr(confbio = BIO_new(BIO_s_mem())))
        goto err;
    SSL_set_bio(preconf, confbio, confbio);
    confbio = NULL;
    if (!listen_ex_rejects_new_conn(qlistener, preconf))
        goto err;

    SSL_free(preconf);
    preconf = NULL;

    /* Streams may not already have been created. */
    preconf = SSL_new(qmctx);
    if (!TEST_ptr(preconf)
        || !TEST_ptr(prestream = SSL_new_stream(preconf,
                         SSL_STREAM_FLAG_ADVANCE))
        || !listen_ex_rejects_new_conn(qlistener, preconf))
        goto err;

    SSL_free(prestream);
    prestream = NULL;
    SSL_free(preconf);
    preconf = NULL;

    if (!TEST_int_eq(SSL_listen_ex(qlistener, serverssl), 1)
        || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(qlistener), 0)
        || !TEST_true(SSL_get_domain_flags(serverssl,
            &connection_domain_flags))
        || !TEST_uint64_t_eq(connection_domain_flags,
            listener_domain_flags)
        || !TEST_ptr_eq(SSL_get0_domain(serverssl), domain)
        || !TEST_ptr_eq(SSL_get0_listener(serverssl), qlistener)
        || !TEST_long_eq(SSL_get_mode(serverssl), listener_mode)
        || !TEST_true(SSL_get_event_handling_mode(serverssl,
            &event_handling_mode))
        || !TEST_uint64_t_eq(event_handling_mode,
            SSL_VALUE_EVENT_HANDLING_MODE_INHERIT))
        goto err;

    if (!TEST_ptr_null(SSL_accept_connection(qlistener, 0))
        || !TEST_true(ERR_GET_REASON(ERR_get_error())
            == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED))
        goto err;
    ERR_clear_error();

    /* The adopted connection keeps the listener hierarchy alive. */
    SSL_free(qlistener);
    qlistener = NULL;
    SSL_free(domain);
    domain = NULL;

    for (i = 0; i < 10; i++) {
        ret = SSL_do_handshake(serverssl);
        if (ret != 1
            && !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ))
            goto err;

        ret = SSL_connect(clientssl);
        if (ret != 1
            && !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;

        if (SSL_is_init_finished(serverssl) && SSL_is_init_finished(clientssl))
            break;
        quic_advance_time(clientssl, serverssl);
    }

    if (!TEST_int_lt(i, 10)
        || !TEST_true(SSL_is_init_finished(serverssl))
        || !TEST_true(SSL_is_init_finished(clientssl)))
        goto err;

    if (!TEST_true(SSL_set_default_stream_mode(serverssl,
            SSL_DEFAULT_STREAM_MODE_NONE))
        || !TEST_true(SSL_set_default_stream_mode(clientssl,
            SSL_DEFAULT_STREAM_MODE_NONE))
        || !TEST_ptr(cstream = SSL_new_stream(clientssl, 0))
        || !TEST_true(SSL_write_ex(cstream, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg))
        || !TEST_int_eq(SSL_handle_events(serverssl), 1))
        goto err;

    sstream = SSL_accept_stream(serverssl, 0);
    if (!TEST_ptr(sstream)
        || !TEST_true(SSL_get_domain_flags(sstream, &stream_domain_flags))
        || !TEST_uint64_t_eq(stream_domain_flags, listener_domain_flags)
        || !TEST_ptr_eq(SSL_get0_domain(sstream),
            SSL_get0_domain(serverssl))
        || !TEST_ptr_eq(SSL_get0_listener(sstream),
            SSL_get0_listener(serverssl))
        || !TEST_true(SSL_read_ex(sstream, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg))
        || !TEST_true(SSL_write_ex(sstream, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg))
        || !TEST_true(SSL_read_ex(cstream, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto err;

    if (!TEST_uint_gt(listen_ex_tls_msg_count, 0)
        || !TEST_uint_gt(listen_ex_quic_msg_count, 0)
        || !TEST_false(listen_ex_msg_cb_mismatch))
        goto err;

    testresult = 1;

err:
    SSL_free(sstream);
    SSL_free(cstream);
    SSL_free(prestream);
    SSL_free(preconf);
    SSL_free(threadssl);
    BIO_free(confbio);
    SSL_free(qlistener);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(domain);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_CTX_free(qmctx);
    SSL_CTX_free(threadctx);
    listen_ex_msg_cb_ssl = NULL;

    return testresult;
}

/* Free a listener which still owns a deferred, unpeeled channel. */
static int test_ssl_listen_ex_teardown(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL, *qmctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    int testresult = 0;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx())
        || !create_quic_ssl_objects_ex(sctx, cctx, NULL,
            &qlistener, &clientssl, 1)
        || !TEST_ptr(qmctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_method()))
        || !TEST_ptr(serverssl = SSL_new(qmctx))
        || !TEST_int_eq(SSL_listen_ex(qlistener, serverssl), 0)
        || !queue_incoming_connection(qlistener, clientssl))
        goto err;

    SSL_free(qlistener);
    qlistener = NULL;
    testresult = 1;

err:
    SSL_free(qlistener);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_CTX_free(qmctx);
    return testresult;
}

/* Internal failures are errors and must not consume the queued channel. */
static int test_ssl_listen_ex_mfail(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL, *qmctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    int testresult = 0, ret;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx())
        || !create_quic_ssl_objects_ex(sctx, cctx, NULL,
            &qlistener, &clientssl, 1)
        || !TEST_ptr(qmctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_method()))
        || !TEST_ptr(serverssl = SSL_new(qmctx))
        || !TEST_int_eq(SSL_listen_ex(qlistener, serverssl), 0)
        || !queue_incoming_connection(qlistener, clientssl))
        goto err;

    MFAIL_start();
    ret = SSL_listen_ex(qlistener, serverssl);
    MFAIL_end();
    ERR_clear_error();

    if (mfail_was_triggered()) {
        if (!TEST_int_eq(ret, -1)
            || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(qlistener), 1)) {
            /* ADD_MFAIL_NO_CHECK_TEST treats -1 as an unconditional failure. */
            testresult = -1;
            goto err;
        }

        ERR_clear_error();
        if (!TEST_int_eq(SSL_listen_ex(qlistener, serverssl), 1)
            || !TEST_size_t_eq(
                SSL_get_accept_connection_queue_len(qlistener), 0)) {
            testresult = -1;
            goto err;
        }
    } else if (!TEST_int_eq(ret, 1)
        || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(qlistener), 0)) {
        goto err;
    }

    testresult = 1;

err:
    MFAIL_end();
    SSL_free(qlistener);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_CTX_free(qmctx);
    return testresult;
}

static int test_ssl_accept_connection(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    int testresult = 0;
    int ret, i;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    /* Calling SSL_accept() on a listener is expected to fail */
    ret = SSL_accept(qlistener);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(qlistener, ret), SSL_ERROR_SSL))
        goto err;

    /* Send ClientHello and server retry */
    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    /* We expect a server SSL object which has not yet completed its handshake */
    serverssl = SSL_accept_connection(qlistener, 0);
    if (!TEST_ptr(serverssl) || !TEST_false(SSL_is_init_finished(serverssl)))
        goto err;

    /* Call SSL_accept() and SSL_connect() until we are connected */
    if (!TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto err;

    testresult = 1;

err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#define CLIENT_PORT 4080
#define SERVER_PORT 8040
#define QUIC_MDPL 1200
#define EXTRA_CERTS 40

static int wait_readable(BIO *b, int timeout_ms)
{
    uint64_t expire = ossl_time2ticks(ossl_ms2time(ossl_time2ms(ossl_time_now()) + timeout_ms));
    uint64_t now;

    for (;;) {
        if (BIO_pending(b))
            break;
        now = ossl_time2ticks(ossl_time_now());
        if (now > expire)
            return 0;
    }
    return 1;
}

static int drain_server_output(BIO *b, uint64_t *total,
    size_t *num_datagrams)
{
    unsigned char buf[65536];
    BIO_MSG msg = { 0 };
    size_t num_processed;
    int ret = 0;

    for (;;) {
        msg.data = buf;
        msg.data_len = 65535;
        num_processed = 0;
        if (!BIO_recvmmsg(b, &msg, 1, 1, 0, &num_processed)) {
            return !!ret;
        } else {
            *total += msg.data_len;
            *num_datagrams += num_processed;
            ret++;
            continue;
        }
    }
}

static int send_coalesced_initial(OSSL_QTX *qtx, QUIC_PKT_HDR *hdr,
    const BIO_ADDR *peer, uint64_t first_pn)
{
    static const unsigned char one_padding[1];
    static const unsigned char final_padding[23];
    OSSL_QTX_IOVEC iovec = { 0 };
    OSSL_QTX_PKT pkt = { 0 };
    size_t i;

    pkt.hdr = hdr;
    pkt.iovec = &iovec;
    pkt.num_iovec = 1;
    pkt.peer = peer;

    /* 30 * 38-byte packets + one 60-byte packet = one 1200-byte datagram. */
    for (i = 0; i < 31; ++i) {
        iovec.buf = i < 30 ? one_padding : final_padding;
        iovec.buf_len = i < 30 ? sizeof(one_padding) : sizeof(final_padding);
        pkt.pn = first_pn + i;
        pkt.flags = i < 30 ? OSSL_QTX_PKT_FLAG_COALESCE : 0;
        if (!ossl_qtx_write_pkt(qtx, &pkt))
            return 0;
    }

    if (ossl_qtx_get_queue_len_datagrams(qtx) != 1
        || ossl_qtx_get_queue_len_bytes(qtx) != QUIC_MDPL) {
        TEST_info("crafted queue has %zu datagrams / %zu bytes, "
                  "expected 1 / %d",
            ossl_qtx_get_queue_len_datagrams(qtx),
            ossl_qtx_get_queue_len_bytes(qtx), QUIC_MDPL);
        return 0;
    }

    if (ossl_qtx_flush_net(qtx) != QTX_FLUSH_NET_RES_OK) {
        TEST_info("failed to flush crafted datagram");
        return 0;
    }

    return 1;
}

/*
 * Test that we don't exceed our amplification limit when a peer
 * sends coalesced frames
 */
static int test_quic_amplification_limit(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *server = NULL;
    QUIC_CHANNEL *cch = NULL, *sch = NULL;
    OSSL_QTX *inject_qtx = NULL;
    OSSL_QTX_ARGS qtx_args = { 0 };
    QUIC_PKT_HDR hdr = { 0 };
    BIO_ADDR *server_addr = NULL, *client_addr = NULL;
    BIO_ADDR *shadow_server_addr = NULL;
    int rc, ssl_err, i, ret = 0;
    uint64_t server_bytes = 0;
    size_t server_datagrams = 0;
    uint64_t first_injected_pn;
    const uint64_t client_bytes = 2 * QUIC_MDPL;
    const uint64_t rfc_ceiling = 3 * client_bytes;
    struct in_addr ina;
    static const unsigned char alpn[] = { 8, 'o', 's', 's', 'l', 't', 'e', 's', 't' };
    X509 *chain_cert = NULL;
    BIO *c_bio = NULL, *s_bio = NULL;

    sctx = create_server_ctx();
    cctx = create_client_ctx();
    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto err;

    /*
     * Ensure that we better know the form of the handshake messages sent
     * we set the groups and ciphersuites so we know how big the client and server
     * hello frames will be so the math for adding and draining credit is
     * predictable
     */
    if (!TEST_true(SSL_CTX_set_options(cctx, SSL_OP_NO_RX_CERTIFICATE_COMPRESSION))
        || !TEST_true(SSL_CTX_set_options(sctx, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION)))
        goto err;

    if (!TEST_true(SSL_CTX_set1_groups_list(sctx, "X25519"))
        || !TEST_true(SSL_CTX_set1_groups_list(cctx, "X25519"))) {
        TEST_skip("Skipping amplification test due to lack of X25519 group");
        ret = 1;
        goto err;
    }
    if (!TEST_true(SSL_CTX_set_ciphersuites(sctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256"))) {
        TEST_skip("Skipping amplification test due to lack of aes-128-gcm-sha256 cipher");
        ret = 1;
        goto err;
    }

    /*
     * We're going to send a set of extra certs that don't create a valid
     * verification chain, so don't bother verifying
     */
    SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    if (!TEST_true(SSL_CTX_check_private_key(sctx)))
        goto err;

    /*
     * Get out leaf certificate and add it 40 times as extra_certs.
     * This makes our server hello large, so that we drain our unvalidated
     * credit on the server in response to the initial client hello
     */
    chain_cert = SSL_CTX_get0_certificate(sctx);

    for (i = 0; i < EXTRA_CERTS; ++i) {
        if (!TEST_int_eq(X509_up_ref(chain_cert), 1))
            goto err;
        if (!TEST_int_eq(SSL_CTX_add_extra_chain_cert(sctx, chain_cert), 1))
            goto err;
    }

    /*
     * Create a bio dgram pair, and attach them to the client and server ssl objects.
     * We do this so we have access to the bios and can inject and drain frames as needed.
     * Also, its important to make the bio ring buffer sizes large enough so that we don't
     * accidentally drop frames.
     */
    ina.s_addr = htonl(INADDR_LOOPBACK);
    if (!TEST_true(BIO_new_bio_dgram_pair(&c_bio, 65535, &s_bio, 65535)))
        goto err;
    if (!TEST_ptr((server_addr = create_addr(&ina, SERVER_PORT)))
        || (!TEST_ptr((client_addr = create_addr(&ina, CLIENT_PORT)))))
        goto err;

    if (!TEST_true(bio_addr_bind(c_bio, client_addr)))
        goto err;
    client_addr = NULL;

    if (!TEST_true(bio_addr_bind(s_bio, server_addr)))
        goto err;
    shadow_server_addr = server_addr;
    server_addr = NULL;

    if (!TEST_ptr((listener = SSL_new_listener(sctx,
                       SSL_LISTENER_FLAG_NO_VALIDATE)))
        || (!TEST_true(SSL_listen(listener)))
        || (!TEST_ptr((client = SSL_new(cctx))))
        || (!TEST_true(SSL_set1_initial_peer_addr(client, shadow_server_addr)))
        || (!TEST_int_eq(SSL_set_alpn_protos(client, alpn, sizeof(alpn)), 0))
        || (!TEST_true(SSL_set_tlsext_host_name(client, "localhost")))
        || (!TEST_ptr((cch = ossl_quic_conn_get_channel(client)))))
        goto err;

    SSL_set_bio(listener, s_bio, s_bio);
    SSL_set_bio(client, c_bio, c_bio);
    /* The SSL objects own the BIOs now, they are freed with them. */
    s_bio = c_bio = NULL;

    if (!TEST_true(SSL_set_blocking_mode(listener, 0)))
        goto err;

    if (!TEST_true(SSL_set_blocking_mode(client, 0)))
        goto err;

    /*
     * Create a bogus qtx so that we can inject a crafted frame after the
     * initial client and server hello are exchanged.
     */
    qtx_args.bio = SSL_get_wbio(client);
    qtx_args.mdpl = QUIC_MDPL;
    qtx_args.libctx = libctx;
    inject_qtx = ossl_qtx_new(&qtx_args);
    if (!TEST_ptr(inject_qtx))
        goto err;

    /*
     * Install the initial secret to our bogus qtx so that our subsequent
     * crafted frame gets accepted on the server channel.
     */
    hdr.type = QUIC_PKT_TYPE_INITIAL;
    hdr.fixed = 1;
    hdr.pn_len = 4;
    hdr.version = QUIC_VERSION_1;
    hdr.dst_conn_id = cch->init_dcid;
    hdr.src_conn_id = cch->init_scid;
    if (!TEST_true(ossl_quic_provide_initial_secret(libctx, NULL, &hdr.dst_conn_id,
            0, NULL, inject_qtx)))
        goto err;

    /* This emits a valid, padded, one-datagram X25519 ClientHello. */
    rc = SSL_connect(client);
    if (rc > 0)
        goto err;
    ssl_err = SSL_get_error(client, rc);
    if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE)
        goto err;

    /*
     * Make sure that the client hello was received at the server
     */
    if (!wait_readable(SSL_get_rbio(listener), 1000)) {
        TEST_info("timed out waiting for the ClientHello");
        goto err;
    }

    /*
     * Accept the new connection on the server
     */
    for (i = 0; i < 64 && server == NULL; ++i) {
        ERR_clear_error();
        if (!TEST_true(SSL_handle_events(listener)))
            goto err;
        server = SSL_accept_connection(listener, 0);
        ERR_clear_error();
    }
    if (!TEST_ptr(server))
        goto err;
    sch = ossl_quic_conn_get_channel(server);
    if (!TEST_ptr(sch))
        goto err;

    if (!TEST_true(SSL_set_blocking_mode(server, 0)))
        goto err;

    first_injected_pn = ossl_quic_tx_packetiser_get_next_pn(
        cch->txp, QUIC_PN_SPACE_INITIAL);
    TEST_info("next client Initial packet number: %llu",
        (unsigned long long)first_injected_pn);

    /* Count but never deliver the server flight to the QUIC client. */
    if (!TEST_true(drain_server_output(SSL_get_rbio(client), &server_bytes,
            &server_datagrams)))
        goto err;

    TEST_info("phase 1 complete: legitimate ClientHello credit exhausted");

    /*
     * At this point the client has sent 1200 bytes, and the server should respond
     * with 3600 bytes of server hello/certificate data, which should drain
     * out unvalidated credit on the server.
     *
     * Given that, send another 1200 byte packet from the client, containing
     * a bunch of initial frames.  The server should respond to each of these
     * with 3600 bytes of handshake data, just as it did above, but
     * (if the server is honoring the 3x amplification limit, will stop after
     * sending the first one.
     */
    if (!TEST_true(send_coalesced_initial(inject_qtx, &hdr, shadow_server_addr,
            first_injected_pn)))
        goto err;
    TEST_info("phase 2: sent one 1200-byte datagram containing 31 Initials");

    /*
     * Tick our state machine, making the server send responses, and counting
     * how many datagrams and bytes are received by the client
     */
    for (i = 0; i < 64; ++i) {
        if (!TEST_true(SSL_handle_events(listener)))
            goto err;
        if (!TEST_true(SSL_handle_events(server)))
            goto err;
        drain_server_output(SSL_get_rbio(client), &server_bytes,
            &server_datagrams);
    }

    TEST_info("client UDP payload:  %llu bytes in 2 datagrams",
        (unsigned long long)client_bytes);
    TEST_info("RFC 9000 ceiling:    %llu bytes",
        (unsigned long long)rfc_ceiling);
    TEST_info("server UDP payload:  %llu bytes in %llu datagrams",
        (unsigned long long)server_bytes, (unsigned long long)server_datagrams);
    TEST_info("amplification ratio: %.2fx",
        (double)server_bytes / (double)client_bytes);
    TEST_info("handshake complete:  %s",
        sch->handshake_complete ? "yes" : "no");
    TEST_info("bogus credit >100k:  %s",
        ossl_quic_tx_packetiser_check_unvalidated_credit(sch->txp, 100000)
            ? "yes"
            : "no");

    /*
     * rfc_ceiling should be 7200 (3600 bytes for the first client hello
     * and 3600 more for our bogus coalesced frame above).  Make sure we
     * didn't receive more than that on the client
     */
    if (!TEST_uint64_t_le(server_bytes, rfc_ceiling))
        goto err;

    ret = 1;

err:
    ossl_qtx_free(inject_qtx);
    SSL_free(server);
    SSL_free(client);
    SSL_free(listener);
    BIO_free(c_bio);
    BIO_free(s_bio);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    BIO_ADDR_free(client_addr);
    BIO_ADDR_free(server_addr);
    return ret;
}

/*
 * Send a single ack-eliciting Initial packet carrying |token| to |peer|
 * through |bio|.
 */
static int send_initial_with_token(BIO *bio, const BIO_ADDR *peer,
    const QUIC_CONN_ID *dcid,
    const QUIC_CONN_ID *scid,
    const unsigned char *token,
    size_t token_len)
{
    static unsigned char payload[QUIC_MDPL]; /* PING then PADDING */
    OSSL_QTX *qtx = NULL;
    OSSL_QTX_ARGS qtx_args = { 0 };
    OSSL_QTX_IOVEC iovec = { 0 };
    OSSL_QTX_PKT pkt = { 0 };
    QUIC_PKT_HDR hdr = { 0 };
    int ret = 0;

    payload[0] = OSSL_QUIC_FRAME_TYPE_PING;

    qtx_args.bio = bio;
    qtx_args.mdpl = 1500;
    qtx_args.libctx = libctx;
    if (!TEST_ptr(qtx = ossl_qtx_new(&qtx_args))
        || !TEST_true(ossl_quic_provide_initial_secret(libctx, NULL, dcid,
            0, NULL, qtx)))
        goto err;

    hdr.type = QUIC_PKT_TYPE_INITIAL;
    hdr.fixed = 1;
    hdr.pn_len = 4;
    hdr.version = QUIC_VERSION_1;
    hdr.dst_conn_id = *dcid;
    hdr.src_conn_id = *scid;
    hdr.token = token;
    hdr.token_len = token_len;

    iovec.buf = payload;
    iovec.buf_len = sizeof(payload);
    pkt.hdr = &hdr;
    pkt.iovec = &iovec;
    pkt.num_iovec = 1;
    pkt.peer = peer;

    if (!TEST_true(ossl_qtx_write_pkt(qtx, &pkt))
        || !TEST_int_eq(ossl_qtx_flush_net(qtx), QTX_FLUSH_NET_RES_OK))
        goto err;

    ret = 1;
err:
    ossl_qtx_free(qtx);
    return ret;
}

/*
 * Test that the server does not answer a Retry token it minted itself, but
 * which then fails validation, with yet another Retry. The client has already
 * processed one Retry and must ignore any further ones (RFC 9000 s 17.2.5.2),
 * so the server should drop the packet instead (RFC 9000 s 8.1.2).
 */
static int test_quic_retry_token_refused(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL;
    QUIC_CHANNEL *cch = NULL;
    QUIC_PKT_HDR rhdr = { 0 };
    QUIC_CONN_ID bad_dcid;
    PACKET pkt;
    BIO_MSG msg = { 0 };
    BIO_ADDR *server_addr = NULL, *client_addr = NULL;
    BIO_ADDR *shadow_server_addr = NULL;
    BIO *c_bio = NULL, *s_bio = NULL;
    unsigned char retry[1500];
    size_t num_processed = 0, server_datagrams = 0;
    uint64_t server_bytes = 0;
    int rc, ssl_err, i, ret = 0;
    struct in_addr ina;
    static const unsigned char alpn[] = { 8, 'o', 's', 's', 'l', 't', 'e', 's', 't' };

    sctx = create_server_ctx();
    cctx = create_client_ctx();
    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto err;

    ina.s_addr = htonl(INADDR_LOOPBACK);
    if (!TEST_true(BIO_new_bio_dgram_pair(&c_bio, 65535, &s_bio, 65535)))
        goto err;
    if (!TEST_ptr((server_addr = create_addr(&ina, SERVER_PORT)))
        || !TEST_ptr((client_addr = create_addr(&ina, CLIENT_PORT))))
        goto err;

    if (!TEST_true(bio_addr_bind(c_bio, client_addr)))
        goto err;
    client_addr = NULL;

    if (!TEST_true(bio_addr_bind(s_bio, server_addr)))
        goto err;
    shadow_server_addr = server_addr;
    server_addr = NULL;

    /* Address validation is on by default, so the server sends a Retry. */
    if (!TEST_ptr((listener = SSL_new_listener(sctx, 0)))
        || !TEST_true(SSL_listen(listener))
        || !TEST_ptr((client = SSL_new(cctx)))
        || !TEST_true(SSL_set1_initial_peer_addr(client, shadow_server_addr))
        || !TEST_int_eq(SSL_set_alpn_protos(client, alpn, sizeof(alpn)), 0)
        || !TEST_ptr((cch = ossl_quic_conn_get_channel(client))))
        goto err;

    SSL_set_bio(listener, s_bio, s_bio);
    SSL_set_bio(client, c_bio, c_bio);
    /* The SSL objects own the BIOs now, they are freed with them. */
    s_bio = c_bio = NULL;

    if (!TEST_true(SSL_set_blocking_mode(listener, 0))
        || !TEST_true(SSL_set_blocking_mode(client, 0)))
        goto err;

    /* Client sends its first Initial, without a token. */
    rc = SSL_connect(client);
    if (!TEST_int_le(rc, 0))
        goto err;
    ssl_err = SSL_get_error(client, rc);
    if (!TEST_true(ssl_err == SSL_ERROR_WANT_READ
            || ssl_err == SSL_ERROR_WANT_WRITE))
        goto err;

    if (!TEST_true(wait_readable(SSL_get_rbio(listener), 1000)))
        goto err;

    for (i = 0; i < 8 && BIO_pending(SSL_get_rbio(client)) == 0; ++i)
        if (!TEST_true(SSL_handle_events(listener)))
            goto err;

    /* Take the Retry before the client sees it and pull out the token. */
    msg.data = retry;
    msg.data_len = sizeof(retry);
    if (!TEST_true(BIO_recvmmsg(SSL_get_rbio(client), &msg, sizeof(msg), 1, 0,
            &num_processed))
        || !TEST_size_t_eq(num_processed, 1)
        || !TEST_true(PACKET_buf_init(&pkt, retry, msg.data_len))
        || !TEST_true(ossl_quic_wire_decode_pkt_hdr(&pkt, 0, 0, 0, &rhdr,
            NULL, NULL))
        || !TEST_int_eq(rhdr.type, QUIC_PKT_TYPE_RETRY)
        || !TEST_size_t_gt(rhdr.len, QUIC_RETRY_INTEGRITY_TAG_LEN))
        goto err;

    /*
     * The ClientHello may span several Initial datagrams, each of which gets
     * its own Retry. Discard the rest so they are not counted below.
     */
    drain_server_output(SSL_get_rbio(client), &server_bytes, &server_datagrams);
    server_bytes = 0;
    server_datagrams = 0;

    /*
     * Send the token back with a DCID other than the Retry's SCID. The token
     * decrypts and is one of ours, but port_validate_token() refuses it.
     */
    bad_dcid = rhdr.src_conn_id;
    bad_dcid.id[0] ^= 0xff;
    if (!TEST_true(send_initial_with_token(SSL_get_wbio(client),
            shadow_server_addr,
            &bad_dcid, &cch->init_scid,
            rhdr.data,
            rhdr.len - QUIC_RETRY_INTEGRITY_TAG_LEN)))
        goto err;

    for (i = 0; i < 8; ++i) {
        if (!TEST_true(SSL_handle_events(listener)))
            goto err;
        drain_server_output(SSL_get_rbio(client), &server_bytes,
            &server_datagrams);
    }

    /* Before the fix, the server answered with another Retry here. */
    if (!TEST_size_t_eq(server_datagrams, 0))
        goto err;

    /*
     * Control: the same token with the right DCID is accepted, and the
     * new connection ACKs our PING.
     */
    if (!TEST_true(send_initial_with_token(SSL_get_wbio(client),
            shadow_server_addr,
            &rhdr.src_conn_id, &cch->init_scid,
            rhdr.data,
            rhdr.len - QUIC_RETRY_INTEGRITY_TAG_LEN)))
        goto err;

    for (i = 0; i < 64 && server_datagrams == 0; ++i) {
        if (!TEST_true(SSL_handle_events(listener)))
            goto err;
        drain_server_output(SSL_get_rbio(client), &server_bytes,
            &server_datagrams);
    }

    if (!TEST_size_t_gt(server_datagrams, 0))
        goto err;

    ret = 1;

err:
    SSL_free(client);
    SSL_free(listener);
    BIO_free(c_bio);
    BIO_free(s_bio);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    BIO_ADDR_free(client_addr);
    BIO_ADDR_free(server_addr);
    return ret;
}

/*
 * Test that after a Retry the client sends its whole ClientHello again at
 * once, also when it spans more than one Initial packet. The server should
 * then be able to answer the client's first flight after the Retry with its
 * Handshake packets, without hearing from the client again. Nothing is lost,
 * so the client's congestion window must not shrink either.
 */
static int test_quic_retry_split_client_hello(void)
{
#if !defined(OPENSSL_NO_ML_KEM) && !defined(OPENSSL_NO_ECX)
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    QUIC_CHANNEL *cch, *sch;
    QUIC_PN pn;
    OSSL_PARAM params[2];
    uint64_t cwnd = 0, init_cwnd;
    int testresult = 0, i, ret;

    if (is_fips && fips_provider_version_match(libctx, "<3.5.0"))
        return TEST_skip("FIPS provider does not support X25519MLKEM768");

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    /* This key share puts the ClientHello into two Initial packets. */
    if (!TEST_true(SSL_CTX_set1_groups_list(cctx, "X25519MLKEM768")))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl)
        || !TEST_ptr(cch = ossl_quic_conn_get_channel(clientssl)))
        goto err;

    params[0] = OSSL_PARAM_construct_uint64(OSSL_CC_OPTION_CUR_CWND_SIZE,
        &cwnd);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(cch->cc_method->bind_diagnostics(cch->cc_data, params)))
        goto err;

    init_cwnd = cwnd;

    /* Send ClientHello and server retry */
    ret = SSL_connect(clientssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto err;

    /* The ClientHello must have needed more than one Initial packet. */
    pn = ossl_quic_tx_packetiser_get_next_pn(cch->txp, QUIC_PN_SPACE_INITIAL);
    if (!TEST_uint64_t_ge(pn, 2))
        goto err;

    SSL_handle_events(qlistener);

    /* The client processes the Retry and sends its ClientHello again. */
    ret = SSL_connect(clientssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto err;

    /*
     * Only the server runs now, so it must make do with what the client sent
     * right after the Retry. If that was only the first part of the
     * ClientHello, the server can do no more than ACK it, and sends no
     * Handshake packets.
     */
    for (i = 0; i < 8; i++)
        SSL_handle_events(qlistener);

    if (!TEST_ptr(serverssl = SSL_accept_connection(qlistener, 0))
        || !TEST_ptr(sch = ossl_quic_conn_get_channel(serverssl)))
        goto err;

    pn = ossl_quic_tx_packetiser_get_next_pn(sch->txp, QUIC_PN_SPACE_HANDSHAKE);
    if (!TEST_uint64_t_gt(pn, 0))
        goto err;

    if (!TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0))
        || !TEST_uint64_t_ge(cwnd, init_cwnd))
        goto err;

    testresult = 1;

err:
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_free(qlistener);

    return testresult;
#else
    return TEST_skip("ML-KEM or X25519 is not supported in this build");
#endif
}

#if !defined(OPENSSL_NO_ML_KEM) && !defined(OPENSSL_NO_ECX)
struct initial_version {
    size_t to_alter;
    QUIC_PKT_HDR hdr;
};

/*
 * Packet mutator giving the next to_alter Initial packets the client sends a
 * version the server does not support, so that the server answers each of
 * them with a Version Negotiation packet.
 */
static int alter_initial_version(const QUIC_PKT_HDR *hdrin,
    const OSSL_QTX_IOVEC *iovecin, size_t numin,
    QUIC_PKT_HDR **hdrout,
    const OSSL_QTX_IOVEC **iovecout,
    size_t *numout,
    void *arg)
{
    struct initial_version *iv = arg;

    iv->hdr = *hdrin;
    if (iv->to_alter > 0 && hdrin->type == QUIC_PKT_TYPE_INITIAL) {
        iv->hdr.version = 0xdeadbeef;
        --iv->to_alter;
    }

    *hdrout = &iv->hdr;
    *iovecout = iovecin;
    *numout = numin;
    return 1;
}
#endif

/*
 * Test that the client copes with a Version Negotiation packet and a Retry
 * that it processes together, before it sends again. The ClientHello spans
 * two Initial packets, and only the first has an unsupported version, so the
 * server answers that one with a Version Negotiation packet and the second
 * with a Retry. The Version Negotiation packet leaves no Initial packet in
 * flight when the Retry follows, but the ClientHello is already queued to be
 * sent again, so the handshake must still complete.
 */
static int test_quic_retry_after_version_neg(void)
{
#if !defined(OPENSSL_NO_ML_KEM) && !defined(OPENSSL_NO_ECX)
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    QUIC_CHANNEL *cch;
    QUIC_PN pn;
    struct initial_version iv = { 0 };
    int testresult = 0, i, ret;

    if (is_fips && fips_provider_version_match(libctx, "<3.5.0"))
        return TEST_skip("FIPS provider does not support X25519MLKEM768");

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    /* This key share puts the ClientHello into two Initial packets. */
    if (!TEST_true(SSL_CTX_set1_groups_list(cctx, "X25519MLKEM768")))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl)
        || !TEST_ptr(cch = ossl_quic_conn_get_channel(clientssl))
        || !TEST_true(ossl_quic_channel_set_mutator(cch,
            alter_initial_version, NULL, &iv)))
        goto err;

    iv.to_alter = 1;
    ret = SSL_connect(clientssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(iv.to_alter, 0))
        goto err;

    /* The ClientHello must have needed more than one Initial packet. */
    pn = ossl_quic_tx_packetiser_get_next_pn(cch->txp, QUIC_PN_SPACE_INITIAL);
    if (!TEST_uint64_t_ge(pn, 2))
        goto err;

    /* The server answers with a Version Negotiation packet and a Retry. */
    SSL_handle_events(qlistener);

    /* The client reads and processes both before it sends again. */
    ret = SSL_connect(clientssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(cch->doing_retry))
        goto err;

    for (i = 0; i < 8; i++)
        SSL_handle_events(qlistener);

    if (!TEST_ptr(serverssl = SSL_accept_connection(qlistener, 0))
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto err;

    testresult = 1;

err:
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_free(qlistener);

    return testresult;
#else
    return TEST_skip("ML-KEM or X25519 is not supported in this build");
#endif
}

/*
 * Test that the client sends its whole ClientHello again after a Version
 * Negotiation packet, also when it spans more than one Initial packet. Every
 * Initial packet the client sends first has an unsupported version, so the
 * server answers with Version Negotiation packets alone.
 *
 * Test 0: The server does not validate addresses, so it answers the
 *         ClientHello the client sends after Version Negotiation with its
 *         Handshake packets, without hearing from the client again.
 * Test 1: The server answers that ClientHello with a Retry, which the client
 *         processes on a later tick. The Retry has the ClientHello sent again
 *         anyway, so the client must have sent it whole before.
 */
static int test_quic_version_neg_split_client_hello(int idx)
{
#if !defined(OPENSSL_NO_ML_KEM) && !defined(OPENSSL_NO_ECX)
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    BIO *sbio;
    QUIC_CHANNEL *cch, *sch;
    QUIC_PN first_pn, pn;
    struct initial_version iv = { 0 };
    int testresult = 0, i, ret;

    if (is_fips && fips_provider_version_match(libctx, "<3.5.0"))
        return TEST_skip("FIPS provider does not support X25519MLKEM768");

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    /* This key share puts the ClientHello into two Initial packets. */
    if (!TEST_true(SSL_CTX_set1_groups_list(cctx, "X25519MLKEM768")))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl)
        || !TEST_ptr(cch = ossl_quic_conn_get_channel(clientssl))
        || !TEST_true(ossl_quic_channel_set_mutator(cch,
            alter_initial_version, NULL, &iv)))
        goto err;

    if (idx == 0) {
        /* Replace the listener with one that does not validate addresses. */
        sbio = SSL_get_rbio(qlistener);
        if (!TEST_true(BIO_up_ref(sbio)))
            goto err;
        SSL_free(qlistener);
        qlistener = SSL_new_listener(sctx, SSL_LISTENER_FLAG_NO_VALIDATE);
        if (!TEST_ptr(qlistener)) {
            BIO_free(sbio);
            goto err;
        }
        SSL_set_bio(qlistener, sbio, sbio);
        if (!TEST_true(SSL_listen(qlistener)))
            goto err;
    }

    iv.to_alter = SIZE_MAX;
    ret = SSL_connect(clientssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto err;
    iv.to_alter = 0;

    /* The ClientHello must have needed more than one Initial packet. */
    first_pn = ossl_quic_tx_packetiser_get_next_pn(cch->txp,
        QUIC_PN_SPACE_INITIAL);
    if (!TEST_uint64_t_ge(first_pn, 2))
        goto err;

    /* The server answers with Version Negotiation packets. */
    SSL_handle_events(qlistener);

    /* The client processes them and sends its ClientHello again. */
    ret = SSL_connect(clientssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(cch->doing_retry))
        goto err;

    /*
     * The whole ClientHello takes as many Initial packets as it did the first
     * time. If only its first part was sent again, the rest waits for loss
     * detection.
     */
    pn = ossl_quic_tx_packetiser_get_next_pn(cch->txp, QUIC_PN_SPACE_INITIAL);
    if (!TEST_uint64_t_ge(pn - first_pn, first_pn))
        goto err;

    if (idx == 1) {
        /* The server answers with a Retry, and the client processes it. */
        SSL_handle_events(qlistener);

        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(cch->doing_retry))
            goto err;
    }

    /*
     * Only the server runs now, so it must make do with what the client sent
     * last.
     */
    for (i = 0; i < 8; i++)
        SSL_handle_events(qlistener);

    if (!TEST_ptr(serverssl = SSL_accept_connection(qlistener, 0))
        || !TEST_ptr(sch = ossl_quic_conn_get_channel(serverssl)))
        goto err;

    pn = ossl_quic_tx_packetiser_get_next_pn(sch->txp, QUIC_PN_SPACE_HANDSHAKE);
    if (!TEST_uint64_t_gt(pn, 0))
        goto err;

    if (!TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto err;

    testresult = 1;

err:
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_free(qlistener);

    return testresult;
#else
    return TEST_skip("ML-KEM or X25519 is not supported in this build");
#endif
}

static SSL *quic_verify_ssl = NULL;

static int quic_verify_cb(int ok, X509_STORE_CTX *ctx)
{
    SSL *cssl = (SSL *)X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());

    /* Confirm we got the SSL object we were expecting */
    return TEST_ptr_eq(cssl, quic_verify_ssl);
}

static int test_ssl_set_verify(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    int testresult = 0;
    int ret, i;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    quic_verify_ssl = clientssl;
    SSL_set_verify(clientssl, SSL_VERIFY_PEER, quic_verify_cb);

    /* Send ClientHello and server retry */
    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    /* We expect a server SSL object which has not yet completed its handshake */
    serverssl = SSL_accept_connection(qlistener, 0);

    /* Call SSL_accept() and SSL_connect() until we are connected */
    if (!TEST_ptr(serverssl)
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE, 0, 0)))
        goto err;

    testresult = 1;

err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Creates server-initiated streams (1 uni stream if stream_opt=0, 1 bidi stream
 * if stream_opt=1, and both a uni and bidi stream if stream_opt=2) and tests
 * that client calling SSL_accept_stream with accept_flags behaves as expected.
 */
static int create_accept_stream(SSL *serverssl, SSL *clientssl,
    uint64_t accept_flags, int stream_opt)
{
    unsigned char buf[16], msg[] = "Hello, World!";
    SSL *clientstream = NULL, *serverstream = NULL, *serverstream2 = NULL;
    int create_uni = stream_opt != 1, create_bidi = stream_opt != 0;
    int ret = 0, should_accept = 1, stream_type;
    size_t nread, nwritten;

    if (stream_opt < 0 || stream_opt > 2)
        goto err;

    if ((accept_flags & SSL_ACCEPT_STREAM_UNI)
        && !(accept_flags & SSL_ACCEPT_STREAM_BIDI))
        should_accept = create_uni;
    else if ((accept_flags & SSL_ACCEPT_STREAM_BIDI)
        && !(accept_flags & SSL_ACCEPT_STREAM_UNI))
        should_accept = create_bidi;

    if (create_uni
        && (!TEST_ptr(serverstream = SSL_new_stream(serverssl, SSL_STREAM_FLAG_UNI))
            || !TEST_int_gt(SSL_write_ex(serverstream, msg, sizeof(msg), &nwritten), 0)
            || !TEST_size_t_eq(nwritten, sizeof(msg))
            || !TEST_int_eq(SSL_handle_events(clientssl), 1)))
        goto err;

    if (create_bidi
        && (!TEST_ptr(serverstream2 = SSL_new_stream(serverssl, 0))
            || !TEST_int_gt(SSL_write_ex(serverstream2, msg, sizeof(msg), &nwritten), 0)
            || !TEST_size_t_eq(nwritten, sizeof(msg))
            || !TEST_int_eq(SSL_handle_events(clientssl), 1)))
        goto err;

    clientstream = SSL_accept_stream(clientssl, accept_flags);
    if (should_accept && clientstream == NULL) {
        TEST_info("Should have accepted stream but did not");
        goto err;
    } else if (!should_accept && clientstream != NULL) {
        TEST_info("Should not have accepted stream but did");
        goto err;
    } else if (!should_accept && clientstream == NULL) {
        ret = 1;
        goto err;
    }

    stream_type = SSL_get_stream_type(clientstream);
    if (!create_uni && create_bidi && stream_type != SSL_STREAM_TYPE_BIDI)
        goto err;
    else if (create_uni && !create_bidi && stream_type != SSL_STREAM_TYPE_READ)
        goto err;

    if (!TEST_int_gt(SSL_read_ex(clientstream, buf, sizeof(buf), &nread), 0)
        || !TEST_size_t_eq(nread, sizeof(msg)))
        goto err;

    ret = 1;
err:
    SSL_free(serverstream);
    SSL_free(serverstream2);
    SSL_free(clientstream);

    /* In case there are still streams still in the queue (up to 2) */
    clientstream = SSL_accept_stream(clientssl, 0);
    SSL_free(clientstream);
    clientstream = SSL_accept_stream(clientssl, 0);
    SSL_free(clientstream);

    return ret;
}

static int test_accept_stream(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    int testresult = 0;
    int ret, i;
    long unsigned int j;
    uint64_t accept_flags[] = {
        0,
        SSL_ACCEPT_STREAM_UNI,
        SSL_ACCEPT_STREAM_BIDI,
        SSL_ACCEPT_STREAM_UNI | SSL_ACCEPT_STREAM_BIDI
    };

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx())
        || !create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    /* Calling SSL_accept() on a listener is expected to fail */
    ret = SSL_accept(qlistener);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(qlistener, ret), SSL_ERROR_SSL))
        goto err;

    /* Send ClientHello and server retry */
    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    /* We expect a server SSL object which has not yet completed its handshake */
    serverssl = SSL_accept_connection(qlistener, 0);
    if (!TEST_ptr(serverssl) || !TEST_false(SSL_is_init_finished(serverssl)))
        goto err;

    /* Call SSL_accept() and SSL_connect() until we are connected */
    if (!TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto err;

    if (!TEST_int_eq(SSL_set_default_stream_mode(clientssl,
                         SSL_DEFAULT_STREAM_MODE_NONE),
            1)
        || !TEST_int_eq(SSL_set_default_stream_mode(serverssl,
                            SSL_DEFAULT_STREAM_MODE_NONE),
            1)
        || !TEST_int_eq(SSL_set_incoming_stream_policy(clientssl,
                            SSL_INCOMING_STREAM_POLICY_ACCEPT,
                            0),
            1)
        || !TEST_int_eq(SSL_set_incoming_stream_policy(serverssl,
                            SSL_INCOMING_STREAM_POLICY_ACCEPT,
                            0),
            1))
        goto err;

    for (j = 0; j < sizeof(accept_flags) / sizeof(accept_flags[0]); j++) {
        if (!TEST_int_eq(create_accept_stream(serverssl, clientssl,
                             accept_flags[j], 0),
                1)
            || !TEST_int_eq(create_accept_stream(serverssl, clientssl,
                                accept_flags[j], 1),
                1)
            || !TEST_int_eq(create_accept_stream(serverssl, clientssl,
                                accept_flags[j], 2),
                1))
            goto err;
    }

    testresult = 1;
err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Streams which the application can no longer use must eventually be garbage
 * collected and the peer granted credit for another stream, so that a peer
 * which keeps opening streams neither grows the stream map without bound nor
 * exhausts its stream limit.
 *
 * Test 0: The incoming stream policy rejects each stream, and the peer has
 *         written data on it.
 * Test 1: The incoming stream policy rejects each stream, and the peer resets
 *         it without writing any data. The RESET_STREAM frame both creates and
 *         resets the stream, so no STOP_SENDING frame is ever sent for it.
 * Test 2: Each stream is accepted, read to the end and freed by the
 *         application.
 */
static int test_stream_gc(int idx)
{
    /* Comfortably more than the default initial stream limit of 100. */
    static const int num_streams = 250;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    SSL *streamssl = NULL, *cstream = NULL;
    QUIC_CHANNEL *ch;
    QUIC_STREAM_MAP *qsm;
    uint64_t stream_flags = (idx == 0) ? 0 : SSL_STREAM_FLAG_UNI;
    int policy = (idx == 2) ? SSL_INCOMING_STREAM_POLICY_ACCEPT
                            : SSL_INCOMING_STREAM_POLICY_REJECT;
    unsigned char buf[16];
    size_t written = 0, readbytes = 0;
    int testresult = 0, ret, i, j;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx())
        || !create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret),
                SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    if (!TEST_ptr(serverssl = SSL_accept_connection(qlistener, 0))
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0))
        || !TEST_true(SSL_set_incoming_stream_policy(clientssl, policy, 42))
        || !TEST_ptr(ch = ossl_quic_conn_get_channel(clientssl)))
        goto err;

    qsm = ossl_quic_channel_get_qsm(ch);

    for (i = 0; i < num_streams; i++) {
        if (!TEST_ptr(streamssl = SSL_new_stream(serverssl, stream_flags)))
            goto err;

        switch (idx) {
        case 0:
            if (!TEST_true(SSL_write_ex(streamssl, "x", 1, &written)))
                goto err;
            break;
        case 1:
            if (!TEST_true(SSL_stream_reset(streamssl, NULL, 0)))
                goto err;
            break;
        default:
            if (!TEST_true(SSL_write_ex(streamssl, "x", 1, &written))
                || !TEST_true(SSL_stream_conclude(streamssl, 0)))
                goto err;
            break;
        }
        SSL_free(streamssl);
        streamssl = NULL;

        /*
         * Let the client process the stream and the server pick up both the
         * resulting frames and the MAX_STREAMS credit they release.
         */
        if (!TEST_int_eq(SSL_handle_events(clientssl), 1)
            || !TEST_int_eq(SSL_handle_events(serverssl), 1)
            || !TEST_int_eq(SSL_handle_events(clientssl), 1))
            goto err;

        if (idx != 2)
            continue;

        /* Accept the stream, read it to the end and free it. */
        if (!TEST_ptr(cstream = SSL_accept_stream(clientssl,
                          SSL_ACCEPT_STREAM_NO_BLOCK)))
            goto err;

        for (j = 0;; j++) {
            if (!TEST_int_lt(j, 10))
                goto err;
            if (SSL_read_ex(cstream, buf, sizeof(buf), &readbytes))
                continue;
            if (SSL_get_error(cstream, 0) == SSL_ERROR_ZERO_RETURN)
                break;
            if (!TEST_int_eq(SSL_get_error(cstream, 0), SSL_ERROR_WANT_READ)
                || !TEST_int_eq(SSL_handle_events(serverssl), 1)
                || !TEST_int_eq(SSL_handle_events(clientssl), 1))
                goto err;
        }
        SSL_free(cstream);
        cstream = NULL;

        if (!TEST_int_eq(SSL_handle_events(clientssl), 1)
            || !TEST_int_eq(SSL_handle_events(serverssl), 1)
            || !TEST_int_eq(SSL_handle_events(clientssl), 1))
            goto err;
    }

    /*
     * Every stream should have been collected by now, so the map must not have
     * grown in proportion to the number of streams opened.
     */
    if (!TEST_size_t_lt(OPENSSL_LH_num_items((OPENSSL_LHASH *)qsm->map),
            (size_t)num_streams / 10)
        || !TEST_size_t_eq(SSL_get_accept_stream_queue_len(clientssl), 0))
        goto err;

    testresult = 1;
err:
    SSL_free(cstream);
    SSL_free(streamssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * A deleted bidirectional stream whose receive part is terminal must not be
 * garbage collected while its send part still has data which the peer has not
 * acknowledged. Here the application reads the stream to the end, then writes
 * to it, concludes it and frees it before that data has been sent.
 */
static int test_stream_gc_send_active(void)
{
    static const unsigned char msg[] = "sent after the receive part is terminal";
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    SSL *sstream = NULL, *cstream = NULL;
    QUIC_CHANNEL *ch;
    QUIC_STREAM_MAP *qsm;
    QUIC_STREAM *qs;
    unsigned char buf[sizeof(msg) + 16];
    size_t written = 0, readbytes = 0, total = 0;
    uint64_t sid;
    int testresult = 0, ret, i, eof = 0;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx())
        || !create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret),
                SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    if (!TEST_ptr(serverssl = SSL_accept_connection(qlistener, 0))
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0))
        || !TEST_true(SSL_set_incoming_stream_policy(clientssl,
            SSL_INCOMING_STREAM_POLICY_ACCEPT, 0))
        || !TEST_ptr(ch = ossl_quic_conn_get_channel(clientssl)))
        goto err;

    qsm = ossl_quic_channel_get_qsm(ch);

    /* The server opens a bidirectional stream, writes to it and concludes. */
    if (!TEST_ptr(sstream = SSL_new_stream(serverssl, 0))
        || !TEST_true(SSL_write_ex(sstream, "x", 1, &written))
        || !TEST_true(SSL_stream_conclude(sstream, 0))
        || !TEST_int_eq(SSL_handle_events(serverssl), 1)
        || !TEST_int_eq(SSL_handle_events(clientssl), 1)
        || !TEST_ptr(cstream = SSL_accept_stream(clientssl,
                         SSL_ACCEPT_STREAM_NO_BLOCK)))
        goto err;

    /* The client reads it to the end, so its receive part is terminal. */
    for (i = 0;; i++) {
        if (!TEST_int_lt(i, 10))
            goto err;
        if (SSL_read_ex(cstream, buf, sizeof(buf), &readbytes))
            continue;
        if (SSL_get_error(cstream, 0) == SSL_ERROR_ZERO_RETURN)
            break;
        if (!TEST_int_eq(SSL_get_error(cstream, 0), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(SSL_handle_events(serverssl), 1)
            || !TEST_int_eq(SSL_handle_events(clientssl), 1))
            goto err;
    }

    /* Write, conclude and free the stream while the data is still pending. */
    sid = SSL_get_stream_id(cstream);
    if (!TEST_true(SSL_write_ex(cstream, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg))
        || !TEST_true(SSL_stream_conclude(cstream, 0)))
        goto err;
    SSL_free(cstream);
    cstream = NULL;

    /*
     * The stream is deleted and its receive part is terminal, but the peer has
     * not acknowledged the data yet, so it must not be collected.
     */
    if (!TEST_ptr(qs = ossl_quic_stream_map_get_by_id(qsm, sid))
        || !TEST_true(qs->deleted)
        || !TEST_int_eq(qs->recv_state, QUIC_RSTREAM_STATE_DATA_READ)
        || !TEST_true(qs->send_state == QUIC_SSTREAM_STATE_SEND
            || qs->send_state == QUIC_SSTREAM_STATE_DATA_SENT)
        || !TEST_false(qs->ready_for_gc))
        goto err;

    /* Sent, but still not acknowledged: the stream must remain. */
    if (!TEST_int_eq(SSL_handle_events(clientssl), 1)
        || !TEST_ptr(qs = ossl_quic_stream_map_get_by_id(qsm, sid))
        || !TEST_int_ne(qs->send_state, QUIC_SSTREAM_STATE_DATA_RECVD)
        || !TEST_false(qs->ready_for_gc))
        goto err;

    /*
     * The server receives all of the data and the FIN. Once the client has
     * seen that acknowledged, the stream is collected.
     */
    for (i = 0; i < 1000; i++) {
        if (!eof) {
            if (SSL_read_ex(sstream, buf + total, sizeof(buf) - total,
                    &readbytes))
                total += readbytes;
            else if (SSL_get_error(sstream, 0) == SSL_ERROR_ZERO_RETURN)
                eof = 1;
            else if (!TEST_int_eq(SSL_get_error(sstream, 0),
                         SSL_ERROR_WANT_READ))
                goto err;
        }
        if (eof && ossl_quic_stream_map_get_by_id(qsm, sid) == NULL)
            break;
        if (!TEST_int_eq(SSL_handle_events(serverssl), 1)
            || !TEST_int_eq(SSL_handle_events(clientssl), 1))
            goto err;
        OSSL_sleep(1);
    }

    if (!TEST_true(eof)
        || !TEST_mem_eq(buf, total, msg, sizeof(msg))
        || !TEST_ptr_null(ossl_quic_stream_map_get_by_id(qsm, sid)))
        goto err;

    testresult = 1;
err:
    SSL_free(cstream);
    SSL_free(sstream);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Check SSL_net_read_desired() and SSL_net_write_desired() return the expected
 * values for every object in the given list.
 */
static int check_net_desired(SSL **objs, size_t num_objs, int read_desired,
    int write_desired)
{
    size_t i;

    for (i = 0; i < num_objs; i++) {
        if (!TEST_int_eq(SSL_net_read_desired(objs[i]), read_desired)
            || !TEST_int_eq(SSL_net_write_desired(objs[i]), write_desired)) {
            TEST_info("object %zu", i);
            return 0;
        }
    }

    return 1;
}

/*
 * Process events on both connections until len bytes have been read from
 * *rstream and neither side has datagrams queued for transmission. If *rstream
 * is NULL it is accepted from rconn once the peer's data arrives.
 */
static int net_desired_drain(SSL *wconn, SSL *rconn, SSL **rstream,
    size_t len)
{
    unsigned char buf[1024];
    size_t total = 0, readbytes;
    int i;

    for (i = 0; i < 1000; i++) {
        if (total == len
            && !SSL_net_write_desired(wconn)
            && !SSL_net_write_desired(rconn))
            return 1;

        SSL_handle_events(rconn);
        if (*rstream == NULL)
            *rstream = SSL_accept_stream(rconn, 0);
        while (*rstream != NULL && total < len
            && SSL_read_ex(*rstream, buf, sizeof(buf), &readbytes))
            total += readbytes;
        SSL_handle_events(wconn);
    }

    TEST_info("read %zu of %zu bytes", total, len);
    return 0;
}

/*
 * Test SSL_net_read_desired() and SSL_net_write_desired() on all classes of
 * QUIC object: listeners, connections and streams. The datagram BIO pair is
 * given small write buffers so that a burst of stream data cannot be written
 * to the network all at once, which must be reflected by
 * SSL_net_write_desired() until the peer has drained it.
 */
static int test_net_desired(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    SSL *cstream = NULL, *sstream = NULL;
    SSL *client_objs[2], *server_objs[3];
    BIO *cbio = NULL, *sbio = NULL;
    BIO_ADDR *addr = NULL;
    struct in_addr ina;
    static unsigned char data[16384];
    size_t written;
    int testresult = 0, i;

    ina.s_addr = htonl(0x1f000001);

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx())
        || !TEST_true(BIO_new_bio_dgram_pair(&cbio, 4096, &sbio, 4096))
        || !TEST_ptr(addr = create_addr(&ina, 8040))
        || !TEST_true(bio_addr_bind(sbio, addr)))
        goto err;
    addr = NULL;

    qlistener = ql_create(sctx, sbio);
    sbio = NULL;
    if (!TEST_ptr(qlistener))
        goto err;

    /* A running listener wants to read but has nothing to write */
    SSL_handle_events(qlistener);
    if (!check_net_desired(&qlistener, 1, 1, 0))
        goto err;

    if (!TEST_ptr(clientssl = SSL_new(cctx))
        || !check_net_desired(&clientssl, 1, 0, 0)
        || !TEST_ptr(addr = create_addr(&ina, 8040))
        || !TEST_true(bio_addr_bind(cbio, addr)))
        goto err;
    if (!TEST_true(qc_init(clientssl, addr))) {
        addr = NULL;
        goto err;
    }
    addr = NULL;
    SSL_set_bio(clientssl, cbio, cbio);
    cbio = NULL;

    for (i = 0; i < 100 && serverssl == NULL; i++) {
        if (!TEST_int_le(SSL_connect(clientssl), 0))
            goto err;
        SSL_handle_events(qlistener);
        serverssl = SSL_accept_connection(qlistener, 0);
    }

    if (!TEST_ptr(serverssl)
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0))
        || !TEST_true(SSL_set_default_stream_mode(clientssl,
            SSL_DEFAULT_STREAM_MODE_NONE))
        || !TEST_true(SSL_set_default_stream_mode(serverssl,
            SSL_DEFAULT_STREAM_MODE_NONE))
        || !TEST_true(SSL_set_incoming_stream_policy(serverssl,
            SSL_INCOMING_STREAM_POLICY_ACCEPT, 0))
        || !TEST_ptr(cstream = SSL_new_stream(clientssl, 0))
        || !TEST_true(net_desired_drain(clientssl, serverssl, &sstream, 0)))
        goto err;

    client_objs[0] = clientssl;
    client_objs[1] = cstream;

    /* Connected and idle: wants to read, nothing to write */
    if (!check_net_desired(client_objs, OSSL_NELEM(client_objs), 1, 0))
        goto err;

    /*
     * Write more than fits in the client's network write buffer. The excess
     * stays queued, so the client must now want to write.
     */
    if (!TEST_true(SSL_write_ex(cstream, data, sizeof(data), &written))
        || !TEST_size_t_eq(written, sizeof(data))
        || !check_net_desired(client_objs, OSSL_NELEM(client_objs), 1, 1))
        goto err;

    /* Once the server has consumed everything the client no longer wants to write */
    if (!TEST_true(net_desired_drain(clientssl, serverssl, &sstream,
            sizeof(data)))
        || !check_net_desired(client_objs, OSSL_NELEM(client_objs), 1, 0))
        goto err;

    /*
     * The server connection and stream share the listener's reactor, so all
     * three must report the same state.
     */
    server_objs[0] = qlistener;
    server_objs[1] = serverssl;
    server_objs[2] = sstream;

    if (!check_net_desired(server_objs, OSSL_NELEM(server_objs), 1, 0))
        goto err;

    if (!TEST_true(SSL_write_ex(sstream, data, sizeof(data), &written))
        || !TEST_size_t_eq(written, sizeof(data))
        || !check_net_desired(server_objs, OSSL_NELEM(server_objs), 1, 1))
        goto err;

    if (!TEST_true(net_desired_drain(serverssl, clientssl, &cstream,
            sizeof(data)))
        || !check_net_desired(server_objs, OSSL_NELEM(server_objs), 1, 0)
        || !check_net_desired(client_objs, OSSL_NELEM(client_objs), 1, 0))
        goto err;

    testresult = 1;
err:
    SSL_free(sstream);
    SSL_free(cstream);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    BIO_free(cbio);
    BIO_free(sbio);
    BIO_ADDR_free(addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * When the server has a different primary group than the client, the server
 * should not fail on the client hello retry.
 */
static int test_client_hello_retry(void)
{
#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_ECX)
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    int testresult = 0, i = 0, ret = 0;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;
    /*
     * set the specific groups for the test
     */
    if (!TEST_true(SSL_CTX_set1_groups_list(cctx, "secp384r1:secp256r1")))
        goto err;
    if (!TEST_true(SSL_CTX_set1_groups_list(sctx, "secp256r1")))
        goto err;

    if (!create_quic_ssl_objects(sctx, cctx, &qlistener, &clientssl))
        goto err;

    /* Send ClientHello and server retry */
    for (i = 0; i < 2; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto err;
        SSL_handle_events(qlistener);
    }

    /* We expect a server SSL object which has not yet completed its handshake */
    serverssl = SSL_accept_connection(qlistener, 0);

    /* Call SSL_accept() and SSL_connect() until we are connected */
    if (!TEST_ptr(serverssl)
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE, 0, 0)))
        goto err;

    testresult = 1;

err:
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_free(qlistener);

    return testresult;
#else
    return TEST_skip("EC(X) keys are not supported in this build");
#endif
}

/* family = AF_INET (alen=4) or AF_INET6 (alen=16) */
static int create_quic_ssl_objects_seed_peer(SSL_CTX *sctx, SSL_CTX *cctx,
    SSL **lssl, SSL **cssl,
    int family,
    const unsigned char *srv_ip, uint16_t srv_port,
    const unsigned char *cli_ip, uint16_t cli_port)
{
    BIO *cbio = NULL, *sbio = NULL;
    BIO_ADDR *srv_local = NULL, *cli_local = NULL;
    BIO_ADDR *srv_peer = NULL, *srv_peer2 = NULL;
    size_t alen = (family == AF_INET) ? 4 : 16;
    int ret = 0;

    *cssl = *lssl = NULL;

    if (!TEST_true(BIO_new_bio_dgram_pair(&cbio, 0, &sbio, 0)))
        goto err;

    /* server local bind (in-memory dgram pair metadata) */
    if (!TEST_ptr(srv_local = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(srv_local, family, srv_ip, alen, htons(srv_port)))
        || !TEST_true(bio_addr_bind(sbio, srv_local)))
        goto err;
    srv_local = NULL; /* set0 consumed */

    /* seed peer on the BIO we give the listener (so port's net BIO sees it) */
    if (!TEST_ptr(srv_peer = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(srv_peer, family, cli_ip, alen, htons(cli_port))))
        goto err;
    (void)BIO_ctrl(sbio, BIO_CTRL_DGRAM_SET_PEER, 0, srv_peer);
    BIO_ADDR_free(srv_peer);
    srv_peer = NULL;

    /* create listener */
    if (!TEST_ptr(*lssl = ql_create(sctx, sbio)))
        goto err;
    sbio = NULL;

    /* also seed on the listener's current wbio (covers wrapping) */
    if (!TEST_ptr(srv_peer2 = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(srv_peer2, family, cli_ip, alen, htons(cli_port))))
        goto err;
    (void)BIO_ctrl(SSL_get_wbio(*lssl), BIO_CTRL_DGRAM_SET_PEER, 0, srv_peer2);
    BIO_ADDR_free(srv_peer2);
    srv_peer2 = NULL;

    /* client object + local bind */
    if (!TEST_ptr(*cssl = SSL_new(cctx)))
        goto err;

    if (!TEST_ptr(cli_local = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(cli_local, family, cli_ip, alen, htons(cli_port)))
        || !TEST_true(bio_addr_bind(cbio, cli_local)))
        goto err;
    cli_local = NULL; /* consumed */

    /* qc_init needs server addr (fresh copy) */
    if (!TEST_ptr(srv_peer = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(srv_peer, family, srv_ip, alen, htons(srv_port)))
        || !TEST_true(qc_init(*cssl, srv_peer)))
        goto err;
    BIO_ADDR_free(srv_peer);
    srv_peer = NULL;

    SSL_set_bio(*cssl, cbio, cbio);
    cbio = NULL;

    ret = 1;

err:
    if (!ret) {
        SSL_free(*cssl);
        SSL_free(*lssl);
        *cssl = *lssl = NULL;
    }
    BIO_free(cbio);
    BIO_free(sbio);
    BIO_ADDR_free(srv_local);
    BIO_ADDR_free(cli_local);
    BIO_ADDR_free(srv_peer);
    BIO_ADDR_free(srv_peer2);

    return ret;
}

/* Parameterized test: family=AF_INET/AF_INET6, e.g. "127.0.0.1" / "::1" */
static int test_quic_peer_addr_common(int family,
    const char *srv_str, uint16_t srv_port,
    const char *cli_str, uint16_t cli_port)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *qlistener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *got = NULL;
    unsigned char srv_ip[16], cli_ip[16], raw[16];
    size_t alen = (family == AF_INET) ? 4 : 16, rawlen = 0;
    int ret, ok = 0;

#if defined(_WIN32)
    /* OpenSSL's tests usually call BIO_sock_init() elsewhere; safe to call here too */
    BIO_sock_init();
#endif

    if (!TEST_int_eq(inet_pton(family, srv_str, srv_ip), 1)
        || !TEST_int_eq(inet_pton(family, cli_str, cli_ip), 1))
        goto err;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    if (!TEST_true(create_quic_ssl_objects_seed_peer(sctx, cctx,
            &qlistener, &clientssl,
            family,
            srv_ip, srv_port,
            cli_ip, cli_port)))
        goto err;

    /* Minimal QUIC progress */
    ret = SSL_connect(clientssl);
    if (!TEST_true(ret <= 0))
        goto err;
    SSL_handle_events(qlistener);

    ret = SSL_connect(clientssl);
    if (!TEST_true(ret <= 0))
        goto err;
    SSL_handle_events(qlistener);

    /* Accept connection (pre-handshake) */
    if (!TEST_ptr(serverssl = SSL_accept_connection(qlistener, 0)))
        goto err;

    /* Server sees client */
    if (!TEST_ptr(got = BIO_ADDR_new()))
        goto err;
    BIO_ADDR_clear(got);

    if (!TEST_int_eq(SSL_get_peer_addr(serverssl, got), 1)
        || !TEST_int_eq(BIO_ADDR_family(got), family)
        || !TEST_true(BIO_ADDR_rawaddress(got, raw, &rawlen))
        || !TEST_size_t_eq(rawlen, alen)
        || !TEST_mem_eq(raw, rawlen, cli_ip, alen)
        || !TEST_int_eq((int)ntohs(BIO_ADDR_rawport(got)), (int)cli_port))
        goto err;

    /* Client sees server */
    BIO_ADDR_clear(got);
    if (!TEST_int_eq(SSL_get_peer_addr(clientssl, got), 1)
        || !TEST_int_eq(BIO_ADDR_family(got), family)
        || !TEST_true(BIO_ADDR_rawaddress(got, raw, &rawlen))
        || !TEST_size_t_eq(rawlen, alen)
        || !TEST_mem_eq(raw, rawlen, srv_ip, alen)
        || !TEST_int_eq((int)ntohs(BIO_ADDR_rawport(got)), (int)srv_port))
        goto err;

    ok = 1;

err:
    BIO_ADDR_free(got);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return ok;
}

static int test_quic_peer_addr_v4(void)
{
    return test_quic_peer_addr_common(AF_INET,
        "127.0.0.1", 4433,
        "127.0.0.2", 4434);
}

#if OPENSSL_USE_IPV6
static int test_quic_peer_addr_v6(void)
{
    return test_quic_peer_addr_common(AF_INET6,
        "::1", 4433,
        "::2", 4434);
}

/*
 * Test to ensure the use of getpeername in dgram bios
 * doesn't return uninitialized data
 */
static int test_quic_detect_peer_addr_v6(void)
{
    int ret = 0;
    BIO *cbio = NULL, *sbio = NULL;
    int csock, ssock;
    BIO_ADDR *caddr = NULL, *saddr = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *client = NULL, *server = NULL;
    struct in6_addr v6addr = IN6ADDR_LOOPBACK_INIT;
    int rc, i;
    static unsigned char alpn[] = { 8, 'o', 's', 's', 'l', 't', 'e', 's', 't' };
    BIO_ADDR test_addr = { 0 };
    int serr;
    SSL *sconn = NULL;

    /*
     * Create 2 ipv6 addresses
     */
    caddr = create_addr6(&v6addr, 4080);
    saddr = create_addr6(&v6addr, 8040);

    if (!TEST_ptr(caddr) || !TEST_ptr(saddr)) {
        ret = TEST_skip("Platform can't create ipv6 addresses");
        goto out;
    }

    /*
     * Create udp sockets for each, set them to nonblocking
     * bind them to their respective addresses
     */
    csock = BIO_socket(BIO_ADDR_family(caddr), SOCK_DGRAM, IPPROTO_UDP, 0);
    ssock = BIO_socket(BIO_ADDR_family(saddr), SOCK_DGRAM, IPPROTO_UDP, 0);

    if (!TEST_int_ne(csock, INVALID_SOCKET) || !TEST_int_ne(ssock, INVALID_SOCKET)) {
        ret = TEST_skip("Platform can't create ipv6 sockets");
        BIO_closesocket(csock);
        BIO_closesocket(ssock);
        goto out;
    }
    if (!TEST_true(BIO_socket_nbio(csock, 1))
        || !TEST_true(BIO_socket_nbio(ssock, 1))) {
        BIO_closesocket(csock);
        BIO_closesocket(ssock);
        goto out;
    }

    if (!TEST_true(BIO_bind(csock, caddr, BIO_SOCK_REUSEADDR))
        || !TEST_true(BIO_bind(ssock, saddr, BIO_SOCK_REUSEADDR))) {
        ret = TEST_skip("Platform can't bind ipv6 addresses");
        BIO_closesocket(csock);
        BIO_closesocket(ssock);
        goto out;
    }

    /*
     * Note we must use dgram bios here, not dgram bio pairs, as we
     * need the bio to call getpeername when we use the DETECT ctrl below
     */
    cbio = BIO_new_dgram(csock, BIO_CLOSE);
    if (!TEST_ptr(cbio)) {
        /*
         * If we can't bind the bio to an ipv6 socket, then
         * this platform doesn't support ipv6
         */
        BIO_closesocket(csock);
        BIO_closesocket(ssock);
        ret = TEST_skip("Platform does not support IPv6");
        goto out;
    }
    sbio = BIO_new_dgram(ssock, BIO_CLOSE);
    if (!TEST_ptr(sbio)) {
        BIO_closesocket(ssock);
        goto out;
    }

    /*
     * Setup out SSL contexts and objects
     */
    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto out;
    if (!TEST_ptr((server = SSL_new_listener(sctx, 0)))
        || !TEST_ptr(client = SSL_new(cctx)))
        goto out;

    /*
     * Connect the socket before starting the SSL connection,
     * doing so drives the BIO to auto detect the peer address
     * When the SSL handshake starts.
     * If we set it locally before the SSL_connect, then the QUIC
     * stack has no need to auto detect.
     */
    if (!TEST_true(BIO_connect(csock, saddr, 0)))
        goto out;

    SSL_set_bio(server, sbio, sbio);
    SSL_set_bio(client, cbio, cbio);
    cbio = sbio = NULL;

    if (!TEST_false(SSL_set_alpn_protos(client, alpn, sizeof(alpn))))
        goto out;

    if (!TEST_true(SSL_listen(server)))
        goto out;
    if (!TEST_true(SSL_set_blocking_mode(client, 0)))
        goto out;

    if (!TEST_true(SSL_set_tlsext_host_name(client, "localhost")))
        goto out;

    /*
     * Send ClientHello and server retry.  The connection doesn't actually
     * have to complete, it just needs to start connecting so that QUIC detects
     * the peer address.
     */
    for (i = 0; i < 5; i++) {
        rc = SSL_connect(client);
        if (rc <= 0) {
            serr = SSL_get_error(client, rc);

            if (serr == SSL_ERROR_SYSCALL) {
                if (!TEST_true(SSL_get_peer_addr(client, &test_addr))
                    || !TEST_mem_eq(&test_addr.s_in6.sin6_addr,
                        sizeof(struct in6_addr),
                        &saddr->s_in6.sin6_addr, sizeof(struct in6_addr)))
                    goto out;
                ret = TEST_skip("Platform does not support operating on connected sockets");
                goto out;
            }
            if (!TEST_int_eq(serr, SSL_ERROR_WANT_READ))
                goto out;
        }
        SSL_handle_events(server);
        sconn = SSL_accept_connection(server, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        if (sconn != NULL) {
            TEST_info("Connection established\n");
            break;
        }
    }

    /*
     * Fetch the peer address and compare it to the server address we allocated
     * above, making sure that they match
     */
    if (!TEST_true(SSL_get_peer_addr(client, &test_addr)))
        goto out;
    if (!TEST_mem_eq(&test_addr.s_in6.sin6_addr, sizeof(struct in6_addr),
            &saddr->s_in6.sin6_addr, sizeof(struct in6_addr)))
        goto out;
    ret = 1;

out:
    SSL_free(server);
    SSL_free(client);
    SSL_free(sconn);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free(cbio);
    BIO_free(sbio);
    BIO_ADDR_free(caddr);
    BIO_ADDR_free(saddr);
    return ret;
}
#endif

/*
 * Advance the fake clock to the next QUIC timer event when both endpoints are
 * idle, consuming no real time.
 */
static void quic_advance_time(SSL *clientssl, SSL *serverssl)
{
    struct timeval tv;
    int inf = 0;
    OSSL_TIME delay = ossl_time_infinite(), t;

    /* If there is data waiting to be processed, do not wait - tick instead. */
    if (BIO_pending(SSL_get_rbio(clientssl)) > 0)
        return;

    if (SSL_get_event_timeout(clientssl, &tv, &inf) && !inf) {
        t = ossl_time_from_timeval(tv);
        if (ossl_time_compare(t, delay) < 0)
            delay = t;
    }
    if (SSL_get_event_timeout(serverssl, &tv, &inf) && !inf) {
        t = ossl_time_from_timeval(tv);
        if (ossl_time_compare(t, delay) < 0)
            delay = t;
    }

    if (!ossl_time_is_infinite(delay))
        fake_now = ossl_time_add(fake_now, delay);
}

static int test_quic_handshake_multipkt_mfail(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *qlistener = NULL;
    QUIC_CHANNEL *sch = NULL, *cch = NULL;
    int ret = 0, rc = 0, err, i;

    if (!TEST_ptr(sctx = create_server_ctx())
        || !TEST_ptr(cctx = create_client_ctx()))
        goto err;

    if (!create_quic_ssl_objects_ex(sctx, cctx, NULL,
            &qlistener, &clientssl, 1))
        goto err;

    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "localhost")))
        goto err;

    /* Get the listener to bind a channel we can accept. */
    for (i = 0; i < 10; i++) {
        rc = SSL_connect(clientssl);
        if (rc <= 0) {
            err = SSL_get_error(clientssl, rc);
            if (!TEST_true(err == SSL_ERROR_WANT_READ
                    || err == SSL_ERROR_WANT_WRITE))
                goto err;
        }
        SSL_handle_events(qlistener);

        serverssl = SSL_accept_connection(qlistener, 0);
        if (serverssl != NULL)
            break;
    }
    if (!TEST_ptr(serverssl)
        || !TEST_false(SSL_is_init_finished(serverssl)))
        goto err;

    if (!TEST_ptr(sch = ossl_quic_conn_get_channel(serverssl)))
        goto err;

    /* Do handshake until the server reaches the first flight. */
    for (i = 0; i < 10; i++) {
        rc = SSL_do_handshake(clientssl);
        if (rc <= 0) {
            err = SSL_get_error(clientssl, rc);
            if (!TEST_true(err == SSL_ERROR_WANT_READ
                    || err == SSL_ERROR_WANT_WRITE))
                goto err;
        }
        if (ossl_quic_channel_is_term_any(sch))
            goto err;
        SSL_handle_events(serverssl);
        if (sch->tx_enc_level >= QUIC_ENC_LEVEL_HANDSHAKE)
            break;
        quic_advance_time(clientssl, serverssl);
    }
    if (!TEST_int_lt(i, 10))
        goto err;

    /* Process the multi-packet datagram under mfail. */
    MFAIL_start();
    rc = SSL_do_handshake(clientssl);
    MFAIL_end();

    /* A fatal injected failure may terminate the connection - bail if so. */
    if (rc <= 0) {
        err = SSL_get_error(clientssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
            goto err;
    }

    if (!TEST_ptr(cch = ossl_quic_conn_get_channel(clientssl)))
        goto err;

    /* Connection still live so get the handshake to converge. */
    for (i = 0; i < 10; i++) {
        rc = SSL_do_handshake(clientssl);
        if (rc == 1)
            break;

        err = SSL_get_error(clientssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            ret = -1;
            goto err;
        }

        if (ossl_quic_channel_is_term_any(cch)
            || ossl_quic_channel_is_term_any(sch))
            goto err;

        SSL_handle_events(serverssl);
        quic_advance_time(clientssl, serverssl);
    }
    if (!TEST_int_lt(i, 10)) {
        ret = is_fips && fips_provider_version_match(libctx, ">=3.5.0 <4.1.0")
            ? 0
            : -1;
        goto err;
    }

    ret = 1;

err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(qlistener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return ret;
}

/*
 * Test ECH with quic. QUIC carries its transport parameters as a custom
 * extension, so idx 1 also forces a HelloRetryRequest to check that the
 * custom extension is added again to the second inner ClientHello.
 */
static int test_ech(int idx)
{
    /*
     * Don't try this test if various ECC things are set of unavailable
     * or we're in a no-ech build
     */
#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_ECX) || defined(OPENSSL_NO_ECH)
    propq = NULL; /* avoid unused var warning */
    return 1;
#else
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    char *rinner = NULL, *router = NULL;
    const char *inner = "inner.example.com";
    int testresult = 0;
    /* p256 ech key pair with public name server.example */
    const char echpem[] = "-----BEGIN PRIVATE KEY-----\n"
                          "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+Ygt9nhASeoYbzo2\n"
                          "Nz/jGFAdeTo25SVYWQvnf86qzbahRANCAARS9QqkjJU311J7kS8LsyISJ8xYFbJ5\n"
                          "5BX/pu4QiFXJ3dEGrjYh4PDH/ehFfaqZgtRRg2r/AP+vwkLiP2mqCfdv\n"
                          "-----END PRIVATE KEY-----\n"
                          "-----BEGIN ECHCONFIG-----\n"
                          "AGL+DQBezwAQAEEEUvUKpIyVN9dSe5EvC7MiEifMWBWyeeQV/6buEIhVyd3RBq42\n"
                          "IeDwx/3oRX2qmYLUUYNq/wD/r8JC4j9pqgn3bwAEAAEAAQAOc2VydmVyLmV4YW1w\n"
                          "bGUAAA==\n"
                          "-----END ECHCONFIG-----\n";
    const char ec_pub[] = "AGL+DQBezwAQAEEEUvUKpIyVN9dSe5EvC7MiEifMWBWyeeQV/6buEIhVyd3RBq42"
                          "IeDwx/3oRX2qmYLUUYNq/wD/r8JC4j9pqgn3bwAEAAEAAQAOc2VydmVyLmV4YW1w"
                          "bGUAAA==";
    size_t ec_publen = sizeof(ec_pub) - 1;
    BIO *in = NULL;
    OSSL_ECHSTORE *es = NULL;

    /* HPKE and FIPS are not friends, so don't test in that case */
    if (is_fips) {
        TEST_info("No real ECH test as is_fips is set\n");
        return 1;
    } else {
        TEST_info("Doing real ECH test as is_fips is not set\n");
    }

    /* make an OSSL_ECHSTORE for echpem */
    if ((in = BIO_new(BIO_s_mem())) == NULL
        || BIO_write(in, echpem, (int)strlen(echpem)) <= 0
        || !TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_FOR_RETRY)))
        goto err;

    cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    sctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method());
    /* set OSSL_ECHSTORE for server */
    if (!TEST_ptr(sctx) || !TEST_true(SSL_CTX_set1_echstore(sctx, es)))
        goto err;

    /* client key share is X25519 only, server accepts P-256 only: HRR */
    if (idx == 1
        && (!TEST_ptr(cctx)
            || !TEST_true(SSL_CTX_set1_groups_list(cctx, "X25519:P-256"))
            || !TEST_true(SSL_CTX_set1_groups_list(sctx, "P-256"))))
        goto err;

    if (!TEST_ptr(cctx)
        || !TEST_true(qtest_create_quic_objects_ex(libctx, cctx, sctx, cert,
            privkey,
            QTEST_FLAG_FAKE_TIME,
            &listener,
            &clientquic, NULL, NULL)))
        goto err;

    /* set echconfig for client */
    if (!TEST_true(SSL_set1_ech_config_list(clientquic,
            (unsigned char *)ec_pub, ec_publen))
        || !TEST_true(SSL_set_tlsext_host_name(clientquic, inner)))
        goto err;
    /* we expect the connection to succeed */
    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto err;
    SSL_set_verify_result(clientquic, X509_V_OK);
    if (!TEST_int_eq(SSL_ech_get1_status(clientquic, &rinner, &router),
            SSL_ECH_STATUS_SUCCESS))
        goto err;

    testresult = 1;
err:
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    OPENSSL_free(router);
    OPENSSL_free(rinner);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    OSSL_ECHSTORE_free(es);
    BIO_free_all(in);

    return testresult;
#endif
}

static int test_quic_resize_txe(void)
{
    SSL_CTX *cctx = NULL;
    SSL *clientquic = NULL, *listener = NULL, *serverquic = NULL;
    QUIC_CHANNEL *ch = NULL;
    unsigned char msg[] = "resize test";
    unsigned char buf[sizeof(msg)];
    size_t numbytes = 0;
    int ret = 0;

    if (!TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method())))
        goto end;

    if (!TEST_true(qtest_create_quic_objects_ex(libctx, cctx, NULL,
            cert, privkey, 0,
            &listener, &clientquic,
            NULL, NULL)))
        goto end;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, clientquic,
            &serverquic)))
        goto end;

    /*
     * Client writes first to open stream 0 (client-initiated bidirectional).
     * The server must see the stream before it can write back on it.
     */
    if (!TEST_true(SSL_write_ex(clientquic, msg, sizeof(msg), &numbytes))
        || !TEST_size_t_eq(numbytes, sizeof(msg)))
        goto end;

    SSL_handle_events(listener);
    if (!TEST_true(SSL_read_ex(serverquic, buf, sizeof(buf), &numbytes)))
        goto end;

    /*
     * Increase the server's QTX MDPL above the initial allocation size
     * (QUIC_MIN_INITIAL_DGRAM_LEN = 1200). All TXEs in the free list have
     * alloc_len = 1200, so the next write will trigger qtx_resize_txe.
     */
    ch = ossl_quic_conn_get_channel(serverquic);
    if (!TEST_true(ossl_qtx_set_mdpl(ch->qtx,
            QUIC_MIN_INITIAL_DGRAM_LEN + 250)))
        goto end;

    /* Trigger a server write: exercises qtx_resize_txe via qtx_reserve_txe */
    if (!TEST_true(SSL_write_ex(serverquic, msg, sizeof(msg), &numbytes))
        || !TEST_size_t_eq(numbytes, sizeof(msg)))
        goto end;

    SSL_handle_events(listener);
    SSL_handle_events(clientquic);

    if (!TEST_true(SSL_read_ex(clientquic, buf, sizeof(buf), &numbytes))
        || !TEST_mem_eq(buf, numbytes, msg, sizeof(msg)))
        goto end;

    ret = 1;
end:
    SSL_free(serverquic);
    SSL_free(listener);
    SSL_free(clientquic);
    SSL_CTX_free(cctx);
    return ret;
}

static int test_ssl_new_mfail(void)
{
    int ret = 0;
    SSL_CTX *cctx = NULL;
    SSL *clientquic = NULL;

    if (!TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method())))
        goto err;

    MFAIL_start();
    clientquic = SSL_new(cctx);
    MFAIL_end();

    if (clientquic != NULL)
        ret = 1;

err:
    SSL_free(clientquic);
    SSL_CTX_free(cctx);

    return ret;
}

#define PENDING_LIMIT 5
#define HANDSHAKE_STEPS 10
static int test_pending_limit(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl_listener = NULL, *serverssl = NULL;
    SSL *extra_clients[PENDING_LIMIT * 2] = { NULL };
    BIO *bio;
    unsigned int i, handshake_step;
    int done;
    int testresult = 0;
    int ok;
    QUIC_PORT *port;
    size_t pending_connections = 0;

    if (!TEST_true(create_quic_ctx_pair(libctx, &cctx, &sctx, cert, privkey)))
        return 0;

    if (!TEST_true(create_quic_conn_objects(cctx, sctx, &clientssl, &serverssl_listener)))
        goto end;

    ok = SSL_set_generic_value_uint(serverssl_listener,
        SSL_VALUE_QUIC_MAX_PENDING_CONNS, PENDING_LIMIT);
    if (!TEST_true(ok)) {
        TEST_info("%s call to SSL_set_generic_request_uint"
                  "(SSL_VALUE_QUIC_MAX_PENDING_CONNS failed",
            OPENSSL_FUNC);
        goto end;
    }

    if (!TEST_true(SSL_listen(serverssl_listener))) {
        TEST_info("%s SSL_listen() failed", OPENSSL_FUNC);
        goto end;
    }

    port = ossl_quic_listener_get_port(serverssl_listener);
    if (!TEST_ptr(port))
        goto end;

    bio = SSL_get_rbio(clientssl);
    if (!TEST_ptr(bio))
        goto end;

    if (!TEST_ptr_eq(bio, SSL_get_wbio(clientssl)))
        goto end;

    for (i = 0; i < OSSL_NELEM(extra_clients); i++) {
        extra_clients[i] = create_quic_client(cctx, bio);
        if (!TEST_ptr(extra_clients[i]))
            goto end;
    }

    for (i = 0; i < PENDING_LIMIT; i++) {
        handshake_step = 0;
        done = 0;
        while (!done && handshake_step++ < HANDSHAKE_STEPS) {
            /*
             * connections are never accepted by the server. The SSL_connect()
             * for non-blocking client returns -1 to keep connect retrying
             */
            if (!TEST_int_lt(SSL_connect(extra_clients[i]), 0))
                goto end;
            SSL_handle_events(serverssl_listener);
            pending_connections = ossl_quic_port_get_num_incoming_channels(port);
            done = (pending_connections == (i + 1));
        }
    }

    if (!TEST_size_t_eq(pending_connections, PENDING_LIMIT))
        goto end;

    /*
     * initiate yet another connection. The connection must not be inserted
     * to pending queue. The pending_connections must be 5.
     */
    for (i = PENDING_LIMIT; i < OSSL_NELEM(extra_clients); i++) {
        handshake_step = 0;
        done = 0;
        while (!done && handshake_step++ < HANDSHAKE_STEPS) {
            /*
             * connections are never accepted by the server. The SSL_connect()
             * for non-blocking client returns -1 to keep connect retrying
             */
            if (!TEST_int_le(SSL_connect(extra_clients[i]), 0))
                goto end;
            SSL_handle_events(serverssl_listener);
            pending_connections = ossl_quic_port_get_num_incoming_channels(port);
            done = (pending_connections == (i + 1));
        }
    }
    pending_connections = ossl_quic_port_get_num_incoming_channels(port);
    if (!TEST_size_t_eq(pending_connections, PENDING_LIMIT))
        goto end;

    /*
     * accept one connection and check the length of the queue dropped to 4.
     */
    done = 0;
    handshake_step = 0;
    while (!done && handshake_step++ < HANDSHAKE_STEPS) {
        if (!TEST_int_lt(SSL_connect(extra_clients[0]), 0))
            goto end;
        SSL_handle_events(serverssl_listener);
        serverssl = SSL_accept_connection(serverssl_listener, 0);
        done = (serverssl != NULL);
    }
    pending_connections = ossl_quic_port_get_num_incoming_channels(port);
    if (!TEST_size_t_eq(pending_connections, PENDING_LIMIT - 1))
        goto end;

    testresult = 1;
end:
    for (i = 0; i < OSSL_NELEM(extra_clients); i++)
        SSL_free(extra_clients[i]);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_free(serverssl_listener);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int test_quic_set0_bio_leak(void)
{
    int testresult = 0;
    unsigned int i;
    SSL_CTX *ctx_client = NULL;
    SSL_CTX *ctx_server = NULL;
    SSL *ssl_c = NULL;
    SSL *ssl_l = NULL;
    SSL *ssl[2];
    BIO *bio = NULL;

    ctx_client = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    if (!TEST_ptr(ctx_client))
        goto end;

    ctx_server = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method());
    if (!TEST_ptr(ctx_server))
        goto end;

    ssl_c = SSL_new(ctx_client);
    if (!TEST_ptr(ssl_c))
        goto end;

    ssl_l = SSL_new_listener(ctx_server, 0);
    if (!TEST_ptr(ssl_l))
        goto end;

    bio = BIO_new(BIO_s_dgram_mem());
    if (!TEST_ptr(bio))
        goto end;

    ssl[0] = ssl_c;
    ssl[1] = ssl_l;

    for (i = 0; i < 2; i++) {
        /*
         * obtain reference to bio and pass it to SSL as reader bio
         */
        if (!TEST_true(BIO_up_ref(bio)))
            goto end;
        SSL_set0_rbio(ssl[i], bio);

        /*
         * obtain reference to bio and pass it to SSL as writer bio
         */
        if (!TEST_true(BIO_up_ref(bio)))
            goto end;
        SSL_set0_wbio(ssl[i], bio);

        /*
         * try to trigger reference leak. Setting the same bio to
         * ssl instance must free the reference to bio. The caller
         * to SSL_set0_{r,w}bio() always looses ownership.
         */
        if (!TEST_true(BIO_up_ref(bio)))
            goto end;
        SSL_set0_rbio(ssl[i], bio);

        if (!TEST_true(BIO_up_ref(bio)))
            goto end;
        SSL_set0_wbio(ssl[i], bio);
    }

    testresult = 1;

end:
    BIO_free(bio);
    SSL_free(ssl_l);
    SSL_free(ssl_c);
    SSL_CTX_free(ctx_server);
    SSL_CTX_free(ctx_client);

    return testresult;
}

/***********************************************************************************/
OPT_TEST_DECLARE_USAGE("provider config certsdir datadir\n")

static int reject_pending_conn_cb(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    ++*(int *)arg;
    return 0;
}

/*
 * Test that a listener whose new pending connection callback rejects every
 * connection discards them without deadlocking.
 */
static int test_reject_pending_conn(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *listener = NULL;
    int i, calls = 0, testresult = 0;

    if (!TEST_true(create_quic_ctx_pair(libctx, &cctx, &sctx, cert, privkey)))
        return 0;

    SSL_CTX_set_new_pending_conn_cb(sctx, reject_pending_conn_cb, &calls);

    if (!TEST_true(create_quic_conn_objects(cctx, sctx, &clientssl, &listener))
        || !TEST_true(SSL_listen(listener)))
        goto end;

    for (i = 0; i < 10 && calls == 0; i++) {
        if (!TEST_int_le(SSL_connect(clientssl), 0))
            goto end;
        SSL_handle_events(listener);
    }

    if (!TEST_int_gt(calls, 0)
        || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 0))
        goto end;

    testresult = 1;
end:
    SSL_free(clientssl);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return testresult;
}

#define MAX_STREAMS 250
#define STREAM_LIMIT 100
static int test_max_streams_limit(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *c_ssl = NULL, *l_ssl = NULL, *s_ssl = NULL;
    SSL *cs[MAX_STREAMS] = { 0 }, *ss[MAX_STREAMS] = { 0 };
    unsigned char buf[16];
    size_t bytes;
    int testresult = 0, ret, i, j, opened, accepted;

    if (!TEST_ptr(cctx = create_client_ctx()))
        goto end;

    if (!TEST_ptr(sctx = create_server_ctx()))
        goto end;

    if (!TEST_true(create_quic_ssl_objects(sctx, cctx, &l_ssl, &c_ssl)))
        goto end;

    for (i = 0; i < 2; i++) {
        ret = SSL_connect(c_ssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(c_ssl, ret), SSL_ERROR_WANT_READ))
            goto end;
        SSL_handle_events(l_ssl);
    }

    if (!TEST_ptr(s_ssl = SSL_accept_connection(l_ssl, 0)))
        goto end;

    if (!TEST_true(create_bare_ssl_connection(s_ssl, c_ssl,
            SSL_ERROR_NONE, 0, 0)))
        goto end;

    if (!TEST_true(SSL_set_default_stream_mode(c_ssl,
            SSL_DEFAULT_STREAM_MODE_NONE)))
        goto end;

    if (!TEST_true(SSL_set_default_stream_mode(s_ssl,
            SSL_DEFAULT_STREAM_MODE_NONE)))
        goto end;

    if (!TEST_true(SSL_set_incoming_stream_policy(s_ssl,
            SSL_INCOMING_STREAM_POLICY_ACCEPT, 0)))
        goto end;

    opened = 0;
    accepted = 0;
    for (i = 0; i < MAX_STREAMS; i++) {
        cs[i] = SSL_new_stream(c_ssl, SSL_STREAM_FLAG_NO_BLOCK);
        if (cs[i] == NULL)
            break;
        opened++;

        if (!TEST_true(SSL_write_ex(cs[i], "hello", sizeof("hello"), &bytes)))
            goto end;

        if (!TEST_true(SSL_stream_conclude(cs[i], 0)))
            goto end;

        if (!TEST_true(SSL_handle_events(c_ssl)))
            goto end;

        if (!TEST_true(SSL_handle_events(s_ssl)))
            goto end;

        ss[i] = SSL_accept_stream(s_ssl, SSL_ACCEPT_STREAM_NO_BLOCK);
        if (!TEST_ptr(ss[i]))
            goto end;
        accepted++;

        if (!TEST_true(SSL_handle_events(c_ssl)))
            goto end;

        if (!TEST_true(SSL_handle_events(s_ssl)))
            goto end;
    }

    if (!TEST_int_eq(opened, STREAM_LIMIT))
        goto end;

    /* read data from accepted streams and close them. */
    for (i = 0; i < accepted; i++) {
        j = 0;
        while (j < 10) {
            if (!TEST_true(SSL_handle_events(c_ssl)))
                goto end;

            if (!TEST_true(SSL_handle_events(s_ssl)))
                goto end;

            if (SSL_read_ex(ss[i], buf, sizeof(buf), &bytes))
                continue;

            if (SSL_get_error(ss[i], 0) == SSL_ERROR_ZERO_RETURN)
                break;

            j++;
        }

        if (!TEST_int_lt(j, 10)) {
            TEST_error("failed to read data from stream: %d", i);
            goto end;
        }

        if (!TEST_true(SSL_stream_conclude(ss[i], 0)))
            goto end;

        SSL_free(ss[i]);
        ss[i] = NULL;
    }

    /*
     * streams are closed, client should be able to create new stream.
     * It may take few round trips to ACK at least some FIN that confirms
     * stream is closed.
     */
    for (i = 0; i < 10; i++) {
        SSL *s;

        if (!TEST_true(SSL_handle_events(c_ssl)))
            goto end;

        if (!TEST_true(SSL_handle_events(s_ssl)))
            goto end;

        if ((s = SSL_new_stream(c_ssl, SSL_STREAM_FLAG_NO_BLOCK)) != NULL) {
            SSL_free(s);
            break;
        }
    }
    if (!TEST_int_lt(i, 10)) {
        TEST_error("Client could not open new stream after old got closed");
        goto end;
    }

    testresult = 1;

end:
    for (i = 0; i < MAX_STREAMS; i++) {
        SSL_free(cs[i]);
        SSL_free(ss[i]);
    }
    SSL_free(c_ssl);
    SSL_free(s_ssl);
    SSL_free(l_ssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);

    return testresult;
}

/*
 * Create a connection for stream limit tests. The connection uses fake time and
 * the server accepts incoming streams.
 */
static int create_stream_limit_conn(SSL_CTX **sctx, SSL_CTX **cctx,
    SSL **l_ssl, SSL **s_ssl, SSL **c_ssl)
{
    int i, ret;

    if (!TEST_ptr(*cctx = create_client_ctx())
        || !TEST_ptr(*sctx = create_server_ctx())
        || !TEST_true(create_quic_ssl_objects_ex(*sctx, *cctx, NULL,
            l_ssl, c_ssl, 1)))
        return 0;

    for (i = 0; i < 2; i++) {
        ret = SSL_connect(*c_ssl);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(*c_ssl, ret), SSL_ERROR_WANT_READ))
            return 0;
        SSL_handle_events(*l_ssl);
    }

    return TEST_ptr(*s_ssl = SSL_accept_connection(*l_ssl, 0))
        && TEST_true(create_bare_ssl_connection(*s_ssl, *c_ssl,
            SSL_ERROR_NONE, 0, 0))
        && TEST_true(SSL_set_default_stream_mode(*c_ssl,
            SSL_DEFAULT_STREAM_MODE_NONE))
        && TEST_true(SSL_set_default_stream_mode(*s_ssl,
            SSL_DEFAULT_STREAM_MODE_NONE))
        && TEST_true(SSL_set_incoming_stream_policy(*s_ssl,
            SSL_INCOMING_STREAM_POLICY_ACCEPT, 0));
}

/*
 * Client opens a stream, sends a message with FIN when conclude is set. Server
 * accepts the stream.
 */
static int open_and_accept_stream(SSL *c_ssl, SSL *s_ssl, uint64_t flags,
    int conclude, SSL **cs, SSL **ss)
{
    size_t bytes;

    return TEST_ptr(*cs = SSL_new_stream(c_ssl, flags | SSL_STREAM_FLAG_NO_BLOCK))
        && TEST_true(SSL_write_ex2(*cs, "hello", sizeof("hello"),
            conclude ? SSL_WRITE_FLAG_CONCLUDE : 0, &bytes))
        && TEST_true(SSL_handle_events(c_ssl))
        && TEST_true(SSL_handle_events(s_ssl))
        && TEST_ptr(*ss = SSL_accept_stream(s_ssl, SSL_ACCEPT_STREAM_NO_BLOCK));
}

/* Read the message sent by open_and_accept_stream() and the FIN. */
static int read_to_fin(SSL *stream)
{
    unsigned char buf[16];
    size_t bytes;

    return TEST_true(SSL_read_ex(stream, buf, sizeof(buf), &bytes))
        && TEST_size_t_eq(bytes, sizeof("hello"))
        && TEST_false(SSL_read_ex(stream, buf, sizeof(buf), &bytes))
        && TEST_int_eq(SSL_get_error(stream, 0), SSL_ERROR_ZERO_RETURN);
}

/*
 * The peer must be able to use the whole stream limit. Keep all streams but one
 * open, and let the last one come and go more times than the limit is.
 * Test 0: Unidirectional streams
 * Test 1: Bidirectional streams
 */
static int test_max_streams_long_lived(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *c_ssl = NULL, *l_ssl = NULL, *s_ssl = NULL;
    SSL *cs[STREAM_LIMIT] = { 0 }, *ss[STREAM_LIMIT] = { 0 };
    uint64_t flags = idx == 0 ? SSL_STREAM_FLAG_UNI : 0;
    uint64_t avail = 0;
    const int last = STREAM_LIMIT - 1;
    int testresult = 0, i, j;

    if (!create_stream_limit_conn(&sctx, &cctx, &l_ssl, &s_ssl, &c_ssl))
        goto end;

    for (i = 0; i < last; i++)
        if (!open_and_accept_stream(c_ssl, s_ssl, flags, 0, &cs[i], &ss[i]))
            goto end;

    for (i = 0; i < 2 * STREAM_LIMIT; i++) {
        if (!open_and_accept_stream(c_ssl, s_ssl, flags, 1, &cs[last], &ss[last])) {
            TEST_error("failed to open short-lived stream: %d", i);
            goto end;
        }

        /* The limit is reached now. */
        if (!TEST_ptr_null(SSL_new_stream(c_ssl, flags | SSL_STREAM_FLAG_NO_BLOCK)))
            goto end;

        if (!read_to_fin(ss[last]))
            goto end;

        if (idx == 1 && !TEST_true(SSL_stream_conclude(ss[last], 0)))
            goto end;

        SSL_free(ss[last]);
        ss[last] = NULL;
        SSL_free(cs[last]);
        cs[last] = NULL;

        /* Bidirectional stream is not closed until the client sends its ACK. */
        for (j = 0; j < 10; j++) {
            if (!TEST_true(SSL_handle_events(s_ssl))
                || !TEST_true(SSL_handle_events(c_ssl)))
                goto end;

            if (!TEST_true(idx == 0
                        ? SSL_get_quic_stream_uni_local_avail(c_ssl, &avail)
                        : SSL_get_quic_stream_bidi_local_avail(c_ssl, &avail)))
                goto end;

            if (avail > 0)
                break;

            quic_advance_time(c_ssl, s_ssl);
        }

        /* One stream got closed, so there is a credit for one stream. */
        if (!TEST_uint64_t_eq(avail, 1))
            goto end;
    }

    testresult = 1;

end:
    for (i = 0; i < STREAM_LIMIT; i++) {
        SSL_free(cs[i]);
        SSL_free(ss[i]);
    }
    SSL_free(c_ssl);
    SSL_free(s_ssl);
    SSL_free(l_ssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);

    return testresult;
}

/*
 * The stream credit is returned to the peer by the first tick after SSL_free().
 * Check that SSL_free() makes the event timeout expire immediately, so that an
 * application which waits for the timeout does not delay the credit.
 * Test 0: stream is read to the end, it can be collected at once
 * Test 1: stream is not finished, STOP_SENDING must be sent first
 */
static int test_stream_free_event_timeout(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *c_ssl = NULL, *l_ssl = NULL, *s_ssl = NULL, *cs = NULL, *ss = NULL;
    struct timeval tv;
    uint64_t before, after;
    int testresult = 0, is_infinite, i;

    if (!create_stream_limit_conn(&sctx, &cctx, &l_ssl, &s_ssl, &c_ssl))
        goto end;

    if (!open_and_accept_stream(c_ssl, s_ssl, SSL_STREAM_FLAG_UNI, idx == 0,
            &cs, &ss))
        goto end;

    if (idx == 0 && !read_to_fin(ss))
        goto end;

    /* Let both sides settle, so there is nothing else to be done at once. */
    for (i = 0; i < 10; i++) {
        if (!TEST_true(SSL_handle_events(s_ssl))
            || !TEST_true(SSL_handle_events(c_ssl)))
            goto end;
        if (!TEST_true(SSL_get_event_timeout(s_ssl, &tv, &is_infinite)))
            goto end;
        if (is_infinite || tv.tv_sec > 0)
            break;
        quic_advance_time(c_ssl, s_ssl);
    }
    if (!TEST_int_lt(i, 10))
        goto end;

    if (!TEST_true(SSL_get_quic_stream_uni_local_avail(c_ssl, &before)))
        goto end;

    SSL_free(ss);
    ss = NULL;

    if (!TEST_true(SSL_get_event_timeout(s_ssl, &tv, &is_infinite))
        || !TEST_false(is_infinite)
        || !TEST_time_t_eq(tv.tv_sec, 0)
        || !TEST_long_eq((long)tv.tv_usec, 0))
        goto end;

    /* The clock does not move here. */
    for (i = 0; i < 3; i++)
        if (!TEST_true(SSL_handle_events(s_ssl))
            || !TEST_true(SSL_handle_events(c_ssl)))
            goto end;

    if (!TEST_true(SSL_get_quic_stream_uni_local_avail(c_ssl, &after))
        || !TEST_uint64_t_eq(after, before + 1))
        goto end;

    /* The immediate timeout must not persist, the application would spin. */
    if (!TEST_true(SSL_get_event_timeout(s_ssl, &tv, &is_infinite))
        || !TEST_true(is_infinite || tv.tv_sec > 0 || tv.tv_usec > 0))
        goto end;

    testresult = 1;

end:
    SSL_free(cs);
    SSL_free(ss);
    SSL_free(c_ssl);
    SSL_free(s_ssl);
    SSL_free(l_ssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);

    return testresult;
}

int setup_tests(void)
{
    char *modulename;
    char *configfile;

    libctx = OSSL_LIB_CTX_new();
    if (!TEST_ptr(libctx))
        return 0;

    defctxnull = OSSL_PROVIDER_load(NULL, "null");

    /*
     * Verify that the default and fips providers in the default libctx are not
     * available
     */
    if (!TEST_false(OSSL_PROVIDER_available(NULL, "default"))
        || !TEST_false(OSSL_PROVIDER_available(NULL, "fips")))
        goto err;

    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        goto err;
    }

    if (!TEST_ptr(modulename = test_get_argument(0))
        || !TEST_ptr(configfile = test_get_argument(1))
        || !TEST_ptr(certsdir = test_get_argument(2))
        || !TEST_ptr(datadir = test_get_argument(3)))
        goto err;

    if (!TEST_true(OSSL_LIB_CTX_load_config(libctx, configfile)))
        goto err;

    /* Check we have the expected provider available */
    if (!TEST_true(OSSL_PROVIDER_available(libctx, modulename)))
        goto err;

    /* Check the default provider is not available */
    if (strcmp(modulename, "default") != 0
        && !TEST_false(OSSL_PROVIDER_available(libctx, "default")))
        goto err;

    if (strcmp(modulename, "fips") == 0)
        is_fips = 1;

    cert = test_mk_file_path(certsdir, "servercert.pem");
    if (cert == NULL)
        goto err;

    ccert = test_mk_file_path(certsdir, "ee-client-chain.pem");
    if (ccert == NULL)
        goto err;

    cauthca = test_mk_file_path(certsdir, "root-cert.pem");
    if (cauthca == NULL)
        goto err;

    privkey = test_mk_file_path(certsdir, "serverkey.pem");
    if (privkey == NULL)
        goto err;

    cprivkey = test_mk_file_path(certsdir, "ee-key.pem");
    if (cprivkey == NULL)
        goto err;

    ADD_ALL_TESTS(test_quic_write_read, 3);
    ADD_MFAIL_NO_CHECK_TEST(test_ssl_read_key_update_mfail);
    ADD_TEST(test_fin_only_blocking);
    ADD_TEST(test_ciphersuites);
    ADD_TEST(test_cipher_find);
    ADD_TEST(test_send_fatal_alert);
    ADD_TEST(test_version);
#if defined(DO_SSL_TRACE_TEST)
    ADD_TEST(test_ssl_trace);
#endif
    ADD_TEST(test_quic_forbidden_apis_ctx);
    ADD_TEST(test_quic_forbidden_apis);
    ADD_TEST(test_quic_forbidden_options);
    ADD_ALL_TESTS(test_quic_set_fd, 3);
    ADD_TEST(test_bio_ssl);
    ADD_TEST(test_ssl_listen_ex);
    ADD_TEST(test_ssl_listen_ex_teardown);
    ADD_MFAIL_NO_CHECK_TEST(test_ssl_listen_ex_mfail);
    ADD_TEST(test_ssl_client_as_ossl_quic_method);
    ADD_TEST(test_back_pressure);
    ADD_TEST(test_multiple_dgrams);
    ADD_ALL_TESTS(test_non_io_retry, 2);
    ADD_ALL_TESTS(test_blocking_quic_connect_failure, 2);
    ADD_TEST(test_quic_psk);
    ADD_ALL_TESTS(test_client_auth, 3);
    ADD_ALL_TESTS(test_alpn, 2);
    ADD_ALL_TESTS(test_inject_net_dgram, 3);
    ADD_ALL_TESTS(test_noisy_dgram, 2);
    ADD_TEST(test_bw_limit);
    ADD_TEST(test_get_shutdown);
    ADD_ALL_TESTS(test_tparam, OSSL_NELEM(tparam_tests));
    ADD_TEST(test_session_cb);
    ADD_TEST(test_generate_session_id_user_ssl);
    ADD_TEST(test_domain_flags);
    ADD_TEST(test_early_ticks);
    ADD_TEST(test_ssl_new_from_listener);
    ADD_TEST(test_ssl_new_from_listener_user_ssl);
#if !defined(OPENSSL_NO_DEPRECATED_3_0)
    ADD_TEST(test_listener_token_key_rand_failure);
#endif /* !defined(OPENSSL_NO_DEPRECATED_3_0) */
#ifndef OPENSSL_NO_SSL_TRACE
    ADD_TEST(test_new_token);
#endif
    ADD_TEST(test_server_method_with_ssl_new);
    ADD_TEST(test_ssl_accept_connection);
    ADD_TEST(test_quic_amplification_limit);
    ADD_TEST(test_quic_retry_token_refused);
    ADD_TEST(test_quic_retry_split_client_hello);
    ADD_TEST(test_quic_retry_after_version_neg);
    ADD_ALL_TESTS(test_quic_version_neg_split_client_hello, 2);
    ADD_TEST(test_ssl_set_verify);
    ADD_TEST(test_accept_stream);
    ADD_ALL_TESTS(test_stream_gc, 3);
    ADD_TEST(test_stream_gc_send_active);
    ADD_TEST(test_net_desired);
    ADD_TEST(test_client_hello_retry);
#if OPENSSL_USE_IPV6
    ADD_TEST(test_quic_peer_addr_v6);
    ADD_TEST(test_quic_detect_peer_addr_v6);
#endif
    ADD_TEST(test_quic_peer_addr_v4);
    ADD_MFAIL_NO_CHECK_TEST(test_quic_handshake_multipkt_mfail);
    ADD_ALL_TESTS(test_ech, 2);
    ADD_TEST(test_quic_resize_txe);
    ADD_MFAIL_TEST(test_ssl_new_mfail);
    ADD_TEST(test_pending_limit);
    ADD_TEST(test_reject_pending_conn);
    ADD_TEST(test_quic_set0_bio_leak);
    ADD_TEST(test_max_streams_limit);
    ADD_ALL_TESTS(test_max_streams_long_lived, 2);
    ADD_ALL_TESTS(test_stream_free_event_timeout, 2);

    return 1;
err:
    cleanup_tests();
    return 0;
}

void cleanup_tests(void)
{
    bio_f_noisy_dgram_filter_free();
    bio_f_pkt_split_dgram_filter_free();
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    OPENSSL_free(ccert);
    OPENSSL_free(cauthca);
    OPENSSL_free(cprivkey);
    OSSL_PROVIDER_unload(defctxnull);
    OSSL_LIB_CTX_free(libctx);
}
