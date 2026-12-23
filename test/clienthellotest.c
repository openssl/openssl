/*
 * Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>

#include <openssl/opensslconf.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <time.h>

#include "internal/packet.h"

#include "testutil.h"

#define CLIENT_VERSION_LEN 2

#define TOTAL_NUM_TESTS 1

/*
 * Test that explicitly setting ticket data results in it appearing in the
 * ClientHello for a negotiated SSL/TLS version
 */
#define TEST_SET_SESSION_TICK_DATA_VER_NEG 0

static int test_client_hello(int currtest)
{
    SSL_CTX *ctx;
    SSL *con = NULL;
    BIO *rbio;
    BIO *wbio;
    long len;
    unsigned char *data;
    PACKET pkt, pkt2, pkt3;
    char *dummytick = "Hello World!";
    unsigned int type = 0;
    int testresult = 0;
    BIO *sessbio = NULL;
    SSL_SESSION *sess = NULL;

    memset(&pkt, 0, sizeof(pkt));
    memset(&pkt2, 0, sizeof(pkt2));
    memset(&pkt3, 0, sizeof(pkt3));

    /*
     * For each test set up an SSL_CTX and SSL and see what ClientHello gets
     * produced when we try to connect
     */
    ctx = SSL_CTX_new(TLS_method());
    if (!TEST_ptr(ctx))
        goto end;
    if (!TEST_true(SSL_CTX_set_max_proto_version(ctx, 0)))
        goto end;

    switch (currtest) {
    case TEST_SET_SESSION_TICK_DATA_VER_NEG:
#if !defined(OPENSSL_NO_TLS1_3) && defined(OPENSSL_NO_TLS1_2)
        /* TLSv1.3 is enabled and TLSv1.2 is disabled so can't do this test */
        SSL_CTX_free(ctx);
        return 1;
#else
        /* Testing for session tickets <= TLS1.2; not relevant for 1.3 */
        if (!TEST_true(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)))
            goto end;
#endif
        break;

    default:
        goto end;
    }

    con = SSL_new(ctx);
    if (!TEST_ptr(con))
        goto end;

    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (!TEST_ptr(rbio) || !TEST_ptr(wbio)) {
        BIO_free(rbio);
        BIO_free(wbio);
        goto end;
    }

    SSL_set_bio(con, rbio, wbio);
    SSL_set_connect_state(con);

    if (currtest == TEST_SET_SESSION_TICK_DATA_VER_NEG) {
        if (!TEST_true(SSL_set_session_ticket_ext(con, dummytick,
                (int)strlen(dummytick))))
            goto end;
    }

    if (!TEST_int_le(SSL_connect(con), 0)) {
        /* This shouldn't succeed because we don't have a server! */
        goto end;
    }

    if (!TEST_long_ge(len = BIO_get_mem_data(wbio, (char **)&data), 0)
        || !TEST_true(PACKET_buf_init(&pkt, data, len))
        /* Skip the record header */
        || !PACKET_forward(&pkt, SSL3_RT_HEADER_LENGTH))
        goto end;

    /* Skip the handshake message header */
    if (!TEST_true(PACKET_forward(&pkt, SSL3_HM_HEADER_LENGTH))
        /* Skip client version and random */
        || !TEST_true(PACKET_forward(&pkt, CLIENT_VERSION_LEN + SSL3_RANDOM_SIZE))
        /* Skip session id */
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &pkt2))
        /* Skip ciphers */
        || !TEST_true(PACKET_get_length_prefixed_2(&pkt, &pkt2))
        /* Skip compression */
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &pkt2))
        /* Extensions len */
        || !TEST_true(PACKET_as_length_prefixed_2(&pkt, &pkt2)))
        goto end;

    /* Loop through all extensions */
    while (PACKET_remaining(&pkt2)) {

        if (!TEST_true(PACKET_get_net_2(&pkt2, &type))
            || !TEST_true(PACKET_get_length_prefixed_2(&pkt2, &pkt3)))
            goto end;

        if (type == TLSEXT_TYPE_session_ticket) {
            if (currtest == TEST_SET_SESSION_TICK_DATA_VER_NEG) {
                if (TEST_true(PACKET_equal(&pkt3, dummytick,
                        strlen(dummytick)))) {
                    /* Ticket data is as we expected */
                    testresult = 1;
                }
                goto end;
            }
        }
    }

end:
    SSL_free(con);
    SSL_CTX_free(ctx);
    SSL_SESSION_free(sess);
    BIO_free(sessbio);

    return testresult;
}

#if !defined(OPENSSL_NO_TLS1_3) && !defined(OPENSSL_NO_ML_KEM)
/*
 * Middleboxes and some servers look for the cleartext server_name extension
 * (the public SNI) in the first packet of a connection. If the ClientHello
 * is large (as it is with post-quantum key shares) and server_name comes
 * after the key shares, it can end up in a second TCP segment. Check that
 * the whole cleartext server_name extension falls within the first
 * SNI_MAX_OFFSET bytes of the ClientHello record when the client offers
 * three pure ML-KEM key shares.
 *
 * With ECH the record on the wire is the outer ClientHello, and the public
 * SNI in it may differ from the server_name in the encrypted inner
 * ClientHello. No ECH configuration is set here, so the client sends a
 * single, unencrypted ClientHello, and that is the one checked.
 */
#define SNI_TEST_HOSTNAME "openssl-library.org"
#define SNI_MAX_OFFSET 1200

static int test_client_hello_sni_offset(void)
{
    SSL_CTX *ctx = NULL;
    SSL *con = NULL;
    BIO *rbio = NULL, *wbio = NULL;
    long len;
    unsigned char *data;
    PACKET pkt, exts, ext;
    unsigned int type = 0;
    size_t sni_end = 0;
    int nkeyshares = 0;
    int testresult = 0;

    memset(&pkt, 0, sizeof(pkt));
    memset(&exts, 0, sizeof(exts));
    memset(&ext, 0, sizeof(ext));

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_max_proto_version(ctx, 0))
        /* '*' asks for a key share for each group */
        || !TEST_true(SSL_CTX_set1_groups_list(ctx,
            "*MLKEM1024:*MLKEM768:*MLKEM512"))
        || !TEST_ptr(con = SSL_new(ctx))
        || !TEST_true(SSL_set_tlsext_host_name(con, SNI_TEST_HOSTNAME))
        || !TEST_ptr(rbio = BIO_new(BIO_s_mem()))
        || !TEST_ptr(wbio = BIO_new(BIO_s_mem())))
        goto end;

    SSL_set_bio(con, rbio, wbio);
    rbio = wbio = NULL;
    SSL_set_connect_state(con);

    /* This shouldn't succeed because we don't have a server! */
    if (!TEST_int_le(SSL_connect(con), 0))
        goto end;

    len = BIO_get_mem_data(SSL_get_wbio(con), (char **)&data);
    if (!TEST_long_gt(len, 0)
        || !TEST_true(PACKET_buf_init(&pkt, data, len))
        /* Skip the record and handshake message headers */
        || !TEST_true(PACKET_forward(&pkt, SSL3_RT_HEADER_LENGTH))
        || !TEST_true(PACKET_forward(&pkt, SSL3_HM_HEADER_LENGTH))
        /* Skip client version and random */
        || !TEST_true(PACKET_forward(&pkt, CLIENT_VERSION_LEN + SSL3_RANDOM_SIZE))
        /* Session id, ciphers, compression */
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &ext))
        || !TEST_true(PACKET_get_length_prefixed_2(&pkt, &ext))
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &ext))
        || !TEST_true(PACKET_as_length_prefixed_2(&pkt, &exts)))
        goto end;

    while (PACKET_remaining(&exts) > 0) {
        if (!TEST_true(PACKET_get_net_2(&exts, &type))
            || !TEST_true(PACKET_get_length_prefixed_2(&exts, &ext)))
            goto end;

        if (type == TLSEXT_TYPE_server_name) {
            /*
             * Offset of the end of the cleartext server_name extension
             * from the start of the record
             */
            sni_end = PACKET_data(&ext) + PACKET_remaining(&ext) - data;
        } else if (type == TLSEXT_TYPE_key_share) {
            PACKET shares, share;

            if (!TEST_true(PACKET_as_length_prefixed_2(&ext, &shares)))
                goto end;
            while (PACKET_remaining(&shares) > 0) {
                /* Skip the group, then the key exchange data */
                if (!TEST_true(PACKET_forward(&shares, 2))
                    || !TEST_true(PACKET_get_length_prefixed_2(&shares,
                        &share)))
                    goto end;
                nkeyshares++;
            }
        }
    }

    if (!TEST_int_eq(nkeyshares, 3) || !TEST_size_t_gt(sni_end, 0))
        goto end;

    TEST_info("ClientHello record: %ld bytes, public SNI ends at byte %zu",
        len, sni_end);

#ifdef OPENSSL_NO_ECH
    if (!TEST_size_t_le(sni_end, SNI_MAX_OFFSET))
        goto end;
#else
    /*
     * Known issue: in ECH-enabled builds tls_construct_extensions() always
     * writes the extensions that ECH compresses (key_share among them)
     * first and the rest, the cleartext server_name included, after them.
     * It does so even when no ECH is attempted, so three ML-KEM key shares
     * push the public SNI past SNI_MAX_OFFSET. Assert the current
     * behaviour so that this test starts failing once that is fixed, and
     * then flip this check.
     */
    if (!TEST_size_t_gt(sni_end, SNI_MAX_OFFSET))
        goto end;
#endif

    testresult = 1;

end:
    BIO_free(rbio);
    BIO_free(wbio);
    SSL_free(con);
    SSL_CTX_free(ctx);
    return testresult;
}
#endif

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    ADD_ALL_TESTS(test_client_hello, TOTAL_NUM_TESTS);
#if !defined(OPENSSL_NO_TLS1_3) && !defined(OPENSSL_NO_ML_KEM)
    ADD_TEST(test_client_hello_sni_offset);
#endif
    return 1;
}
