/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* Internal tests for trust_anchors extension handling */

#include <string.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/mtc.h>
#include <openssl/ssl.h>

#include "../ssl/ssl_local.h"
#include "../ssl/statem/statem_local.h"
#include "helpers/ssltestlib.h"
#include "internal/nelem.h"
#include "internal/pool.h"
#include "internal/ssl_unwrap.h"
#include "testutil.h"

/*
 * RequestedTrustAnchorList test vectors: the extension_data of a ClientHello
 * trust_anchors extension.  When valid, the stored list is the vector minus
 * its two-byte outer length.
 */
static const struct {
    const uint8_t *data;
    size_t data_len;
    int ok;
} parse_tests[] = {
    /* One ID, 32473.1. */
    { (const uint8_t *)"\x00\x05\x04\x81\xfd\x59\x01", 7, 1 },
    /* Two IDs, 32473.1 and a two-byte ID. */
    { (const uint8_t *)"\x00\x08\x04\x81\xfd\x59\x01\x02\xaa\xbb", 10, 1 },
    /* An empty list is permitted. */
    { (const uint8_t *)"\x00\x00", 2, 1 },
    /* A zero-length ID is not. */
    { (const uint8_t *)"\x00\x01\x00", 3, 0 },
    /* A 32-byte ID is the longest. */
    { (const uint8_t *)"\x00\x21\x20"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01",
        35, 1 },
    /* One byte longer is rejected. */
    { (const uint8_t *)"\x00\x22\x21"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01\x01",
        36, 0 },
    /* The list must fill its length. */
    { (const uint8_t *)"\x00\x05\x04\x81\xfd\x59", 6, 0 },
    /* An ID truncated by the list. */
    { (const uint8_t *)"\x00\x04\x04\x81\xfd\x59", 6, 0 },
    /* Trailing data after the list. */
    { (const uint8_t *)"\x00\x00\xaa", 3, 0 },
};

static SSL_CTX *server_ctx = NULL;

static int test_parse_trust_anchors(int idx)
{
    SSL *ssl = NULL;
    SSL_CONNECTION *s;
    PACKET pkt;
    int ret = 0;

    if (!TEST_ptr(ssl = SSL_new(server_ctx))
        || !TEST_ptr(s = SSL_CONNECTION_FROM_SSL(ssl))
        || !TEST_true(PACKET_buf_init(&pkt, parse_tests[idx].data,
            parse_tests[idx].data_len)))
        goto err;

    if (parse_tests[idx].ok) {
        if (!TEST_true(tls_parse_ctos_trust_anchors(s, &pkt,
                SSL_EXT_CLIENT_HELLO, NULL, 0))
            || !TEST_true(s->ext.peer_sent_trust_anchors))
            goto err;
        if (parse_tests[idx].data_len == 2) {
            /* An empty list is stored as no allocation at all. */
            if (!TEST_size_t_eq(s->ext.peer_requested_trust_anchors_len, 0)
                || !TEST_ptr_null(s->ext.peer_requested_trust_anchors))
                goto err;
        } else if (!TEST_mem_eq(s->ext.peer_requested_trust_anchors,
                       s->ext.peer_requested_trust_anchors_len,
                       parse_tests[idx].data + 2, parse_tests[idx].data_len - 2)) {
            goto err;
        }
    } else {
        if (!TEST_false(tls_parse_ctos_trust_anchors(s, &pkt,
                SSL_EXT_CLIENT_HELLO, NULL, 0))
            || !TEST_false(s->ext.peer_sent_trust_anchors))
            goto err;
        ERR_clear_error();
    }

    ret = 1;
err:
    SSL_free(ssl);
    return ret;
}

/*
 * SSL_clear() forgets what the peer sent in trust_anchors: the flag and list
 * from a parsed ClientHello extension, and the available list a server sent.
 */
static int test_clear_peer_trust_anchors(void)
{
    static const uint8_t list[] = { 0x00, 0x04, 0x03, 0x81, 0xfd, 0x59 };
    SSL *ssl = NULL;
    SSL_CONNECTION *s;
    PACKET pkt;
    const uint8_t *ids;
    size_t ids_len;
    int ret = 0;

    if (!TEST_ptr(ssl = SSL_new(server_ctx))
        || !TEST_ptr(s = SSL_CONNECTION_FROM_SSL(ssl))
        || !TEST_true(PACKET_buf_init(&pkt, list, sizeof(list)))
        || !TEST_true(tls_parse_ctos_trust_anchors(s, &pkt,
            SSL_EXT_CLIENT_HELLO, NULL, 0))
        || !TEST_true(s->ext.peer_sent_trust_anchors)
        || !TEST_ptr(s->ext.peer_requested_trust_anchors))
        goto err;
    /* What a server's EncryptedExtensions would have left behind. */
    s->ext.peer_available_trust_anchors = OPENSSL_memdup(list + 2,
        sizeof(list) - 2);
    if (!TEST_ptr(s->ext.peer_available_trust_anchors))
        goto err;
    s->ext.peer_available_trust_anchors_len = sizeof(list) - 2;

    if (!TEST_true(SSL_clear(ssl))
        || !TEST_false(s->ext.peer_sent_trust_anchors)
        || !TEST_ptr_null(s->ext.peer_requested_trust_anchors)
        || !TEST_size_t_eq(s->ext.peer_requested_trust_anchors_len, 0))
        goto err;
    SSL_get0_peer_available_trust_anchors(ssl, &ids, &ids_len);
    if (!TEST_ptr_null(ids) || !TEST_size_t_eq(ids_len, 0))
        goto err;

    ret = 1;
err:
    SSL_free(ssl);
    return ret;
}

/* 32473.{123-456}.{789-}, the example of section 5.3.1. */
#define EXAMPLE_PATTERN "\x81\xfd\x59\x81\xfd\x59\x7b\x83\x48\x86\x15\x80"
/* 32473.{2^64+1 - 2^64+3}. */
#define LARGE_PATTERN                                                  \
    "\x81\xfd\x59\x81\xfd\x59\x82\x80\x80\x80\x80\x80\x80\x80\x80\x01" \
    "\x82\x80\x80\x80\x80\x80\x80\x80\x80\x03"
/* 32473.1.2.1.{3-}: CA 32473.1's landmark groups for log 1, landmark 3 on. */
#define LANDMARK_PATTERN \
    "\x81\xfd\x59\x81\xfd\x59\x01\x01\x02\x02\x01\x01\x03\x80"

/*
 * Trust anchor ID pattern test vectors: those of section 5.3.1 and Appendix B
 * of https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids-08/,
 * then a landmark group pattern.
 */
static const struct {
    const char *pattern;
    size_t pattern_len;
    const char *id;
    size_t id_len;
    int contains;
} pattern_tests[] = {
    /* 32473.123.789 */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x7b\x86\x15", 6, 1 },
    /* 32473.300.900 */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x82\x2c\x87\x04", 7, 1 },
    /* 32473.456.99999 */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x83\x48\x86\x8d\x1f", 8, 1 },
    /* 32473.456.(2^64-1) */
    { EXAMPLE_PATTERN, 12,
        "\x81\xfd\x59\x83\x48\x81\xff\xff\xff\xff\xff\xff\xff\xff\x7f", 15, 1 },
    /* 32473.456.(2^64) */
    { EXAMPLE_PATTERN, 12,
        "\x81\xfd\x59\x83\x48\x82\x80\x80\x80\x80\x80\x80\x80\x80\x00", 15, 1 },
    /* 32473.123, too few components */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x7b", 4, 0 },
    /* 32473.123.789.0, too many components */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x7b\x86\x15\x00", 7, 0 },
    /* 32474.123.789, first component out of range */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x5a\x7b\x86\x15", 6, 0 },
    /* 32473.500.789, second component out of range */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x83\x74\x86\x15", 7, 0 },
    /* 32473.123.700, third component out of range */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x7b\x85\x3c", 6, 0 },
    /* invalid ID, not minimally encoded */
    { EXAMPLE_PATTERN, 12, "\x80\x81\xfd\x59\x7b\x86\x15", 7, 0 },
    /* invalid ID, component truncated */
    { EXAMPLE_PATTERN, 12, "\x81\xfd\x59\x7b\x86\x95", 6, 0 },
    /* 32473.(2^64+1) */
    { LARGE_PATTERN, 26,
        "\x81\xfd\x59\x82\x80\x80\x80\x80\x80\x80\x80\x80\x01", 13, 1 },
    /* 32473.(2^64+2) */
    { LARGE_PATTERN, 26,
        "\x81\xfd\x59\x82\x80\x80\x80\x80\x80\x80\x80\x80\x02", 13, 1 },
    /* 32473.(2^64+3) */
    { LARGE_PATTERN, 26,
        "\x81\xfd\x59\x82\x80\x80\x80\x80\x80\x80\x80\x80\x03", 13, 1 },
    /* 32473.2 */
    { LARGE_PATTERN, 26, "\x81\xfd\x59\x02", 4, 0 },
    /* 32473.(2^64) */
    { LARGE_PATTERN, 26,
        "\x81\xfd\x59\x82\x80\x80\x80\x80\x80\x80\x80\x80\x00", 13, 0 },
    /* 32473.(2^64+4) */
    { LARGE_PATTERN, 26,
        "\x81\xfd\x59\x82\x80\x80\x80\x80\x80\x80\x80\x80\x04", 13, 0 },
    /* invalid pattern, odd number of values */
    { "\x81\xfd\x59", 3, "\x81\xfd\x59", 3, 0 },
    /* invalid pattern, truncated min */
    { "\x81\xfd", 2, "\x81\xfd\x59", 3, 0 },
    /* invalid pattern, truncated max */
    { "\x81\xfd\x59\x81\xff\xff", 6, "\x81\xfd\x59", 3, 0 },
    /* invalid pattern, min of infinity */
    { "\x80\x42", 2, "\x00", 1, 0 },
    /* 32473.1.2.1.3 */
    { LANDMARK_PATTERN, 14, "\x81\xfd\x59\x01\x02\x01\x03", 7, 1 },
    /* 32473.1.2.1.200 */
    { LANDMARK_PATTERN, 14, "\x81\xfd\x59\x01\x02\x01\x81\x48", 8, 1 },
    /* 32473.1.2.1.2, below the landmark */
    { LANDMARK_PATTERN, 14, "\x81\xfd\x59\x01\x02\x01\x02", 7, 0 },
    /* 32473.1.2.2.3, another log */
    { LANDMARK_PATTERN, 14, "\x81\xfd\x59\x01\x02\x02\x03", 7, 0 },
    /* an empty pattern contains no ID */
    { "", 0, "\x01", 1, 0 },
};

static int test_pattern_contains(int idx)
{
    return TEST_int_eq(ossl_ssl_trust_anchor_pattern_contains(
                           (const uint8_t *)pattern_tests[idx].pattern,
                           pattern_tests[idx].pattern_len,
                           (const uint8_t *)pattern_tests[idx].id,
                           pattern_tests[idx].id_len),
        pattern_tests[idx].contains);
}

/* 32473.1.2.{0-}.{0-}: every MTC landmark group of CA 32473.1. */
#define STANDALONE_PATTERN \
    "\x81\xfd\x59\x81\xfd\x59\x01\x01\x02\x02\x00\x80\x00\x80"

/*
 * Requested-list vectors for credential matching.  The credential under test
 * has trust anchor ID 32473.1 and the group pattern STANDALONE_PATTERN.
 */
static const struct {
    const uint8_t *ids;
    size_t ids_len;
    int matches;
} match_tests[] = {
    /* 32473.1 requested: an exact trust anchor ID match. */
    { (const uint8_t *)"\x04\x81\xfd\x59\x01", 5, 1 },
    /* An unrelated ID. */
    { (const uint8_t *)"\x02\xaa\xbb", 3, 0 },
    /* 32473.1.2.1.3, log 1 to landmark 3: matched by the group pattern. */
    { (const uint8_t *)"\x07\x81\xfd\x59\x01\x02\x01\x03", 8, 1 },
    /* The matching ID need not be first. */
    { (const uint8_t *)"\x02\xaa\xbb\x07\x81\xfd\x59\x01\x02\x01\x03", 11, 1 },
    /* A multi-byte landmark number, 32473.1.2.1.200. */
    { (const uint8_t *)"\x08\x81\xfd\x59\x01\x02\x01\x81\x48", 9, 1 },
    /* A multi-byte log number, 32473.1.2.200.3. */
    { (const uint8_t *)"\x08\x81\xfd\x59\x01\x02\x81\x48\x03", 9, 1 },
    /* An individual landmark ID, 32473.1.1.1.3. */
    { (const uint8_t *)"\x07\x81\xfd\x59\x01\x01\x01\x03", 8, 0 },
    /* Too few components: 32473.1.2.1. */
    { (const uint8_t *)"\x06\x81\xfd\x59\x01\x02\x01", 7, 0 },
    /* Too many: 32473.1.2.1.3.4. */
    { (const uint8_t *)"\x08\x81\xfd\x59\x01\x02\x01\x03\x04", 9, 0 },
    /* A non-minimally-encoded component is rejected. */
    { (const uint8_t *)"\x08\x81\xfd\x59\x01\x02\x01\x80\x03", 9, 0 },
    /* An unterminated final component is rejected. */
    { (const uint8_t *)"\x07\x81\xfd\x59\x01\x02\x01\x81", 8, 0 },
    /* An empty request matches nothing. */
    { (const uint8_t *)"", 0, 0 },
};

static int test_credential_matches(int idx)
{
    static const uint8_t tai_id[] = { 0x81, 0xfd, 0x59, 0x01 };
    SSL_CREDENTIAL *cred = NULL, *bare = NULL;
    int ret = 0;

    if (!TEST_ptr(cred = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509))
        || !TEST_true(ossl_ssl_credential_set1_trust_anchor_id(cred, tai_id,
            sizeof(tai_id)))
        || !TEST_true(ossl_ssl_credential_add1_trust_anchor_group(cred,
            (const uint8_t *)STANDALONE_PATTERN,
            sizeof(STANDALONE_PATTERN) - 1)))
        goto err;

    if (!TEST_int_eq(ossl_ssl_credential_matches_request(cred,
                         match_tests[idx].ids, match_tests[idx].ids_len),
            match_tests[idx].matches))
        goto err;

    /* A credential with no trust anchor ID and no groups matches nothing. */
    if (!TEST_ptr(bare = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509))
        || !TEST_false(ossl_ssl_credential_matches_request(bare,
            match_tests[idx].ids, match_tests[idx].ids_len)))
        goto err;

    ret = 1;
err:
    SSL_CREDENTIAL_free(cred);
    SSL_CREDENTIAL_free(bare);
    return ret;
}

/* A one-entry RequestedTrustAnchorList: the ID 32473.1. */
static const uint8_t req_good[] = { 0x04, 0x81, 0xfd, 0x59, 0x01 };

/* The client's requested-trust-anchors list is validated and stored. */
static int test_requested_ta_setter(void)
{
    static const uint8_t bad_trunc[] = { 0x04, 0x81, 0xfd }; /* claims 4 */
    static const uint8_t bad_zero[] = { 0x00 }; /* empty ID */
    static const uint8_t bad_long[] = { 0x21, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01 }; /* 33-byte ID */
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    int ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl)))
        goto err;

    if (!TEST_true(SSL_set1_requested_trust_anchors(ssl, req_good,
            sizeof(req_good)))
        || !TEST_true(sc->ext.requested_trust_anchors_set)
        || !TEST_mem_eq(sc->ext.requested_trust_anchors,
            sc->ext.requested_trust_anchors_len, req_good, sizeof(req_good)))
        goto err;

    /* Malformed lists are rejected. */
    if (!TEST_false(SSL_set1_requested_trust_anchors(ssl, bad_trunc,
            sizeof(bad_trunc)))
        || !TEST_false(SSL_set1_requested_trust_anchors(ssl, bad_zero,
            sizeof(bad_zero)))
        || !TEST_false(SSL_set1_requested_trust_anchors(ssl, bad_long,
            sizeof(bad_long))))
        goto err;
    ERR_clear_error();

    /* An empty list is accepted and marks the list as set. */
    if (!TEST_true(SSL_set1_requested_trust_anchors(ssl, NULL, 0))
        || !TEST_true(sc->ext.requested_trust_anchors_set)
        || !TEST_size_t_eq(sc->ext.requested_trust_anchors_len, 0)
        || !TEST_ptr_null(sc->ext.requested_trust_anchors))
        goto err;

    /* The CTX-level setter stores on the context. */
    if (!TEST_true(SSL_CTX_set1_requested_trust_anchors(ctx, req_good,
            sizeof(req_good)))
        || !TEST_true(ctx->ext.requested_trust_anchors_set))
        goto err;

    ret = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ret;
}

/*
 * An explicitly set list is advertised verbatim in the ClientHello, while a
 * client with nothing configured and no MTC CAs sends no extension.
 */
static int test_requested_ta_construct(void)
{
    static const uint8_t expect[] = { 0xca, 0x34, 0x00, 0x07, 0x00, 0x05, 0x04,
        0x81, 0xfd, 0x59, 0x01 };
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL, *plain = NULL;
    SSL_CONNECTION *sc, *psc;
    WPACKET pkt;
    uint8_t buf[64];
    size_t written = 0;
    int have_pkt = 0, ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl))
        || !TEST_true(SSL_set1_requested_trust_anchors(ssl, req_good,
            sizeof(req_good)))
        || !TEST_true(WPACKET_init_static_len(&pkt, buf, sizeof(buf), 0)))
        goto err;
    have_pkt = 1;

    if (!TEST_int_eq(tls_construct_ctos_trust_anchors(sc, &pkt,
                         SSL_EXT_CLIENT_HELLO, NULL, 0),
            EXT_RETURN_SENT)
        || !TEST_true(WPACKET_get_total_written(&pkt, &written))
        || !TEST_mem_eq(buf, written, expect, sizeof(expect)))
        goto err;

    /* A connection with nothing configured and no MTC CAs sends nothing. */
    if (!TEST_ptr(plain = SSL_new(ctx))
        || !TEST_ptr(psc = SSL_CONNECTION_FROM_SSL(plain))
        || !TEST_int_eq(tls_construct_ctos_trust_anchors(psc, &pkt,
                            SSL_EXT_CLIENT_HELLO, NULL, 0),
            EXT_RETURN_NOT_SENT))
        goto err;

    ret = 1;
err:
    if (have_pkt)
        WPACKET_cleanup(&pkt);
    SSL_free(ssl);
    SSL_free(plain);
    SSL_CTX_free(ctx);
    return ret;
}

/* Build the trust_anchors extension for sc and compare it with expect. */
static int construct_matches(SSL_CONNECTION *sc, const uint8_t *expect,
    size_t expect_len)
{
    WPACKET pkt;
    uint8_t buf[64];
    size_t written = 0;
    int ret;

    if (!TEST_true(WPACKET_init_static_len(&pkt, buf, sizeof(buf), 0)))
        return 0;
    ret = TEST_int_eq(tls_construct_ctos_trust_anchors(sc, &pkt,
                          SSL_EXT_CLIENT_HELLO, NULL, 0),
              EXT_RETURN_SENT)
        && TEST_true(WPACKET_get_total_written(&pkt, &written))
        && TEST_mem_eq(buf, written, expect, expect_len);
    WPACKET_cleanup(&pkt);
    return ret;
}

/*
 * IDs added to the context and then to the connection follow the default list
 * in order, not deduplicated.  An explicitly set list replaces them.
 */
static int test_added_ta_construct(void)
{
    static const uint8_t other[] = { 0x02, 0xaa, 0xbb };
    static const uint8_t bad_zero[] = { 0x00 };
    /* 32473.1, 32473.1 again, then aa bb. */
    static const uint8_t expect[] = { 0xca, 0x34, 0x00, 0x0f, 0x00, 0x0d, 0x04,
        0x81, 0xfd, 0x59, 0x01, 0x04, 0x81, 0xfd, 0x59, 0x01, 0x02, 0xaa, 0xbb };
    static const uint8_t expect_empty[] = { 0xca, 0x34, 0x00, 0x02, 0x00, 0x00 };
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    int ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_true(SSL_CTX_add1_requested_trust_anchors(ctx, req_good,
            sizeof(req_good)))
        || !TEST_true(SSL_CTX_add1_requested_trust_anchors(ctx, req_good,
            sizeof(req_good)))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl))
        || !TEST_true(SSL_add1_requested_trust_anchors(ssl, other,
            sizeof(other))))
        goto err;

    /* A malformed list is rejected and leaves the added IDs unchanged. */
    if (!TEST_false(SSL_add1_requested_trust_anchors(ssl, bad_zero,
            sizeof(bad_zero))))
        goto err;
    ERR_clear_error();

    if (!construct_matches(sc, expect, sizeof(expect)))
        goto err;

    /* An explicitly set list, here empty, replaces the default list. */
    if (!TEST_true(SSL_set1_requested_trust_anchors(ssl, NULL, 0))
        || !construct_matches(sc, expect_empty, sizeof(expect_empty)))
        goto err;

    ret = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ret;
}

/*
 * Adding an empty list has the extension sent even when the default list is
 * empty, signalling retry support without naming a trust anchor.
 */
static int test_added_ta_empty(void)
{
    static const uint8_t expect[] = { 0xca, 0x34, 0x00, 0x02, 0x00, 0x00 };
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    int ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_true(SSL_CTX_add1_requested_trust_anchors(ctx, NULL, 0))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl))
        || !construct_matches(sc, expect, sizeof(expect)))
        goto err;

    ret = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ret;
}

/*
 * The default advertisement for a trusted MTC CA with landmark state is its
 * landmark group ID (section 8.2.1 of the Merkle Tree Certificates draft), not
 * its bare CA ID: with log 1 current to landmark 3, the client sends
 * 32473.1.2.1.3.
 */
static int test_default_ta_construct_landmarks(void)
{
    /* 32473.1 as TrustAnchorID relative-OID bytes. */
    static const uint8_t mtc_ca_id[] = { 0x81, 0xfd, 0x59, 0x01 };
    static const uint8_t hash[32] = { 0x5a };
    /* The extension: one ID, the group 32473.1.2.1.3. */
    static const uint8_t expect[] = { 0xca, 0x34, 0x00, 0x0a, 0x00, 0x08, 0x07,
        0x81, 0xfd, 0x59, 0x01, 0x02, 0x01, 0x03 };
    /* The group, then the added ID 32473.1. */
    static const uint8_t expect_added[] = { 0xca, 0x34, 0x00, 0x0f, 0x00, 0x0d,
        0x07, 0x81, 0xfd, 0x59, 0x01, 0x02, 0x01, 0x03, 0x04, 0x81, 0xfd, 0x59,
        0x01 };
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    EVP_PKEY *ca_key = NULL;
    OSSL_MTC_CA *ca = NULL;
    BIO *bio = NULL;
    WPACKET pkt;
    uint8_t buf[64];
    size_t written = 0;
    int have_pkt = 0, ret = 0;

#if defined(OPENSSL_NO_ML_DSA)
    return TEST_skip("ML-DSA is disabled");
#endif /* defined(OPENSSL_NO_ML_DSA) */

    if (!TEST_ptr(ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44"))
        || !TEST_ptr(ca = OSSL_MTC_CA_new(mtc_ca_id, sizeof(mtc_ca_id),
                         EVP_sha256(), 0, ca_key)))
        goto err;

    /* Log 1 current to landmark 3, with landmarks 2 and 3 fully vetted. */
    if (!TEST_ptr(bio = BIO_new_mem_buf("3\n8 100\n6 100\n3 50\n", -1))
        || !TEST_true(OSSL_MTC_CA_load_landmarks(ca, 1, bio, INT64_MIN))
        || !TEST_true(OSSL_MTC_CA_add_subtree_hash(ca, 1, 3, 4, hash,
            sizeof(hash)))
        || !TEST_true(OSSL_MTC_CA_add_subtree_hash(ca, 1, 4, 6, hash,
            sizeof(hash)))
        || !TEST_true(OSSL_MTC_CA_add_subtree_hash(ca, 1, 6, 7, hash,
            sizeof(hash)))
        || !TEST_true(OSSL_MTC_CA_add_subtree_hash(ca, 1, 7, 8, hash,
            sizeof(hash))))
        goto err;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_true(X509_STORE_trust_mtc_ca(SSL_CTX_get_cert_store(ctx), ca))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl))
        || !TEST_true(WPACKET_init_static_len(&pkt, buf, sizeof(buf), 0)))
        goto err;
    have_pkt = 1;

    if (!TEST_int_eq(tls_construct_ctos_trust_anchors(sc, &pkt,
                         SSL_EXT_CLIENT_HELLO, NULL, 0),
            EXT_RETURN_SENT)
        || !TEST_true(WPACKET_get_total_written(&pkt, &written))
        || !TEST_mem_eq(buf, written, expect, sizeof(expect)))
        goto err;

    /* An added ID follows the MTC CA's advertisement. */
    if (!TEST_true(SSL_add1_requested_trust_anchors(ssl, req_good,
            sizeof(req_good)))
        || !construct_matches(sc, expect_added, sizeof(expect_added)))
        goto err;

    ret = 1;
err:
    if (have_pkt)
        WPACKET_cleanup(&pkt);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    OSSL_MTC_CA_free(ca); /* the store borrows the CA; we own it */
    EVP_PKEY_free(ca_key);
    BIO_free(bio);
    return ret;
}

/**
 * @brief Make an unsigned certificate whose subject is one attribute.
 * @param nid the attribute type
 * @param type the ASN.1 type of the value
 * @param value the attribute value
 * @param value_len the number of bytes at value
 * @returns the certificate, or NULL on error
 */
static X509 *cert_with_subject(int nid, int type, const uint8_t *value,
    size_t value_len)
{
    X509 *cert = NULL;
    X509_NAME *name = NULL;

    if (!TEST_ptr(cert = X509_new())
        || !TEST_ptr(name = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_NID(name, nid, type, value,
            (int)value_len, -1, 0))
        || !TEST_true(X509_set_subject_name(cert, name))) {
        X509_free(cert);
        cert = NULL;
    }
    X509_NAME_free(name);
    return cert;
}

/*
 * A certificate in the store whose subject names a trust anchor ID has the ID
 * requested by default, once however often it is added; one with an ordinary
 * subject contributes nothing.  The added IDs follow.
 */
static int test_default_ta_construct_decorated(void)
{
    /* The universal tag of a RELATIVE-OID. */
    static const int relative_oid = 13;
    /* 32473.1 as TrustAnchorID relative-OID bytes. */
    static const uint8_t id[] = { 0x81, 0xfd, 0x59, 0x01 };
    static const uint8_t cn[] = "Root CA";
    /* The extension: one ID, 32473.1. */
    static const uint8_t expect[] = { 0xca, 0x34, 0x00, 0x07, 0x00, 0x05, 0x04,
        0x81, 0xfd, 0x59, 0x01 };
    /* 32473.1 from the store, then the added 32473.1. */
    static const uint8_t expect_added[] = { 0xca, 0x34, 0x00, 0x0c, 0x00, 0x0a,
        0x04, 0x81, 0xfd, 0x59, 0x01, 0x04, 0x81, 0xfd, 0x59, 0x01 };
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    X509_STORE *store;
    X509 *plain = NULL, *decorated = NULL, *again = NULL;
    WPACKET pkt;
    uint8_t buf[64];
    int have_pkt = 0, ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_ptr(store = SSL_CTX_get_cert_store(ctx))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl))
        || !TEST_ptr(plain = cert_with_subject(NID_commonName, MBSTRING_ASC,
                         cn, sizeof(cn) - 1))
        || !TEST_ptr(decorated = cert_with_subject(NID_id_rdna_trustAnchorID,
                         relative_oid, id, sizeof(id)))
        || !TEST_ptr(again = cert_with_subject(NID_id_rdna_trustAnchorID,
                         relative_oid, id, sizeof(id))))
        goto err;

    /* An ordinary subject leaves the extension unsent. */
    if (!TEST_true(X509_STORE_add_cert(store, plain))
        || !TEST_true(WPACKET_init_static_len(&pkt, buf, sizeof(buf), 0)))
        goto err;
    have_pkt = 1;
    if (!TEST_int_eq(tls_construct_ctos_trust_anchors(sc, &pkt,
                         SSL_EXT_CLIENT_HELLO, NULL, 0),
            EXT_RETURN_NOT_SENT))
        goto err;

    /* The decorated certificate's ID is requested, once. */
    if (!TEST_true(X509_STORE_add_cert(store, decorated))
        || !TEST_true(X509_STORE_add_cert(store, decorated))
        || !TEST_true(X509_STORE_add_cert(store, again))
        || !construct_matches(sc, expect, sizeof(expect)))
        goto err;

    /* An added ID follows the store's. */
    if (!TEST_true(SSL_add1_requested_trust_anchors(ssl, req_good,
            sizeof(req_good)))
        || !construct_matches(sc, expect_added, sizeof(expect_added)))
        goto err;

    ret = 1;
err:
    if (have_pkt)
        WPACKET_cleanup(&pkt);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    X509_free(plain);
    X509_free(decorated);
    X509_free(again);
    return ret;
}

#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_TLS1_3)
/* Make a self-signed certificate for |key| with the common name |cn|. */
static X509 *cert_for_key(const char *cn, EVP_PKEY *key)
{
    X509 *cert = cert_with_subject(NID_commonName, MBSTRING_ASC,
        (const uint8_t *)cn, strlen(cn));

    if (cert == NULL
        || !TEST_true(X509_set_version(cert, X509_VERSION_3))
        || !TEST_true(X509_set_issuer_name(cert, X509_get_subject_name(cert)))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(cert), 0))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(cert), 3600))
        || !TEST_true(X509_set_pubkey(cert, key))
        || !TEST_int_gt(X509_sign(cert, key, EVP_sha256()), 0)) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

/* Add |cert| and |key| to |ctx| as a credential for the trust anchor 32473.1. */
static int add_credential(SSL_CTX *ctx, X509 *cert, EVP_PKEY *key)
{
    static const uint8_t id[] = { 0x81, 0xfd, 0x59, 0x01 };
    SSL_CREDENTIAL *cred = NULL;
    STACK_OF(CRYPTO_BUFFER) *chain = NULL;
    CRYPTO_BUFFER *buf = NULL;
    unsigned char *der = NULL;
    int der_len, ret = 0;

    if (!TEST_int_gt(der_len = i2d_X509(cert, &der), 0)
        || !TEST_ptr(cred = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509))
        || !TEST_ptr(chain = sk_CRYPTO_BUFFER_new_null())
        || !TEST_ptr(buf = CRYPTO_BUFFER_new(der, (size_t)der_len, NULL))
        || !TEST_true(sk_CRYPTO_BUFFER_push(chain, buf)))
        goto err;
    buf = NULL;
    if (!TEST_true(ossl_ssl_credential_set1_cert_chain(cred, chain))
        || !TEST_true(ossl_ssl_credential_set1_private_key(cred, key))
        || !TEST_true(ossl_ssl_credential_set1_trust_anchor_id(cred, id,
            sizeof(id)))
        || !TEST_true(SSL_CTX_add1_credential(ctx, cred)))
        goto err;
    ret = 1;
err:
    SSL_CREDENTIAL_free(cred);
    sk_CRYPTO_BUFFER_pop_free(chain, CRYPTO_BUFFER_free);
    CRYPTO_BUFFER_free(buf);
    OPENSSL_free(der);
    return ret;
}

/* Count the ClientHellos that request exactly req_good. */
static int count_requests_cb(SSL *ssl, ossl_unused int *al, void *arg)
{
    const unsigned char *data;
    size_t len;

    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_trust_anchors, &data, &len)
        && len == 2 + sizeof(req_good)
        && memcmp(data + 2, req_good, sizeof(req_good)) == 0)
        ++*(int *)arg;
    return SSL_CLIENT_HELLO_SUCCESS;
}

/*
 * After a HelloRetryRequest the client repeats its request, and the server
 * serves the credential for the requested trust anchor rather than its default
 * certificate, and marks it.
 */
static int test_requested_ta_hello_retry(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    EVP_PKEY *key = NULL;
    X509 *default_cert = NULL, *ta_cert = NULL, *peer;
    int requests = 0, ret = 0;

    if (!TEST_ptr(key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"))
        || !TEST_ptr(default_cert = cert_for_key("default", key))
        || !TEST_ptr(ta_cert = cert_for_key("trust anchor", key))
        || !TEST_ptr(sctx = SSL_CTX_new(TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_use_certificate(sctx, default_cert))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, key))
        || !add_credential(sctx, ta_cert, key))
        goto err;
    SSL_CTX_set_client_hello_cb(sctx, count_requests_cb, &requests);

    /* The client's only key share is one that the server does not accept. */
    if (!TEST_true(SSL_CTX_set1_groups_list(cctx, "P-256:P-384"))
        || !TEST_true(SSL_CTX_set1_groups_list(sctx, "P-384"))
        || !TEST_true(SSL_CTX_set1_requested_trust_anchors(cctx, req_good,
            sizeof(req_good)))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto err;

    /* Both ClientHellos had the request. */
    if (!TEST_int_eq(requests, 2)
        || !TEST_ptr(peer = SSL_get0_peer_certificate(clientssl))
        || !TEST_int_eq(X509_cmp(peer, ta_cert), 0)
        || !TEST_int_eq(SSL_peer_matched_trust_anchor(clientssl), 1))
        goto err;

    ret = 1;
err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(default_cert);
    X509_free(ta_cert);
    EVP_PKEY_free(key);
    return ret;
}
#endif /* !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_TLS1_3) */

int setup_tests(void)
{
    if (!TEST_ptr(server_ctx = SSL_CTX_new(TLS_server_method())))
        return 0;
    ADD_ALL_TESTS(test_parse_trust_anchors, OSSL_NELEM(parse_tests));
    ADD_TEST(test_clear_peer_trust_anchors);
    ADD_ALL_TESTS(test_pattern_contains, OSSL_NELEM(pattern_tests));
    ADD_ALL_TESTS(test_credential_matches, OSSL_NELEM(match_tests));
    ADD_TEST(test_requested_ta_setter);
    ADD_TEST(test_requested_ta_construct);
    ADD_TEST(test_added_ta_construct);
    ADD_TEST(test_added_ta_empty);
    ADD_TEST(test_default_ta_construct_landmarks);
    ADD_TEST(test_default_ta_construct_decorated);
#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_TLS1_3)
    ADD_TEST(test_requested_ta_hello_retry);
#endif
    return 1;
}

void cleanup_tests(void)
{
    SSL_CTX_free(server_ctx);
}
