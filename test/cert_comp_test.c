/*
 * Copyright 2016-2025 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * We need access to the deprecated low level HMAC APIs for legacy purposes
 * when the deprecated calls are not hidden
 */
#ifndef OPENSSL_NO_DEPRECATED_3_0
#define OPENSSL_SUPPRESS_DEPRECATED
#endif

#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include "internal/nelem.h"
#include "internal/ssl_unwrap.h"
#include "helpers/ssltestlib.h"
#include "testutil.h"
#include "../ssl/ssl_local.h"

#undef OSSL_NO_USABLE_TLS1_3
#if defined(OPENSSL_NO_TLS1_3) \
    || (defined(OPENSSL_NO_EC) && defined(OPENSSL_NO_DH))
/*
 * If we don't have ec or dh then there are no built-in groups that are usable
 * with TLSv1.3
 */
#define OSSL_NO_USABLE_TLS1_3
#endif

#if !defined(OSSL_NO_USEABLE_TLS1_3)

static char *certsdir = NULL;
static char *cert = NULL;
static char *privkey = NULL;

static int client_cert_cb(SSL *ssl, X509 **x509, EVP_PKEY **pkey)
{
    X509 *xcert;
    EVP_PKEY *privpkey;
    BIO *in = NULL;
    BIO *priv_in = NULL;

    /* Check that SSL_get0_peer_certificate() returns something sensible */
    if (!TEST_ptr(SSL_get0_peer_certificate(ssl)))
        return 0;

    in = BIO_new_file(cert, "r");
    if (!TEST_ptr(in))
        return 0;

    if (!TEST_ptr(xcert = X509_new_ex(NULL, NULL))
        || !TEST_ptr(PEM_read_bio_X509(in, &xcert, NULL, NULL))
        || !TEST_ptr(priv_in = BIO_new_file(privkey, "r"))
        || !TEST_ptr(privpkey = PEM_read_bio_PrivateKey_ex(priv_in, NULL,
                         NULL, NULL,
                         NULL, NULL)))
        goto err;

    *x509 = xcert;
    *pkey = privpkey;

    BIO_free(in);
    BIO_free(priv_in);
    return 1;
err:
    X509_free(xcert);
    BIO_free(in);
    BIO_free(priv_in);
    return 0;
}

static int verify_cb(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    return 1;
}

/*
 * Test 0 = app pre-compresses certificate in SSL
 * Test 1 = app pre-compresses certificate in SSL_CTX
 * Test 2 = app pre-compresses certificate in SSL_CTX, client authentication
 * Test 3 = app pre-compresses certificate in SSL_CTX, but it's unused due to prefs
 */
/* Compression helper */
static int ssl_comp_cert(SSL *ssl, int alg)
{
    unsigned char *comp_data = NULL;
    size_t comp_len = 0;
    size_t orig_len = 0;
    int retval = 0;

    if (!TEST_size_t_gt(comp_len = SSL_get1_compressed_cert(ssl, alg, &comp_data, &orig_len), 0))
        goto err;

    if (!TEST_true(SSL_set1_compressed_cert(ssl, alg, comp_data, comp_len, orig_len)))
        goto err;
    retval = alg;

err:
    OPENSSL_free(comp_data);
    return retval;
}

static void cert_comp_info_cb(const SSL *s, int where, int ret)
{
    int *seen = (int *)SSL_get_app_data(s);

    if (SSL_is_server(s)) {
        /* TLS_ST_SR_COMP_CERT */
        if (!strcmp(SSL_state_string(s), "TRCCC") && seen != NULL)
            *seen = 1;
    } else {
        /* TLS_ST_CR_COMP_CERT */
        if (!strcmp(SSL_state_string(s), "TRSCC") && seen != NULL)
            *seen = 1;
    }
}

static int test_ssl_cert_comp(int test)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    int expected_client = TLSEXT_comp_cert_none;
    int expected_server = TLSEXT_comp_cert_none;
    int client_seen = 0;
    int server_seen = 0;
    /* reverse default order */
    int server_pref[] = { TLSEXT_comp_cert_zstd, TLSEXT_comp_cert_zlib, TLSEXT_comp_cert_brotli };
    /* default order */
    int client_pref[] = { TLSEXT_comp_cert_brotli, TLSEXT_comp_cert_zlib, TLSEXT_comp_cert_zstd };

    /* one of these *must* be defined! */
#ifndef OPENSSL_NO_BROTLI
    expected_server = TLSEXT_comp_cert_brotli;
    expected_client = TLSEXT_comp_cert_brotli;
#endif
#ifndef OPENSSL_NO_ZLIB
    expected_server = TLSEXT_comp_cert_zlib;
    if (expected_client == TLSEXT_comp_cert_none)
        expected_client = TLSEXT_comp_cert_zlib;
#endif
#ifndef OPENSSL_NO_ZSTD
    expected_server = TLSEXT_comp_cert_zstd;
    if (expected_client == TLSEXT_comp_cert_none)
        expected_client = TLSEXT_comp_cert_zstd;
#endif
    /*
     * If there's only one comp algorithm, pref won't do much
     * Coverity can get confused in this case, and consider test == 3
     * to be DEADCODE
     */
    if (test == 3 && expected_client == expected_server) {
        TEST_info("Only one compression algorithm configured");
        return 1;
    }

    if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;
    if (test == 3) {
        /* coverity[deadcode] */
        server_pref[0] = expected_server;
        server_pref[1] = expected_client;
        if (!TEST_true(SSL_CTX_set1_cert_comp_preference(sctx, server_pref, 2)))
            goto end;
        client_pref[0] = expected_client;
        if (!TEST_true(SSL_CTX_set1_cert_comp_preference(cctx, client_pref, 1)))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_set1_cert_comp_preference(sctx, server_pref, OSSL_NELEM(server_pref))))
            goto end;
        if (!TEST_true(SSL_CTX_set1_cert_comp_preference(cctx, client_pref, OSSL_NELEM(client_pref))))
            goto end;
    }
    if (test == 2) {
        /* Use callbacks from test_client_cert_cb() */
        SSL_CTX_set_client_cert_cb(cctx, client_cert_cb);
        SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_cb);
    }

    if (test == 1 || test == 2 || test == 3) {
        if (!TEST_true(SSL_CTX_compress_certs(sctx, expected_server)))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_app_data(clientssl, &client_seen)))
        goto end;
    if (!TEST_true(SSL_set_app_data(serverssl, &server_seen)))
        goto end;
    SSL_set_info_callback(clientssl, cert_comp_info_cb);
    SSL_set_info_callback(serverssl, cert_comp_info_cb);

    if (test == 0) {
        if (!TEST_int_eq(ssl_comp_cert(serverssl, expected_server), expected_server))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;
    if (test == 3) {
        /* coverity[deadcode] */
        SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL(serverssl);

        /* expect that the pre-compressed cert won't be used */
        if (!TEST_int_eq(sc->cert->key->cert_comp_used, 0))
            goto end;

        if (!TEST_false(*(int *)SSL_get_app_data(clientssl)))
            goto end;
    } else {
        SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL(serverssl);

        if (!TEST_int_gt(sc->cert->key->cert_comp_used, 0))
            goto end;

        if (!TEST_true(*(int *)SSL_get_app_data(clientssl)))
            goto end;
    }

    if (test == 2) {
        /* Only for client auth */
        if (!TEST_true(*(int *)SSL_get_app_data(serverssl)))
            goto end;
    }

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#ifndef OPENSSL_NO_ML_DSA
/* Build a self-signed certificate for pkey with a long subjectAltName list. */
static int mk_test_cert(EVP_PKEY *pkey, X509 **px)
{
    int ret = 0;
    X509 *x = NULL;
    X509_NAME *name = NULL;
    X509_EXTENSION *ext = NULL;
    char san[40 * 32];
    size_t len = 0;
    int i;

    for (i = 0; i < 40; i++)
        len += (size_t)BIO_snprintf(san + len, sizeof(san) - len,
            "%sDNS:host%02d.example.test", i == 0 ? "" : ",", i);

    if (!TEST_ptr(x = X509_new_ex(NULL, NULL))
        || !TEST_true(X509_set_version(x, X509_VERSION_3))
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(x), 1))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(x), 0))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(x), 86400))
        || !TEST_ptr(name = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (unsigned char *)"localhost", -1, -1, 0))
        || !TEST_true(X509_set_subject_name(x, name))
        || !TEST_true(X509_set_issuer_name(x, name))
        || !TEST_ptr(ext = X509V3_EXT_conf_nid(NULL, NULL,
                         NID_subject_alt_name, san))
        || !TEST_true(X509_add_ext(x, ext, -1))
        || !TEST_true(X509_set_pubkey(x, pkey))
        || !TEST_true(X509_sign(x, pkey, NULL)))
        goto end;

    ret = 1;
end:
    X509_EXTENSION_free(ext);
    X509_NAME_free(name);
    if (ret)
        *px = x;
    else
        X509_free(x);
    return ret;
}

/*
 * Certificates of provider-supplied signature algorithms (such as ML-DSA)
 * are stored in slots at or after SSL_PKEY_NUM.
 * Verify that SSL_CTX_compress_certs() and SSL_compress_certs() compress them
 * and that the compressed certificate is sent during a TLS 1.3 handshake.
 *
 * test 0: SSL_CTX_compress_certs() with ML-DSA only
 * test 1: SSL_CTX_compress_certs() with dual certs (ECDSA + ML-DSA)
 * test 2: SSL_compress_certs() on an SSL connection with ML-DSA only
 * test 3: SSL_compress_certs() on an SSL connection with dual certs (ECDSA + ML-DSA)
 */
static int test_mldsa_cert_comp(int test)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_CONNECTION *sc = NULL;
    int testresult = 0;
    int comp_alg = TLSEXT_comp_cert_none;
    int client_seen = 0;
    EVP_PKEY *ec_pkey = NULL, *mldsa_pkey = NULL;
    X509 *ec_x = NULL, *mldsa_x = NULL;
    size_t mldsa_idx = 0;
#ifndef OPENSSL_NO_EC
    size_t ec_idx = 0;
    int has_ec = (test == 1 || test == 3);
#else
    int has_ec = 0;

    if (test == 1 || test == 3)
        return TEST_skip("EC is disabled");
#endif

#ifndef OPENSSL_NO_BROTLI
    comp_alg = TLSEXT_comp_cert_brotli;
#endif
#ifndef OPENSSL_NO_ZLIB
    comp_alg = TLSEXT_comp_cert_zlib;
#endif
#ifndef OPENSSL_NO_ZSTD
    comp_alg = TLSEXT_comp_cert_zstd;
#endif

    if (comp_alg == TLSEXT_comp_cert_none)
        return TEST_skip("No certificate compression algorithm enabled");

    if (!TEST_ptr(mldsa_pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44")))
        goto end;

    if (!mk_test_cert(mldsa_pkey, &mldsa_x))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
                                       TLS_client_method(),
                                       TLS1_3_VERSION, 0,
                                       &sctx, &cctx, NULL, NULL)))
        goto end;

    if (has_ec) {
#ifndef OPENSSL_NO_EC
        if (!TEST_ptr(ec_pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"))
            || !mk_test_cert(ec_pkey, &ec_x)
            || !TEST_true(SSL_CTX_use_certificate(sctx, ec_x))
            || !TEST_true(SSL_CTX_use_PrivateKey(sctx, ec_pkey)))
            goto end;
#endif
    }

    if (!TEST_true(SSL_CTX_use_certificate(sctx, mldsa_x))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, mldsa_pkey)))
        goto end;

    if (!TEST_ptr(ssl_cert_lookup_by_pkey(mldsa_pkey, &mldsa_idx, sctx)))
        goto end;

    /* Verify ML-DSA is in a provider-supplied slot (>= SSL_PKEY_NUM) */
    if (!TEST_size_t_ge(mldsa_idx, SSL_PKEY_NUM))
        goto end;

    if (has_ec) {
#ifndef OPENSSL_NO_EC
        if (!TEST_ptr(ssl_cert_lookup_by_pkey(ec_pkey, &ec_idx, sctx)))
            goto end;
        if (!TEST_size_t_lt(ec_idx, SSL_PKEY_NUM))
            goto end;
#endif
    }

    if (!TEST_true(SSL_CTX_set1_cert_comp_preference(sctx, &comp_alg, 1)))
        goto end;
    if (!TEST_true(SSL_CTX_set1_cert_comp_preference(cctx, &comp_alg, 1)))
        goto end;

    if (test == 0 || test == 1) {
        if (!TEST_true(SSL_CTX_compress_certs(sctx, comp_alg)))
            goto end;

        if (!TEST_ptr(sctx->cert->pkeys[mldsa_idx].comp_cert[comp_alg]))
            goto end;

        if (has_ec) {
#ifndef OPENSSL_NO_EC
            if (!TEST_ptr(sctx->cert->pkeys[ec_idx].comp_cert[comp_alg]))
                goto end;
#endif
        }
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL)))
        goto end;

    if (test == 2 || test == 3) {
        if (!TEST_true(SSL_compress_certs(serverssl, comp_alg)))
            goto end;

        sc = SSL_CONNECTION_FROM_SSL(serverssl);
        if (!TEST_ptr(sc) || !TEST_ptr(sc->cert))
            goto end;

        if (!TEST_ptr(sc->cert->pkeys[mldsa_idx].comp_cert[comp_alg]))
            goto end;

        if (has_ec) {
#ifndef OPENSSL_NO_EC
            if (!TEST_ptr(sc->cert->pkeys[ec_idx].comp_cert[comp_alg]))
                goto end;
#endif
        }
    }

    if (has_ec) {
        /*
         * In dual-certificate configurations, explicitly request ML-DSA
         * to verify that the provider-supplied certificate is selected and
         * sent compressed.
         */
        if (!TEST_true(SSL_set1_sigalgs_list(clientssl, "mldsa44")))
            goto end;
    }

    if (!TEST_true(SSL_set_app_data(clientssl, &client_seen)))
        goto end;
    SSL_set_info_callback(clientssl, cert_comp_info_cb);

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    sc = SSL_CONNECTION_FROM_SSL(serverssl);
    if (!TEST_ptr(sc) || !TEST_ptr(sc->cert) || !TEST_ptr(sc->cert->key))
        goto end;

    if (!TEST_int_eq(sc->cert->key->cert_comp_used, comp_alg))
        goto end;

    if (!TEST_true(client_seen))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(ec_x);
    X509_free(mldsa_x);
    EVP_PKEY_free(ec_pkey);
    EVP_PKEY_free(mldsa_pkey);
    return testresult;
}
#endif
#endif

OPT_TEST_DECLARE_USAGE("certdir\n")

int setup_tests(void)
{
#if !defined(OSSL_NO_USEABLE_TLS1_3)
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(certsdir = test_get_argument(0)))
        return 0;

    cert = test_mk_file_path(certsdir, "servercert.pem");
    if (cert == NULL)
        goto err;

    privkey = test_mk_file_path(certsdir, "serverkey.pem");
    if (privkey == NULL)
        goto err;

    ADD_ALL_TESTS(test_ssl_cert_comp, 4);
#ifndef OPENSSL_NO_ML_DSA
    ADD_ALL_TESTS(test_mldsa_cert_comp, 4);
#endif
    return 1;

err:
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    return 0;
#else
    return 1;
#endif
}

void cleanup_tests(void)
{
#if !defined(OSSL_NO_USEABLE_TLS1_3)
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
#endif
}
