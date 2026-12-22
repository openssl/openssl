/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* Internal tests for the SSL_CREDENTIAL object and its CERT plumbing */

#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "internal/nelem.h"
#include "internal/pool.h"
#include "../ssl/ssl_local.h"
#include "helpers/ssltestlib.h"
#include "internal/ssl_unwrap.h"
#include "testutil.h"

/* 32473.1 as TrustAnchorID relative-OID bytes */
static const uint8_t tai_id[] = { 0x81, 0xfd, 0x59, 0x01 };
/* 32473.2 as TrustAnchorID relative-OID bytes */
static const uint8_t tai_other[] = { 0x81, 0xfd, 0x59, 0x02 };
/* The trust anchor ID pattern 32473.2.{0-} */
static const uint8_t tai_group[] = { 0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x02,
    0x02, 0x00, 0x80 };

static const uint8_t cert_der1[] = { 0x30, 0x03, 0x02, 0x01, 0x01 };
static const uint8_t cert_der2[] = { 0x30, 0x03, 0x02, 0x01, 0x02 };

/**
 * @brief Build a populated SSL_CREDENTIAL of type X509 from the fixtures
 * above.
 *
 * @return the credential, or NULL on failure
 */
static SSL_CREDENTIAL *make_credential(void)
{
    SSL_CREDENTIAL *cred = NULL, *ret = NULL;
    STACK_OF(CRYPTO_BUFFER) *chain = NULL;
    CRYPTO_BUFFER *buf = NULL;
    EVP_PKEY *pkey = NULL;

    if (!TEST_ptr(cred = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509)))
        goto err;

    if (!TEST_ptr(chain = sk_CRYPTO_BUFFER_new_null()))
        goto err;
    if (!TEST_ptr(buf = CRYPTO_BUFFER_new(cert_der1, sizeof(cert_der1), NULL))
        || !TEST_true(sk_CRYPTO_BUFFER_push(chain, buf)))
        goto err;
    buf = NULL;
    if (!TEST_ptr(buf = CRYPTO_BUFFER_new(cert_der2, sizeof(cert_der2), NULL))
        || !TEST_true(sk_CRYPTO_BUFFER_push(chain, buf)))
        goto err;
    buf = NULL;
    if (!TEST_true(ossl_ssl_credential_set1_cert_chain(cred, chain)))
        goto err;

    if (!TEST_ptr(pkey = EVP_PKEY_new())
        || !TEST_true(ossl_ssl_credential_set1_private_key(cred, pkey)))
        goto err;

    if (!TEST_true(ossl_ssl_credential_set1_trust_anchor_id(cred, tai_id,
            sizeof(tai_id))))
        goto err;

    if (!TEST_true(ossl_ssl_credential_add1_trust_anchor_group(cred, tai_group,
            sizeof(tai_group))))
        goto err;

    ret = cred;
    cred = NULL;

err:
    SSL_CREDENTIAL_free(cred);
    sk_CRYPTO_BUFFER_pop_free(chain, CRYPTO_BUFFER_free);
    CRYPTO_BUFFER_free(buf);
    EVP_PKEY_free(pkey);
    return ret;
}

static int test_credential_object(void)
{
    SSL_CREDENTIAL *cred;
    int ret = 0;

    if (!TEST_ptr(cred = make_credential()))
        return 0;

    if (!TEST_int_eq(cred->type, SSL_CREDENTIAL_TYPE_X509)
        || !TEST_int_eq(sk_CRYPTO_BUFFER_num(cred->chain), 2)
        || !TEST_ptr(cred->pkey)
        || !TEST_mem_eq(cred->trust_anchor_id, cred->trust_anchor_id_len,
            tai_id, sizeof(tai_id))
        || !TEST_size_t_eq(cred->group_count, 1)
        || !TEST_mem_eq(cred->groups[0].pattern, cred->groups[0].pattern_len,
            tai_group, sizeof(tai_group)))
        goto err;

    /* The chain buffers are shared with the credential's copy. */
    if (!TEST_mem_eq(CRYPTO_BUFFER_data(sk_CRYPTO_BUFFER_value(cred->chain, 0)),
            CRYPTO_BUFFER_len(sk_CRYPTO_BUFFER_value(cred->chain, 0)),
            cert_der1, sizeof(cert_der1)))
        goto err;

    /* Setters replace previous values. */
    if (!TEST_true(ossl_ssl_credential_set1_trust_anchor_id(cred, tai_other,
            sizeof(tai_other)))
        || !TEST_mem_eq(cred->trust_anchor_id, cred->trust_anchor_id_len,
            tai_other, sizeof(tai_other)))
        goto err;

    /* An extra reference keeps the credential alive over a free. */
    if (!TEST_true(SSL_CREDENTIAL_up_ref(cred)))
        goto err;
    SSL_CREDENTIAL_free(cred);
    if (!TEST_int_eq(sk_CRYPTO_BUFFER_num(cred->chain), 2))
        goto err;

    /* A reference taken through a const pointer is the same credential. */
    if (!TEST_ptr_null(SSL_CREDENTIAL_dup_ref(NULL))
        || !TEST_ptr_eq(SSL_CREDENTIAL_dup_ref(cred), cred))
        goto err;
    SSL_CREDENTIAL_free(cred);
    if (!TEST_int_eq(sk_CRYPTO_BUFFER_num(cred->chain), 2))
        goto err;

    ret = 1;
err:
    SSL_CREDENTIAL_free(cred);
    return ret;
}

static int test_ctx_credentials(void)
{
    SSL_CTX *ctx = NULL;
    SSL_CREDENTIAL *cred1 = NULL, *cred2 = NULL;
    CERT *dup = NULL;
    int ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_server_method()))
        || !TEST_ptr(cred1 = make_credential())
        || !TEST_ptr(cred2 = make_credential()))
        goto err;

    /* NULL arguments are rejected. */
    if (!TEST_false(SSL_CTX_add1_credential(NULL, cred1))
        || !TEST_false(SSL_CTX_add1_credential(ctx, NULL)))
        goto err;

    /* Credentials are appended in preference order. */
    if (!TEST_true(SSL_CTX_add1_credential(ctx, cred1))
        || !TEST_true(SSL_CTX_add1_credential(ctx, cred2))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(ctx->cert->credentials), 2)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(ctx->cert->credentials, 0),
            cred1)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(ctx->cert->credentials, 1),
            cred2))
        goto err;

    /* Duplicating the CERT shares the credentials by reference. */
    if (!TEST_ptr(dup = ssl_cert_dup(ctx->cert))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(dup->credentials), 2)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(dup->credentials, 0), cred1))
        goto err;

    ret = 1;
err:
    ssl_cert_free(dup);
    SSL_CREDENTIAL_free(cred1);
    SSL_CREDENTIAL_free(cred2);
    SSL_CTX_free(ctx);
    return ret;
}

static int test_ssl_credentials(void)
{
    SSL_CTX *ctx = NULL, *ctx2 = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    SSL_CREDENTIAL *cred1 = NULL, *cred2 = NULL;
    int ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_server_method()))
        || !TEST_ptr(ctx2 = SSL_CTX_new(TLS_server_method()))
        || !TEST_ptr(cred1 = make_credential())
        || !TEST_ptr(cred2 = make_credential())
        || !TEST_true(SSL_CTX_add1_credential(ctx, cred1))
        || !TEST_true(SSL_CTX_add1_credential(ctx2, cred1))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl)))
        goto err;

    /* NULL arguments are rejected. */
    if (!TEST_false(SSL_add1_credential(NULL, cred2))
        || !TEST_false(SSL_add1_credential(ssl, NULL)))
        goto err;

    /* A new SSL starts with its SSL_CTX's credentials. */
    if (!TEST_int_eq(sk_SSL_CREDENTIAL_num(sc->cert->credentials), 1)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(sc->cert->credentials, 0),
            cred1))
        goto err;

    /* A credential added to the SSL is appended there only. */
    if (!TEST_true(SSL_add1_credential(ssl, cred2))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(sc->cert->credentials), 2)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(sc->cert->credentials, 1),
            cred2)
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(ctx->cert->credentials), 1))
        goto err;

    /* Changing the SSL_CTX replaces the SSL's credentials. */
    if (!TEST_ptr_eq(SSL_set_SSL_CTX(ssl, ctx2), ctx2)
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(sc->cert->credentials), 1)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(sc->cert->credentials, 0),
            cred1))
        goto err;

    ret = 1;
err:
    SSL_free(ssl);
    SSL_CREDENTIAL_free(cred1);
    SSL_CREDENTIAL_free(cred2);
    SSL_CTX_free(ctx);
    SSL_CTX_free(ctx2);
    return ret;
}

/*
 * CertificatePropertyList parser vectors, ported from BoringSSL's
 * CredentialCertProperties test.
 */
static const struct {
    const uint8_t *props;
    size_t props_len;
    int ok;
} cpl_tests[] = {
    /* trust_anchors and an unknown property 0xbb with 0 bytes of data. */
    { (const uint8_t *)"\x00\x0b\x00\x00\x00\x03\xba\xdb\x0b\x00\xbb\x00\x00",
        13, 1 },
    /* trust_anchors and an unknown property 0xbb with 1 byte of data. */
    { (const uint8_t *)"\x00\x0c\x00\x00\x00\x03\xba\xdb\x0b\x00\xbb\x00\x01"
                       "\xba",
        14, 1 },
    /* trust_anchors and an unknown but malformed property 0xbb, missing data. */
    { (const uint8_t *)"\x00\x09\x00\x00\x00\x03\xba\xdb\x0b\x00\xbb", 11, 0 },
    /* trust_anchors and an unknown property 0xbb with incorrect length. */
    { (const uint8_t *)"\x00\x0c\x00\x00\x00\x03\xba\xdb\x0b\x00\xbb\x00\x03"
                       "\xba",
        14, 0 },
    /* trust_anchors with 0 bytes of data. */
    { (const uint8_t *)"\x00\x04\x00\x00\x00\x00", 6, 0 },
    /* trust_anchors of 32 bytes, the longest. */
    { (const uint8_t *)"\x00\x24\x00\x00\x00\x20"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01",
        38, 1 },
    /* trust_anchors one byte longer than that. */
    { (const uint8_t *)"\x00\x25\x00\x00\x00\x21"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"
                       "\x01\x01\x01\x01\x01",
        39, 0 },
    /* trust_anchors with extra data. */
    { (const uint8_t *)"\x00\x08\x00\x00\x00\x03\xba\xdb\x0b\xbb", 10, 0 },
    /* trust_anchors with missing data. */
    { (const uint8_t *)"\x00\x06\x00\x00\x00\x03\xba\xdb", 8, 0 },
    /* Only trust_anchors. */
    { (const uint8_t *)"\x00\x07\x00\x00\x00\x03\xba\xdb\x0b", 9, 1 },
    /* Duplicate trust_anchors. */
    { (const uint8_t *)"\x00\x0e\x00\x00\x00\x03\x11\x11\x11\x00\x00\x00\x03"
                       "\x22\x22\x22",
        16, 0 },
    /* Only unknown properties. */
    { (const uint8_t *)"\x00\x08\xaa\xaa\x00\x00\xbb\xbb\x00\x00", 10, 1 },
    /* Duplicate unknown properties. */
    { (const uint8_t *)"\x00\x08\xaa\xaa\x00\x00\xaa\xaa\x00\x00", 10, 0 },
    /* Out of order unknown properties. */
    { (const uint8_t *)"\x00\x08\xbb\xbb\x00\x00\xaa\xaa\x00\x00", 10, 0 },
    /* Empty trust_anchor_groups (should have been omitted). */
    { (const uint8_t *)"\x00\x06\x00\x01\x00\x02\x00\x00", 8, 0 },
    /* trust_anchor_groups with two patterns. */
    { (const uint8_t *)"\x00\x0d\x00\x01\x00\x09\x00\x07\x02\x11\x11\x03"
                       "\x22\x22\x22",
        15, 1 },
    /* trust_anchor_groups with an empty pattern. */
    { (const uint8_t *)"\x00\x07\x00\x01\x00\x03\x00\x01\x00", 9, 1 },
    /* A pattern overrunning the trust_anchor_groups list. */
    { (const uint8_t *)"\x00\x09\x00\x01\x00\x05\x00\x03\x05\x11\x11", 11,
        0 },
    /* Trailing data after trust_anchor_groups. */
    { (const uint8_t *)"\x00\x09\x00\x01\x00\x05\x00\x02\x01\x11\x00", 11,
        0 },
    /* The reserved type 2, ignored as an unknown property. */
    { (const uint8_t *)"\x00\x05\x00\x02\x00\x01\x00", 7, 1 },
};

static int test_certificate_properties(int idx)
{
    SSL_CREDENTIAL *cred;
    int ret;

    if (!TEST_ptr(cred = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509)))
        return 0;
    ret = TEST_int_eq(ossl_ssl_credential_set1_certificate_properties(cred,
                          cpl_tests[idx].props, cpl_tests[idx].props_len),
        cpl_tests[idx].ok);
    if (!cpl_tests[idx].ok)
        ERR_clear_error();
    SSL_CREDENTIAL_free(cred);
    return ret;
}

/* A minimal CertificatePropertyList carrying trust_anchor_id 32473.1. */
static const uint8_t cpl_tai[] = { 0x00, 0x08, 0x00, 0x00, 0x00, 0x04,
    0x81, 0xfd, 0x59, 0x01 };
/* A CertificatePropertyList with only an unknown property (no trust anchor). */
static const uint8_t cpl_no_tai[] = { 0x00, 0x04, 0xaa, 0xaa, 0x00, 0x00 };

/* Generate an EC P-256 key with a matching self-signed certificate. */
static int make_cert_and_key(X509 **out_cert, EVP_PKEY **out_key)
{
    EVP_PKEY *key = NULL;
    X509 *x = NULL;
    X509_NAME *name = NULL;
    int ret = 0;

    if (!TEST_ptr(key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"))
        || !TEST_ptr(x = X509_new())
        || !TEST_true(X509_set_version(x, X509_VERSION_3))
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(x), 1))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(x), 0))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(x), 3600))
        || !TEST_true(X509_set_pubkey(x, key))
        || !TEST_ptr(name = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (const unsigned char *)"test", -1, -1, 0))
        || !TEST_true(X509_set_subject_name(x, name))
        || !TEST_true(X509_set_issuer_name(x, name))
        || !TEST_int_gt(X509_sign(x, key, EVP_sha256()), 0))
        goto err;
    *out_cert = x;
    *out_key = key;
    x = NULL;
    key = NULL;
    ret = 1;
err:
    X509_NAME_free(name);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * Build a PEM blob in a memory BIO: a CERTIFICATE PROPERTIES block carrying
 * |props|, the certificate |x|, and, if |key| is not NULL, the private key.
 * Returns the readable BIO in *out (caller frees it).
 */
static int build_pem(const uint8_t *props, size_t props_len, X509 *x,
    EVP_PKEY *key, BIO **out)
{
    BIO *bio;

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem())))
        return 0;
    if (!TEST_true(PEM_write_bio(bio, "CERTIFICATE PROPERTIES", "",
            (unsigned char *)props, (long)props_len))
        || !TEST_true(PEM_write_bio_X509(bio, x))
        || (key != NULL
            && !TEST_true(PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0,
                NULL, NULL)))) {
        BIO_free(bio);
        return 0;
    }
    *out = bio;
    return 1;
}

/* Parse a single chain whose key follows it in the PEM. */
static int test_parse_bundled_key(void)
{
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    BIO *pem = NULL;
    STACK_OF(SSL_CREDENTIAL) *out = NULL;
    SSL_CREDENTIAL *cred;
    int ret = 0;

#if defined(OPENSSL_NO_EC)
    return TEST_skip("EC is disabled");
#endif /* defined(OPENSSL_NO_EC) */

    if (!make_cert_and_key(&x, &key)
        || !build_pem(cpl_tai, sizeof(cpl_tai), x, key, &pem)
        || !TEST_ptr(out = sk_SSL_CREDENTIAL_new_null()))
        goto err;

    if (!TEST_true(SSL_parse_pem_credentials(pem, NULL, out))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(out), 1))
        goto err;
    cred = sk_SSL_CREDENTIAL_value(out, 0);
    if (!TEST_mem_eq(cred->trust_anchor_id, cred->trust_anchor_id_len,
            cpl_tai + 6, 4)
        || !TEST_ptr(cred->pkey))
        goto err;
    ret = 1;
err:
    sk_SSL_CREDENTIAL_pop_free(out, SSL_CREDENTIAL_free);
    BIO_free(pem);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/* Parse a chain whose key is resolved from the key bag by leaf SPKI. */
static int test_parse_separate_key(void)
{
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    BIO *pem = NULL;
    STACK_OF(EVP_PKEY) *keys = NULL;
    STACK_OF(SSL_CREDENTIAL) *out = NULL;
    int ret = 0;

#if defined(OPENSSL_NO_EC)
    return TEST_skip("EC is disabled");
#endif /* defined(OPENSSL_NO_EC) */

    if (!make_cert_and_key(&x, &key)
        || !build_pem(cpl_tai, sizeof(cpl_tai), x, NULL, &pem)
        || !TEST_ptr(keys = sk_EVP_PKEY_new_null())
        || !TEST_true(sk_EVP_PKEY_push(keys, key) > 0))
        goto err;

    if (!TEST_true(SSL_parse_pem_credentials(pem, keys,
            out = sk_SSL_CREDENTIAL_new_null()))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(out), 1))
        goto err;
    ret = 1;
err:
    sk_SSL_CREDENTIAL_pop_free(out, SSL_CREDENTIAL_free);
    sk_EVP_PKEY_free(keys);
    BIO_free(pem);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * A property list with no trust anchor ID still parses: matchability is a
 * serving-layer concern, not the parser's.
 */
static int test_parse_no_trust_anchor(void)
{
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    BIO *pem = NULL;
    STACK_OF(SSL_CREDENTIAL) *out = NULL;
    SSL_CREDENTIAL *cred;
    int ret = 0;

#if defined(OPENSSL_NO_EC)
    return TEST_skip("EC is disabled");
#endif /* defined(OPENSSL_NO_EC) */

    if (!make_cert_and_key(&x, &key)
        || !build_pem(cpl_no_tai, sizeof(cpl_no_tai), x, key, &pem)
        || !TEST_ptr(out = sk_SSL_CREDENTIAL_new_null()))
        goto err;

    if (!TEST_true(SSL_parse_pem_credentials(pem, NULL, out))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(out), 1))
        goto err;
    cred = sk_SSL_CREDENTIAL_value(out, 0);
    if (!TEST_ptr_null(cred->trust_anchor_id))
        goto err;
    ret = 1;
err:
    sk_SSL_CREDENTIAL_pop_free(out, SSL_CREDENTIAL_free);
    BIO_free(pem);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/* A chain with no matching key fails the whole blob (all-or-nothing). */
static int test_parse_no_key(void)
{
    X509 *x = NULL;
    EVP_PKEY *key = NULL, *other = NULL;
    BIO *pem = NULL;
    STACK_OF(SSL_CREDENTIAL) *out = NULL;
    int ret = 0;

#if defined(OPENSSL_NO_EC)
    return TEST_skip("EC is disabled");
#endif /* defined(OPENSSL_NO_EC) */

    if (!make_cert_and_key(&x, &key)
        || !build_pem(cpl_tai, sizeof(cpl_tai), x, NULL, &pem)
        || !TEST_ptr(out = sk_SSL_CREDENTIAL_new_null()))
        goto err;

    /* No key in the input and no key bag: unresolved, so the parse fails. */
    if (!TEST_false(SSL_parse_pem_credentials(pem, NULL, out))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(out), 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_NO_MATCHING_PRIVATE_KEY))
        goto err;
    ERR_clear_error();

    /* A key in the input that is not the leaf's does not match either. */
    BIO_free(pem);
    pem = NULL;
    if (!TEST_ptr(other = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"))
        || !build_pem(cpl_tai, sizeof(cpl_tai), x, other, &pem))
        goto err;
    if (!TEST_false(SSL_parse_pem_credentials(pem, NULL, out))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(out), 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_NO_MATCHING_PRIVATE_KEY))
        goto err;
    ERR_clear_error();
    ret = 1;
err:
    sk_SSL_CREDENTIAL_pop_free(out, SSL_CREDENTIAL_free);
    BIO_free(pem);
    X509_free(x);
    EVP_PKEY_free(key);
    EVP_PKEY_free(other);
    return ret;
}

/*
 * Keys are matched to paths by the leaf's public key wherever they are in the
 * input, and blocks of other types are skipped.
 */
static int test_parse_keys_anywhere(void)
{
    X509 *x1 = NULL, *x2 = NULL;
    EVP_PKEY *k1 = NULL, *k2 = NULL;
    BIO *pem = NULL;
    STACK_OF(SSL_CREDENTIAL) *out = NULL;
    int ret = 0;

#if defined(OPENSSL_NO_EC)
    return TEST_skip("EC is disabled");
#endif /* defined(OPENSSL_NO_EC) */

    if (!make_cert_and_key(&x1, &k1) || !make_cert_and_key(&x2, &k2)
        || !TEST_ptr(pem = BIO_new(BIO_s_mem()))
        || !TEST_ptr(out = sk_SSL_CREDENTIAL_new_null()))
        goto err;

    /* The second path's key, both paths, an unknown block, the first key. */
    if (!TEST_true(PEM_write_bio_PrivateKey(pem, k2, NULL, NULL, 0, NULL,
            NULL))
        || !TEST_true(PEM_write_bio(pem, "CERTIFICATE PROPERTIES", "",
            (unsigned char *)cpl_tai, (long)sizeof(cpl_tai)))
        || !TEST_true(PEM_write_bio_X509(pem, x1))
        || !TEST_true(PEM_write_bio(pem, "CERTIFICATE PROPERTIES", "",
            (unsigned char *)cpl_no_tai, (long)sizeof(cpl_no_tai)))
        || !TEST_true(PEM_write_bio_X509(pem, x2))
        || !TEST_true(PEM_write_bio(pem, "UNKNOWN", "",
            (unsigned char *)"\x01", 1))
        || !TEST_true(PEM_write_bio_PrivateKey(pem, k1, NULL, NULL, 0, NULL,
            NULL)))
        goto err;

    if (!TEST_true(SSL_parse_pem_credentials(pem, NULL, out))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(out), 2)
        || !TEST_int_eq(EVP_PKEY_eq(sk_SSL_CREDENTIAL_value(out, 0)->pkey, k1),
            1)
        || !TEST_int_eq(EVP_PKEY_eq(sk_SSL_CREDENTIAL_value(out, 1)->pkey, k2),
            1))
        goto err;
    ret = 1;
err:
    sk_SSL_CREDENTIAL_pop_free(out, SSL_CREDENTIAL_free);
    BIO_free(pem);
    X509_free(x1);
    X509_free(x2);
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    return ret;
}

/* An encrypted private key in the input fails the parse. */
static int test_parse_encrypted_key(void)
{
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    BIO *pem = NULL;
    STACK_OF(SSL_CREDENTIAL) *out = NULL;
    int ret = 0;

#if defined(OPENSSL_NO_EC)
    return TEST_skip("EC is disabled");
#endif /* defined(OPENSSL_NO_EC) */

    if (!make_cert_and_key(&x, &key)
        || !build_pem(cpl_tai, sizeof(cpl_tai), x, NULL, &pem)
        || !TEST_true(PEM_write_bio_PrivateKey(pem, key, EVP_aes_128_cbc(),
            (const unsigned char *)"password", 8, NULL, NULL))
        || !TEST_ptr(out = sk_SSL_CREDENTIAL_new_null()))
        goto err;

    if (!TEST_false(SSL_parse_pem_credentials(pem, NULL, out))
        || !TEST_int_eq(sk_SSL_CREDENTIAL_num(out), 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_UNEXPECTED_PEM_BLOCK))
        goto err;
    ERR_clear_error();
    ret = 1;
err:
    sk_SSL_CREDENTIAL_pop_free(out, SSL_CREDENTIAL_free);
    BIO_free(pem);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/* Build a credential whose chain is a single buffer of |size| bytes. */
static SSL_CREDENTIAL *make_sized_credential(size_t size)
{
    SSL_CREDENTIAL *cred = NULL, *ret = NULL;
    STACK_OF(CRYPTO_BUFFER) *chain = NULL;
    CRYPTO_BUFFER *buf = NULL;
    uint8_t *data = NULL;

    if (!TEST_ptr(data = OPENSSL_zalloc(size))
        || !TEST_ptr(cred = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509))
        || !TEST_ptr(chain = sk_CRYPTO_BUFFER_new_null())
        || !TEST_ptr(buf = CRYPTO_BUFFER_new(data, size, NULL))
        || !TEST_true(sk_CRYPTO_BUFFER_push(chain, buf)))
        goto err;
    buf = NULL;
    if (!TEST_true(ossl_ssl_credential_set1_cert_chain(cred, chain)))
        goto err;
    ret = cred;
    cred = NULL;
err:
    SSL_CREDENTIAL_free(cred);
    sk_CRYPTO_BUFFER_pop_free(chain, CRYPTO_BUFFER_free);
    CRYPTO_BUFFER_free(buf);
    OPENSSL_free(data);
    return ret;
}

/* The wire-size comparator orders credentials smallest first. */
static int test_compare_size(void)
{
    STACK_OF(SSL_CREDENTIAL) *creds = NULL;
    SSL_CREDENTIAL *big = NULL, *small = NULL, *mid = NULL;
    int ret = 0;

    if (!TEST_ptr(creds = sk_SSL_CREDENTIAL_new_null())
        || !TEST_ptr(big = make_sized_credential(300))
        || !TEST_ptr(small = make_sized_credential(100))
        || !TEST_ptr(mid = make_sized_credential(200))
        || !TEST_true(sk_SSL_CREDENTIAL_push(creds, big) > 0)
        || !TEST_true(sk_SSL_CREDENTIAL_push(creds, small) > 0)
        || !TEST_true(sk_SSL_CREDENTIAL_push(creds, mid) > 0))
        goto err;

    sk_SSL_CREDENTIAL_set_cmp_func(creds, SSL_CREDENTIAL_size_cmp);
    sk_SSL_CREDENTIAL_sort(creds);

    if (!TEST_ptr_eq(sk_SSL_CREDENTIAL_value(creds, 0), small)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(creds, 1), mid)
        || !TEST_ptr_eq(sk_SSL_CREDENTIAL_value(creds, 2), big))
        goto err;
    ret = 1;
err:
    sk_SSL_CREDENTIAL_pop_free(creds, SSL_CREDENTIAL_free);
    return ret;
}

/*
 * A bag of PEM private keys parses into a stack, skipping other blocks; an
 * encrypted key fails it.
 */
static int test_parse_pem_private_keys(void)
{
    X509 *x = NULL;
    EVP_PKEY *k1 = NULL, *k2 = NULL;
    BIO *good = NULL, *mixed = NULL, *bad = NULL;
    STACK_OF(EVP_PKEY) *keys = NULL;
    int ret = 0;

#if defined(OPENSSL_NO_EC)
    return TEST_skip("EC is disabled");
#endif /* defined(OPENSSL_NO_EC) */

    if (!make_cert_and_key(&x, &k1)
        || !TEST_ptr(k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")))
        goto err;

    /* Two keys parse into a stack of two. */
    if (!TEST_ptr(good = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PrivateKey(good, k1, NULL, NULL, 0, NULL,
            NULL))
        || !TEST_true(PEM_write_bio_PrivateKey(good, k2, NULL, NULL, 0, NULL,
            NULL))
        || !TEST_ptr(keys = sk_EVP_PKEY_new_null()))
        goto err;
    if (!TEST_true(SSL_parse_pem_private_keys(good, keys))
        || !TEST_int_eq(sk_EVP_PKEY_num(keys), 2))
        goto err;

    /* A certificate among the keys is skipped. */
    if (!TEST_ptr(mixed = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_X509(mixed, x))
        || !TEST_true(PEM_write_bio_PrivateKey(mixed, k1, NULL, NULL, 0, NULL,
            NULL)))
        goto err;
    if (!TEST_true(SSL_parse_pem_private_keys(mixed, keys))
        || !TEST_int_eq(sk_EVP_PKEY_num(keys), 3))
        goto err;

    /* An encrypted key fails the whole bag, leaving the stack unchanged. */
    if (!TEST_ptr(bad = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PrivateKey(bad, k1, NULL, NULL, 0, NULL,
            NULL))
        || !TEST_true(PEM_write_bio_PrivateKey(bad, k2, EVP_aes_128_cbc(),
            (const unsigned char *)"password", 8, NULL, NULL)))
        goto err;
    if (!TEST_false(SSL_parse_pem_private_keys(bad, keys))
        || !TEST_int_eq(sk_EVP_PKEY_num(keys), 3)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_UNEXPECTED_PEM_BLOCK))
        goto err;
    ERR_clear_error();
    ret = 1;
err:
    sk_EVP_PKEY_pop_free(keys, EVP_PKEY_free);
    BIO_free(good);
    BIO_free(mixed);
    BIO_free(bad);
    X509_free(x);
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    return ret;
}

/* A second CA ID, 32473.2, for a credential with a different trust anchor. */
static const uint8_t tai_id2[] = { 0x81, 0xfd, 0x59, 0x02 };

/* A credential for |x| and |key|, offered for the trust anchor |id|. */
static SSL_CREDENTIAL *make_served_credential(X509 *x, EVP_PKEY *key,
    const uint8_t *id, size_t id_len)
{
    SSL_CREDENTIAL *cred = NULL, *ret = NULL;
    STACK_OF(CRYPTO_BUFFER) *chain = NULL;
    CRYPTO_BUFFER *buf = NULL;
    unsigned char *der = NULL;
    int der_len;

    if (!TEST_int_gt(der_len = i2d_X509(x, &der), 0)
        || !TEST_ptr(cred = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509))
        || !TEST_ptr(chain = sk_CRYPTO_BUFFER_new_null())
        || !TEST_ptr(buf = CRYPTO_BUFFER_new(der, (size_t)der_len, NULL))
        || !TEST_true(sk_CRYPTO_BUFFER_push(chain, buf)))
        goto err;
    buf = NULL;
    if (!TEST_true(ossl_ssl_credential_set1_cert_chain(cred, chain))
        || !TEST_true(ossl_ssl_credential_set1_private_key(cred, key))
        || !TEST_true(ossl_ssl_credential_set1_trust_anchor_id(cred, id,
            id_len)))
        goto err;

    ret = cred;
    cred = NULL;
err:
    SSL_CREDENTIAL_free(cred);
    sk_CRYPTO_BUFFER_pop_free(chain, CRYPTO_BUFFER_free);
    CRYPTO_BUFFER_free(buf);
    OPENSSL_free(der);
    return ret;
}

/* A custom extension for the Certificate message, counting its add calls. */
#define TEST_CERT_EXT_TYPE 0xff00

static int cert_ext_add_count;

static int cert_ext_add_cb(ossl_unused SSL *s, ossl_unused unsigned int ext_type,
    unsigned int context, const unsigned char **out, size_t *outlen,
    ossl_unused X509 *x, ossl_unused size_t chainidx, ossl_unused int *al,
    ossl_unused void *add_arg)
{
    if (context == SSL_EXT_TLS1_3_CERTIFICATE)
        cert_ext_add_count++;
    *out = NULL;
    *outlen = 0;
    return 1;
}

static int cert_ext_parse_cb(ossl_unused SSL *s,
    ossl_unused unsigned int ext_type, ossl_unused unsigned int context,
    ossl_unused const unsigned char *in, ossl_unused size_t inlen,
    ossl_unused X509 *x, ossl_unused size_t chainidx, ossl_unused int *al,
    ossl_unused void *parse_arg)
{
    return 1;
}

/*
 * Hand-shake a client and a server holding |creds|, with the client requesting
 * |requested| (a wire-format list, sent even when empty) unless |requested| is
 * NULL, in which case it asks for no trust anchors at all.  The available trust
 * anchor list the client was sent is copied to *out (which the caller frees)
 * and *out_len; the list belongs to the connection, which does not outlive
 * this call.  *matched reports whether the server marked the certificate it
 * sent as chosen for a requested trust anchor.  Both sides register a custom
 * extension for the Certificate message, which the server adds to its default
 * certificate and not to a credential.
 */
static int available_trust_anchors(SSL_CREDENTIAL **creds, size_t ncreds,
    const uint8_t *requested, size_t requested_len, uint8_t **out,
    size_t *out_len, int *matched)
{
    static const unsigned int ext_context
        = SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE;
    const uint8_t *ids = NULL;
    size_t ids_len = 0;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    size_t i;
    int ret = 0;

    cert_ext_add_count = 0;
    if (!TEST_true(make_cert_and_key(&x, &key)))
        goto err;

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(NULL, NULL, TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new_ex(NULL, NULL, TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_use_certificate(sctx, x))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, key))
        || !TEST_true(SSL_CTX_add_custom_ext(sctx, TEST_CERT_EXT_TYPE,
            ext_context, cert_ext_add_cb, NULL, NULL, cert_ext_parse_cb, NULL))
        || !TEST_true(SSL_CTX_add_custom_ext(cctx, TEST_CERT_EXT_TYPE,
            ext_context, cert_ext_add_cb, NULL, NULL, cert_ext_parse_cb,
            NULL)))
        goto err;
    for (i = 0; i < ncreds; i++)
        if (!TEST_true(SSL_CTX_add1_credential(sctx, creds[i])))
            goto err;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto err;
    if (requested != NULL
        && !TEST_true(SSL_set1_requested_trust_anchors(clientssl, requested,
            requested_len)))
        goto err;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto err;

    SSL_get0_peer_available_trust_anchors(clientssl, &ids, &ids_len);
    if (ids_len != 0 && !TEST_ptr(*out = OPENSSL_memdup(ids, ids_len)))
        goto err;
    *out_len = ids_len;
    *matched = SSL_peer_matched_trust_anchor(clientssl);
    if (!TEST_int_eq(cert_ext_add_count, *matched ? 0 : 1))
        goto err;
    ret = 1;
err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * A server that has credentials to offer lists their trust anchors in
 * EncryptedExtensions, in configured order and naming each one once, for a
 * client that asked for trust anchors at all -- here an empty request, which is
 * how a client asks what the server has.
 */
static int test_available_trust_anchors(void)
{
    static const uint8_t expected[] = { 0x04, 0x81, 0xfd, 0x59, 0x01, 0x04,
        0x81, 0xfd, 0x59, 0x02 };
    SSL_CREDENTIAL *creds[3] = { NULL, NULL, NULL };
    uint8_t *got = NULL;
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    size_t got_len = 0, i;
    int matched = 0, ret = 0;

#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3)
    return TEST_skip("EC or TLS 1.3 is disabled");
#endif /* defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3) */

    if (!TEST_true(make_cert_and_key(&x, &key)))
        goto err;
    /* The third credential repeats the first one's trust anchor. */
    if (!TEST_ptr(creds[0] = make_served_credential(x, key, tai_id,
                      sizeof(tai_id)))
        || !TEST_ptr(creds[1] = make_served_credential(x, key, tai_id2,
                         sizeof(tai_id2)))
        || !TEST_ptr(creds[2] = make_served_credential(x, key, tai_id,
                         sizeof(tai_id))))
        goto err;

    if (!TEST_true(available_trust_anchors(creds, OSSL_NELEM(creds),
            (const uint8_t *)"", 0, &got, &got_len, &matched)))
        goto err;
    if (!TEST_mem_eq(got, got_len, expected, sizeof(expected)))
        goto err;
    /* An empty request matches nothing, so nothing is marked. */
    if (!TEST_int_eq(matched, 0))
        goto err;

    ret = 1;
err:
    OPENSSL_free(got);
    for (i = 0; i < OSSL_NELEM(creds); i++)
        SSL_CREDENTIAL_free(creds[i]);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/* A signature_algorithms_cert list for set_peer_cert_sigalgs_cb(). */
struct cert_sigalgs {
    const uint16_t *sigalgs;
    size_t sigalgs_len;
};

/*
 * A server ClientHello callback that records the cert_sigalgs list in arg as
 * the client's signature_algorithms_cert.  libssl's client does not send that
 * extension.
 */
static int set_peer_cert_sigalgs_cb(SSL *s, ossl_unused int *al, void *arg)
{
    const struct cert_sigalgs *cs = arg;
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL(s);
    uint16_t *copy;

    if (sc == NULL
        || (copy = OPENSSL_memdup(cs->sigalgs,
                cs->sigalgs_len * sizeof(*copy)))
            == NULL)
        return SSL_CLIENT_HELLO_ERROR;
    OPENSSL_free(sc->s3.tmp.peer_cert_sigalgs);
    sc->s3.tmp.peer_cert_sigalgs = copy;
    sc->s3.tmp.peer_cert_sigalgslen = cs->sigalgs_len;
    return SSL_CLIENT_HELLO_SUCCESS;
}

/*
 * The client's signature_algorithms_cert for test_credential_cert_sigalgs(),
 * and whether the credential is served.  The credential's leaf is self-signed
 * with ECDSA and SHA-384, or with RSA-PSS and SHA-256 when pss is set.  Every
 * list names ECDSA with SHA-256, the signature of the default certificate.
 */
static const struct {
    int pss;
    uint16_t sigalgs[2];
    size_t sigalgs_len;
    int served;
} cert_sigalgs_tests[] = {
    { 0, { TLSEXT_SIGALG_ecdsa_secp256r1_sha256 }, 1, 0 },
    { 0,
        { TLSEXT_SIGALG_ecdsa_secp256r1_sha256,
            TLSEXT_SIGALG_ecdsa_secp384r1_sha384 },
        2, 1 },
    { 1, { TLSEXT_SIGALG_ecdsa_secp256r1_sha256 }, 1, 0 },
    { 1,
        { TLSEXT_SIGALG_ecdsa_secp256r1_sha256,
            TLSEXT_SIGALG_rsa_pss_pss_sha256 },
        2, 1 }
};

/*
 * A credential is served, and its trust anchor listed, only when the client's
 * signature_algorithms_cert names its leaf's signature; otherwise the default
 * certificate is served and no trust anchor is listed.
 */
static int test_credential_cert_sigalgs(int idx)
{
    static const uint8_t requested[] = { 0x04, 0x81, 0xfd, 0x59, 0x01 };
    struct cert_sigalgs cs = { cert_sigalgs_tests[idx].sigalgs,
        cert_sigalgs_tests[idx].sigalgs_len };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_CREDENTIAL *cred = NULL;
    X509 *x = NULL, *cred_cert = NULL, *peer = NULL;
    EVP_PKEY *key = NULL, *cred_key = NULL;
    const uint8_t *ids = NULL;
    size_t ids_len = 0;
    int ret = 0;

#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3)
    return TEST_skip("EC or TLS 1.3 is disabled");
#endif /* defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3) */

    if (!TEST_true(make_cert_and_key(&x, &key))
        || !TEST_true(make_cert_and_key(&cred_cert, &cred_key)))
        goto err;
    if (cert_sigalgs_tests[idx].pss) {
        EVP_PKEY_free(cred_key);
        if (!TEST_ptr(cred_key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA-PSS",
                          (size_t)2048))
            || !TEST_true(X509_set_pubkey(cred_cert, cred_key))
            || !TEST_int_gt(X509_sign(cred_cert, cred_key, EVP_sha256()), 0))
            goto err;
    } else if (!TEST_int_gt(X509_sign(cred_cert, cred_key, EVP_sha384()), 0)) {
        goto err;
    }
    if (!TEST_ptr(cred = make_served_credential(cred_cert, cred_key, tai_id,
                      sizeof(tai_id))))
        goto err;

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(NULL, NULL, TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new_ex(NULL, NULL, TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_use_certificate(sctx, x))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, key))
        || !TEST_true(SSL_CTX_add1_credential(sctx, cred)))
        goto err;
    SSL_CTX_set_client_hello_cb(sctx, set_peer_cert_sigalgs_cb, &cs);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL))
        || !TEST_true(SSL_set1_requested_trust_anchors(clientssl, requested,
            sizeof(requested)))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(peer = SSL_get1_peer_certificate(clientssl)))
        goto err;

    SSL_get0_peer_available_trust_anchors(clientssl, &ids, &ids_len);
    if (!cert_sigalgs_tests[idx].served) {
        if (!TEST_size_t_eq(ids_len, 0)
            || !TEST_int_eq(X509_cmp(peer, x), 0))
            goto err;
    } else if (!TEST_mem_eq(ids, ids_len, requested, sizeof(requested))
        || !TEST_int_eq(X509_cmp(peer, cred_cert), 0)) {
        goto err;
    }

    ret = 1;
err:
    X509_free(peer);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_CREDENTIAL_free(cred);
    X509_free(x);
    X509_free(cred_cert);
    EVP_PKEY_free(key);
    EVP_PKEY_free(cred_key);
    return ret;
}

/*
 * A credential whose leaf is expired or not yet valid is served only when
 * check_time_validity is off.  Times are seconds from the current time.
 */
static const struct {
    int check;
    int not_before;
    int not_after;
    int served;
} time_validity_tests[] = {
    { 0, -7200, -3600, 1 },
    { 1, -7200, -3600, 0 },
    { 1, 3600, 7200, 0 },
    { 1, -3600, 3600, 1 }
};

static int test_credential_time_validity(int idx)
{
    static const uint8_t requested[] = { 0x04, 0x81, 0xfd, 0x59, 0x01 };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_CREDENTIAL *cred = NULL;
    X509 *x = NULL, *cred_cert = NULL, *peer = NULL;
    EVP_PKEY *key = NULL, *cred_key = NULL;
    const uint8_t *ids = NULL;
    size_t ids_len = 0;
    int ret = 0;

#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3)
    return TEST_skip("EC or TLS 1.3 is disabled");
#endif /* defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3) */

    if (!TEST_true(make_cert_and_key(&x, &key))
        || !TEST_true(make_cert_and_key(&cred_cert, &cred_key))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(cred_cert),
            time_validity_tests[idx].not_before))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(cred_cert),
            time_validity_tests[idx].not_after))
        || !TEST_int_gt(X509_sign(cred_cert, cred_key, EVP_sha256()), 0)
        || !TEST_ptr(cred = make_served_credential(cred_cert, cred_key, tai_id,
                         sizeof(tai_id))))
        goto err;
    SSL_CREDENTIAL_set_check_time_validity(cred,
        time_validity_tests[idx].check);

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(NULL, NULL, TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new_ex(NULL, NULL, TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_use_certificate(sctx, x))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, key))
        || !TEST_true(SSL_CTX_add1_credential(sctx, cred)))
        goto err;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL))
        || !TEST_true(SSL_set1_requested_trust_anchors(clientssl, requested,
            sizeof(requested)))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(peer = SSL_get1_peer_certificate(clientssl)))
        goto err;

    /* An unused credential is neither served nor listed as available. */
    SSL_get0_peer_available_trust_anchors(clientssl, &ids, &ids_len);
    if (!time_validity_tests[idx].served) {
        if (!TEST_size_t_eq(ids_len, 0)
            || !TEST_int_eq(X509_cmp(peer, x), 0))
            goto err;
    } else if (!TEST_mem_eq(ids, ids_len, requested, sizeof(requested))
        || !TEST_int_eq(X509_cmp(peer, cred_cert), 0)) {
        goto err;
    }

    ret = 1;
err:
    X509_free(peer);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_CREDENTIAL_free(cred);
    X509_free(x);
    X509_free(cred_cert);
    EVP_PKEY_free(key);
    EVP_PKEY_free(cred_key);
    return ret;
}

/* A client that asked for no trust anchors is told of none. */
static int test_available_trust_anchors_unasked(void)
{
    SSL_CREDENTIAL *cred = NULL;
    uint8_t *got = NULL;
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    size_t got_len = 0;
    int matched = 0, ret = 0;

#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3)
    return TEST_skip("EC or TLS 1.3 is disabled");
#endif /* defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3) */

    if (!TEST_true(make_cert_and_key(&x, &key))
        || !TEST_ptr(cred = make_served_credential(x, key, tai_id,
                         sizeof(tai_id))))
        goto err;

    if (!TEST_true(available_trust_anchors(&cred, 1, NULL, 0, &got, &got_len,
            &matched)))
        goto err;
    if (!TEST_size_t_eq(got_len, 0)
        || !TEST_int_eq(matched, 0))
        goto err;

    ret = 1;
err:
    OPENSSL_free(got);
    SSL_CREDENTIAL_free(cred);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * A server that serves a credential for a requested trust anchor marks it in
 * the Certificate message, and the client reports the match.
 */
static int test_matched_trust_anchor(void)
{
    static const uint8_t requested[] = { 0x04, 0x81, 0xfd, 0x59, 0x01 };
    SSL_CREDENTIAL *cred = NULL;
    uint8_t *got = NULL;
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    size_t got_len = 0;
    int matched = 0, ret = 0;

#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3)
    return TEST_skip("EC or TLS 1.3 is disabled");
#endif /* defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3) */

    if (!TEST_true(make_cert_and_key(&x, &key))
        || !TEST_ptr(cred = make_served_credential(x, key, tai_id,
                         sizeof(tai_id))))
        goto err;

    if (!TEST_true(available_trust_anchors(&cred, 1, requested,
            sizeof(requested), &got, &got_len, &matched)))
        goto err;
    if (!TEST_int_eq(matched, 1))
        goto err;

    ret = 1;
err:
    OPENSSL_free(got);
    SSL_CREDENTIAL_free(cred);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * A server that asks for a client certificate sends the trust anchors it will
 * accept in the CertificateRequest, and the client keeps them for choosing
 * what to send back.  Read from the connection: the list is not public API.
 */
static int test_requested_trust_anchors_from_server(void)
{
    static const uint8_t requested[] = { 0x04, 0x81, 0xfd, 0x59, 0x01 };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_CONNECTION *csc;
    X509 *x = NULL;
    EVP_PKEY *key = NULL;
    int ret = 0;

#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3)
    return TEST_skip("EC or TLS 1.3 is disabled");
#endif /* defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3) */

    if (!TEST_true(make_cert_and_key(&x, &key)))
        goto err;

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(NULL, NULL, TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new_ex(NULL, NULL, TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_use_certificate(sctx, x))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, key))
        || !TEST_true(SSL_CTX_set1_requested_trust_anchors(sctx, requested,
            sizeof(requested))))
        goto err;
    /* Ask for a client certificate, without requiring one. */
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto err;

    if (!TEST_ptr(csc = SSL_CONNECTION_FROM_SSL(clientssl))
        || !TEST_int_eq(csc->ext.peer_sent_trust_anchors, 1)
        || !TEST_mem_eq(csc->ext.peer_requested_trust_anchors,
            csc->ext.peer_requested_trust_anchors_len, requested,
            sizeof(requested)))
        goto err;

    ret = 1;
err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(x);
    EVP_PKEY_free(key);
    return ret;
}

static int accept_any_cert(ossl_unused int ok, ossl_unused X509_STORE_CTX *ctx)
{
    return 1;
}

/*
 * Asked for a client certificate from a trust anchor it has a credential for,
 * a client sends that credential rather than a certificate from the legacy
 * slots, and the server receives it.  With idx 1 the client is in strict
 * mode, where a credential is not used: it has no other certificate and sends
 * none.
 */
static int test_client_credential_selected(int idx)
{
    static const uint8_t requested[] = { 0x04, 0x81, 0xfd, 0x59, 0x01 };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_CREDENTIAL *cred = NULL;
    SSL_CONNECTION *csc;
    X509 *x = NULL, *cx = NULL, *peer, *own;
    EVP_PKEY *key = NULL, *ckey = NULL;
    int ret = 0;

#if defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3)
    return TEST_skip("EC or TLS 1.3 is disabled");
#endif /* defined(OPENSSL_NO_EC) || defined(OPENSSL_NO_TLS1_3) */

    /* One certificate for the server, another for the client to send. */
    if (!TEST_true(make_cert_and_key(&x, &key))
        || !TEST_true(make_cert_and_key(&cx, &ckey))
        || !TEST_ptr(cred = make_served_credential(cx, ckey, tai_id,
                         sizeof(tai_id))))
        goto err;

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(NULL, NULL, TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new_ex(NULL, NULL, TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_use_certificate(sctx, x))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, key))
        || !TEST_true(SSL_CTX_set1_requested_trust_anchors(sctx, requested,
            sizeof(requested)))
        || !TEST_true(SSL_CTX_add1_credential(cctx, cred)))
        goto err;
    if (idx == 1)
        SSL_CTX_set_cert_flags(cctx, SSL_CERT_FLAG_TLS_STRICT);
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, accept_any_cert);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto err;

    /*
     * In strict mode the client chose no credential and sent no certificate.
     * Otherwise the client chose the credential, the server got its
     * certificate, and the client marked it as chosen for a trust anchor the
     * server asked for.
     */
    if (!TEST_ptr(csc = SSL_CONNECTION_FROM_SSL(clientssl)))
        goto err;
    if (idx == 1) {
        if (!TEST_ptr_null(csc->s3.tmp.credential)
            || !TEST_ptr_null(SSL_get0_peer_certificate(serverssl))
            || !TEST_int_eq(SSL_peer_matched_trust_anchor(serverssl), 0))
            goto err;
    } else if (!TEST_ptr(csc->s3.tmp.credential)
        || !TEST_ptr(peer = SSL_get0_peer_certificate(serverssl))
        || !TEST_int_eq(X509_cmp(peer, cx), 0)
        || !TEST_int_eq(SSL_peer_matched_trust_anchor(serverssl), 1)) {
        goto err;
    }

    /*
     * Each side reports the certificate and key it used: the client its
     * credential's, if it chose one, and the server its default's.
     */
    if (idx == 1) {
        if (!TEST_ptr_null(SSL_get_certificate(clientssl))
            || !TEST_ptr_null(SSL_get_privatekey(clientssl)))
            goto err;
    } else if (!TEST_ptr(own = SSL_get_certificate(clientssl))
        || !TEST_int_eq(X509_cmp(own, cx), 0)
        || !TEST_ptr_eq(SSL_get_certificate(clientssl), own)
        || !TEST_ptr_eq(SSL_get_privatekey(clientssl), ckey)) {
        goto err;
    }
    if (!TEST_ptr_eq(SSL_get_certificate(serverssl), x)
        || !TEST_ptr_eq(SSL_get_privatekey(serverssl), key))
        goto err;

    ret = 1;
err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_CREDENTIAL_free(cred);
    X509_free(x);
    X509_free(cx);
    EVP_PKEY_free(key);
    EVP_PKEY_free(ckey);
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(test_credential_object);
    ADD_TEST(test_ctx_credentials);
    ADD_TEST(test_ssl_credentials);
    ADD_ALL_TESTS(test_certificate_properties, OSSL_NELEM(cpl_tests));
    ADD_TEST(test_parse_bundled_key);
    ADD_TEST(test_parse_separate_key);
    ADD_TEST(test_parse_no_trust_anchor);
    ADD_TEST(test_parse_no_key);
    ADD_TEST(test_parse_keys_anywhere);
    ADD_TEST(test_parse_encrypted_key);
    ADD_TEST(test_compare_size);
    ADD_TEST(test_parse_pem_private_keys);
    ADD_TEST(test_available_trust_anchors);
    ADD_ALL_TESTS(test_credential_cert_sigalgs, OSSL_NELEM(cert_sigalgs_tests));
    ADD_ALL_TESTS(test_credential_time_validity,
        OSSL_NELEM(time_validity_tests));
    ADD_TEST(test_available_trust_anchors_unasked);
    ADD_TEST(test_matched_trust_anchor);
    ADD_TEST(test_requested_trust_anchors_from_server);
    ADD_ALL_TESTS(test_client_credential_selected, 2);
    return 1;
}
