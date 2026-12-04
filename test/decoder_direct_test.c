/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdint.h>
#include <string.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/provider.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/pkcs12.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include "crypto/decoder.h"
#include "testutil.h"

/** @brief ASN.1 length high bit; a zero length-octet count denotes indefinite form. */
#define TEST_ASN1_LONG_FORM 0x80

/** @brief Attribute large enough to require a three-octet DER length. */
#define TEST_LARGE_ATTRIBUTE_SIZE (UINT16_MAX + 1U)

static const unsigned char password[] = "benchmark-passphrase";
static OSSL_LIB_CTX *testctx;
static OSSL_PROVIDER *testprov;
static int fips;
/**
 * @brief Initialise the builtin mock codec provider used by routing tests.
 */
OSSL_provider_init_fn direct_test_provider_init;
/**
 * @brief Reset the mock decoder context allocation counter.
 */
void direct_test_reset_decoder_contexts(void);
/** @brief Read the mock decoder context allocation counter. */
unsigned int direct_test_decoder_contexts(void);
/** @brief Return immutable PKCS#8 (private != 0) or SPKI fixture bytes and length. */
const unsigned char *direct_test_container(int private, size_t *len);

/** @brief Compare exported private-key parameters from two provider keys. */
static int private_equal(EVP_PKEY *a, EVP_PKEY *b)
{
    OSSL_PARAM *pa = NULL, *pb = NULL;
    const OSSL_PARAM *x, *y;
    int ok = 0;

    if (!TEST_true(EVP_PKEY_todata(a, EVP_PKEY_KEYPAIR, &pa))
        || !TEST_true(EVP_PKEY_todata(b, EVP_PKEY_KEYPAIR, &pb)))
        goto end;
    for (x = pa; x->key != NULL; x++) {
        y = OSSL_PARAM_locate_const(pb, x->key);
        if (!TEST_ptr(y)
            || !TEST_uint_eq(x->data_type, y->data_type)
            || !TEST_mem_eq(x->data, x->data_size, y->data, y->data_size))
            goto end;
    }
    ok = 1;
end:
    OSSL_PARAM_free(pa);
    OSSL_PARAM_free(pb);
    return ok;
}

/** @brief Password callback expectations for a high-level read/write test. */
struct hl_pass {
    int calls;
    int expected; /**< Expected read/write argument: 0 for reading, 1 for writing. */
    int wrong;
};
/** @brief Supply a counted test password and check the callback direction. */
static int hl_password(char *buf, int len, int rw, void *arg)
{
    struct hl_pass *p = arg;
    p->calls++;
    if (rw != p->expected || len < (int)sizeof(password) - 1)
        return -1;
    memcpy(buf, password, sizeof(password) - 1);
    if (p->wrong)
        buf[0] ^= 1;
    return sizeof(password) - 1;
}

#ifndef OPENSSL_NO_RSA
/** @brief Check typed and automatic reads from concatenated PKCS#8 DER input. */
static int concatenated_der(EVP_PKEY *key)
{
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    EVP_PKEY *got = NULL;
    unsigned char *der = NULL, *buffer = NULL;
    const unsigned char *cursor;
    int len = 0, mode, object, ok = 0;

    if (!TEST_ptr(p8 = EVP_PKEY2PKCS8(key))
        || !TEST_int_gt(len = i2d_PKCS8_PRIV_KEY_INFO(p8, &der), 0)
        || !TEST_ptr(buffer = OPENSSL_malloc(2 * (size_t)len)))
        goto end;
    memcpy(buffer, der, len);
    memcpy(buffer + len, der, len);
    for (mode = 0; mode < 3; mode++) {
        cursor = buffer;
        for (object = 0; object < 2; object++) {
            if (mode == 0) {
                if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &cursor,
                                     (2 - object) * len, EVP_PKEY_get0_type_name(key), testctx, NULL),
                        1))
                    goto end;
            } else if (mode == 1) {
                if (!TEST_ptr(got = d2i_AutoPrivateKey_ex(NULL, &cursor,
                                  (2 - object) * len, testctx, NULL)))
                    goto end;
            } else {
                if (!TEST_ptr(got = d2i_PrivateKey_ex(EVP_PKEY_RSA, NULL, &cursor,
                                  (2 - object) * len, testctx, NULL)))
                    goto end;
            }
            if (!TEST_ptr_eq(cursor, buffer + (object + 1) * len)
                || !TEST_true(private_equal(key, got)))
                goto end;
            EVP_PKEY_free(got);
            got = NULL;
        }
        /* An incomplete following object must not prevent reading the first. */
        cursor = buffer;
        if (mode == 0) {
            if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &cursor,
                                 len + 1, EVP_PKEY_get0_type_name(key), testctx, NULL),
                    1))
                goto end;
        } else if (mode == 1) {
            if (!TEST_ptr(got = d2i_AutoPrivateKey_ex(NULL, &cursor,
                              len + 1, testctx, NULL)))
                goto end;
        } else {
            if (!TEST_ptr(got = d2i_PrivateKey_ex(EVP_PKEY_RSA, NULL, &cursor,
                              len + 1, testctx, NULL)))
                goto end;
        }
        if (!TEST_ptr_eq(cursor, buffer + len)
            || !TEST_true(private_equal(key, got)))
            goto end;
        EVP_PKEY_free(got);
        got = NULL;
    }
    ok = 1;
end:
    EVP_PKEY_free(got);
    PKCS8_PRIV_KEY_INFO_free(p8);
    OPENSSL_clear_free(der, len > 0 ? (size_t)len : 0);
    OPENSSL_clear_free(buffer, len > 0 ? 2 * (size_t)len : 0);
    return ok;
}

#endif

/** @brief Check exact OID dispatch without visiting an unrelated provider. */
static int direct_dispatch(OSSL_LIB_CTX *libctx, EVP_PKEY *key)
{
    OSSL_PROVIDER *noise = NULL;
    EVP_PKEY *got = NULL;
    OSSL_ENCODER_CTX *enc = NULL;
    OSSL_DECODER_CTX *old = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    BIO *out = NULL, *in = NULL;
    char *bytes;
    const unsigned char *p;
    long len;
    int pem, kind, ok = 0;
    struct hl_pass pass;

    if (!TEST_ptr(noise = OSSL_PROVIDER_load(libctx, "keycodec-noise")))
        goto end;
    /* Positive control: the old wildcard setup does visit this provider.
     * Use an explicit property query because it advertises fips=no. */
    direct_test_reset_decoder_contexts();
    if (!TEST_ptr(old = OSSL_DECODER_CTX_new_for_pkey(&got, "PEM", NULL, NULL,
                      EVP_PKEY_KEYPAIR, libctx, "fips=no"))
        || !TEST_uint_gt(direct_test_decoder_contexts(), 0))
        goto end;
    OSSL_DECODER_CTX_free(old);
    old = NULL;

    for (pem = 0; pem < 2; pem++) {
        for (kind = 0; kind < (pem ? 2 : 3); kind++) {
            const char *structure = kind == 0 ? "SubjectPublicKeyInfo"
                : kind == 1                   ? "PrivateKeyInfo"
                                              : "EncryptedPrivateKeyInfo";

            if (!TEST_ptr(out = BIO_new(BIO_s_mem()))
                || !TEST_ptr(enc = OSSL_ENCODER_CTX_new_for_pkey(key,
                                 kind == 0 ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR,
                                 pem ? "PEM" : "DER", structure, NULL)))
                goto end;
            if (kind == 2) {
                if (!TEST_true(OSSL_ENCODER_CTX_set_cipher(enc, "AES-256-CBC", NULL))
                    || !TEST_true(OSSL_ENCODER_CTX_set_passphrase(enc, password, sizeof(password) - 1)))
                    goto end;
            }
            if (!TEST_true(OSSL_ENCODER_to_bio(enc, out)))
                goto end;
            OSSL_ENCODER_CTX_free(enc);
            enc = NULL;
            if (!TEST_long_gt(len = BIO_get_mem_data(out, &bytes), 0)
                || !TEST_ptr(in = BIO_new_mem_buf(bytes, len)))
                goto end;
            pass = (struct hl_pass) { 0, 0, 0 };
            direct_test_reset_decoder_contexts();
            if (pem)
                got = kind == 0
                    ? PEM_read_bio_PUBKEY_ex(in, NULL, hl_password, &pass, libctx, NULL)
                    : PEM_read_bio_PrivateKey_ex(in, NULL, hl_password, &pass, libctx, NULL);
            else if (kind == 2) {
                OSSL_LIB_CTX *previous = OSSL_LIB_CTX_set0_default(libctx);

                got = d2i_PKCS8PrivateKey_bio(in, NULL, hl_password, &pass);
                OSSL_LIB_CTX_set0_default(previous);
            } else {
                p = (const unsigned char *)bytes;
                got = kind == 0 ? d2i_PUBKEY_ex(NULL, &p, len, libctx, NULL)
                                : d2i_AutoPrivateKey_ex(NULL, &p, len, libctx, NULL);
                if (!TEST_ptr_eq(p, (const unsigned char *)bytes + len))
                    goto end;
            }
            if (!TEST_ptr(got)
                || !TEST_int_eq(EVP_PKEY_eq(key, got), 1)
                || (kind != 0 && !TEST_true(private_equal(key, got)))
                || !TEST_ptr_eq(EVP_PKEY_get0_provider(got), EVP_PKEY_get0_provider(key))
                || !TEST_int_eq(pass.calls, kind == 2 ? 1 : 0)
                || !TEST_uint_eq(direct_test_decoder_contexts(), 0))
                goto end;
            EVP_PKEY_free(got);
            got = NULL;
            BIO_free(in);
            in = NULL;
            BIO_free(out);
            out = NULL;
        }
    }
    if (!TEST_ptr(p8 = EVP_PKEY2PKCS8(key)))
        goto end;
    direct_test_reset_decoder_contexts();
    if (!TEST_ptr(got = EVP_PKCS82PKEY_ex(p8, libctx, NULL))
        || !TEST_true(private_equal(key, got))
        || !TEST_uint_eq(direct_test_decoder_contexts(), 0))
        goto end;
    ok = 1;
end:
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(got);
    OSSL_ENCODER_CTX_free(enc);
    OSSL_DECODER_CTX_free(old);
    BIO_free(in);
    BIO_free(out);
    OSSL_PROVIDER_unload(noise);
    return ok;
}

/**
 * @brief Check standard envelopes containing an unregistered custom algorithm OID.
 *
 * Matching aliases decode once; a mismatched key type must leave the key and
 * input cursor unchanged without allocating a decoder context.
 */
static int direct_custom_oid(void)
{
    OSSL_LIB_CTX *libctx = NULL, *previous = NULL;
    OSSL_PROVIDER *def = NULL, *prov = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    X509_PUBKEY *spki = NULL;
    X509_SIG *encrypted = NULL;
    EVP_PKEY *got = NULL;
    BIO *out = NULL, *in = NULL;
    const unsigned char *der, *p;
    unsigned char *allocated = NULL;
    size_t derlen;
    char *bytes;
    long len;
    static const char *keytypes[] = {
        "KEYCODEC-TEST", "1.3.6.1.4.1.55555.15199"
    };
    int pem, kind, type, n = 0, ok = 0;
    struct hl_pass pass;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(def = OSSL_PROVIDER_load(libctx, "default"))
        || !TEST_true(OSSL_PROVIDER_add_builtin(libctx, "keycodec-test", direct_test_provider_init))
        || !TEST_ptr(prov = OSSL_PROVIDER_load(libctx, "keycodec-test")))
        goto end;
    previous = OSSL_LIB_CTX_set0_default(libctx);
    for (pem = 0; pem < 2; pem++) {
        for (kind = 0; kind < (pem ? 2 : 3); kind++) {
            const char *label = kind == 0 ? PEM_STRING_PUBLIC
                : kind == 1               ? PEM_STRING_PKCS8INF
                                          : PEM_STRING_PKCS8;

            der = direct_test_container(kind != 0, &derlen);
            if (kind == 2) {
                p = der;
                if (!TEST_ptr(p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, derlen))
                    || !TEST_ptr(encrypted = PKCS8_encrypt_ex(-1, EVP_aes_256_cbc(),
                                     (const char *)password, sizeof(password) - 1,
                                     NULL, 0, 1, p8, libctx, NULL))
                    || !TEST_int_gt(n = i2d_X509_SIG(encrypted, &allocated), 0))
                    goto end;
                der = allocated;
                derlen = n;
            }
            if (!TEST_ptr(out = BIO_new(BIO_s_mem())))
                goto end;
            if (pem) {
                if (!TEST_int_gt(PEM_write_bio(out, label, "", der, derlen), 0))
                    goto end;
            } else if (!TEST_int_eq(BIO_write(out, der, derlen), (int)derlen)) {
                goto end;
            }
            if (!TEST_long_gt(len = BIO_get_mem_data(out, &bytes), 0)
                || !TEST_ptr(in = BIO_new_mem_buf(bytes, len)))
                goto end;
            pass = (struct hl_pass) { 0, 0, 0 };
            direct_test_reset_decoder_contexts();
            if (pem)
                got = kind == 0
                    ? PEM_read_bio_PUBKEY_ex(in, NULL, hl_password, &pass, libctx, NULL)
                    : PEM_read_bio_PrivateKey_ex(in, NULL, hl_password, &pass, libctx, NULL);
            else if (kind == 2)
                got = d2i_PKCS8PrivateKey_bio(in, NULL, hl_password, &pass);
            else {
                p = (const unsigned char *)bytes;
                got = kind == 0 ? d2i_PUBKEY_ex(NULL, &p, len, libctx, NULL)
                                : d2i_AutoPrivateKey_ex(NULL, &p, len, libctx, NULL);
                if (!TEST_ptr_eq(p, (const unsigned char *)bytes + len))
                    goto end;
            }
            if (!TEST_ptr(got)
                || !TEST_true(EVP_PKEY_is_a(got, "KEYCODEC-TEST"))
                || !TEST_ptr_eq(EVP_PKEY_get0_provider(got), prov)
                || !TEST_uint_eq(direct_test_decoder_contexts(), 1)
                || !TEST_int_eq(pass.calls, kind == 2 ? 1 : 0))
                goto end;
            EVP_PKEY_free(got);
            got = NULL;
            OPENSSL_clear_free(allocated, n);
            allocated = NULL;
            n = 0;
            X509_SIG_free(encrypted);
            encrypted = NULL;
            PKCS8_PRIV_KEY_INFO_free(p8);
            p8 = NULL;
            BIO_free(in);
            in = NULL;
            BIO_free(out);
            out = NULL;
        }
    }
    /* Matching provider aliases decode once; a mismatch never sets up a decoder. */
    der = direct_test_container(1, &derlen);
    for (type = 0; type < (int)OSSL_NELEM(keytypes); type++) {
        EVP_PKEY *previous_key;

        p = der;
        direct_test_reset_decoder_contexts();
        if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &p, derlen,
                             keytypes[type], libctx, NULL),
                1)
            || !TEST_ptr_eq(p, der + derlen)
            || !TEST_true(EVP_PKEY_is_a(got, keytypes[type]))
            || !TEST_uint_eq(direct_test_decoder_contexts(), 1))
            goto end;
        previous_key = got;
        p = der;
        direct_test_reset_decoder_contexts();
        if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &p, derlen,
                             "RSA", libctx, NULL),
                OSSL_DECODER_DIRECT_FALLBACK)
            || !TEST_ptr_eq(got, previous_key)
            || !TEST_ptr_eq(p, der)
            || !TEST_uint_eq(direct_test_decoder_contexts(), 0))
            goto end;
        EVP_PKEY_free(got);
        got = NULL;
    }
    p = der;
    if (!TEST_ptr(p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, derlen)))
        goto end;
    direct_test_reset_decoder_contexts();
    if (!TEST_ptr(got = EVP_PKCS82PKEY_ex(p8, libctx, NULL))
        || !TEST_ptr_eq(EVP_PKEY_get0_provider(got), prov)
        || !TEST_uint_eq(direct_test_decoder_contexts(), 1))
        goto end;
    EVP_PKEY_free(got);
    got = NULL;
    der = direct_test_container(0, &derlen);
    p = der;
    direct_test_reset_decoder_contexts();
    if (!TEST_ptr(spki = d2i_X509_PUBKEY(NULL, &p, derlen))
        || !TEST_ptr(got = X509_PUBKEY_get(spki))
        || !TEST_ptr_eq(EVP_PKEY_get0_provider(got), prov)
        || !TEST_uint_eq(direct_test_decoder_contexts(), 1))
        goto end;
    ok = 1;
end:
    X509_PUBKEY_free(spki);
    if (libctx != NULL)
        OSSL_LIB_CTX_set0_default(previous);
    OPENSSL_clear_free(allocated, n);
    X509_SIG_free(encrypted);
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(got);
    BIO_free(in);
    BIO_free(out);
    OSSL_PROVIDER_unload(prov);
    OSSL_PROVIDER_unload(def);
    OSSL_LIB_CTX_free(libctx);
    return ok;
}

/** @brief Check compatibility decoding of a custom PEM label and DER representation. */
static int custom_nonstandard(void)
{
    static const char pem[] = "-----BEGIN KEYCODEC TEST KEY-----\n"
                              "MAMEASo=\n-----END KEYCODEC TEST KEY-----\n";
    static const unsigned char der[] = { V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED, 3, V_ASN1_OCTET_STRING, 1, 0x2a };
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    BIO *in = NULL;
    EVP_PKEY *got = NULL;
    const unsigned char *p = der;
    int ok = 0;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "keycodec-test", direct_test_provider_init))
        || !TEST_ptr(prov = OSSL_PROVIDER_load(ctx, "keycodec-test"))
        || !TEST_ptr(in = BIO_new_mem_buf(pem, sizeof(pem) - 1))
        || !TEST_ptr(got = PEM_read_bio_PrivateKey_ex(in, NULL, NULL, NULL, ctx, NULL))
        || !TEST_true(EVP_PKEY_is_a(got, "KEYCODEC-TEST")))
        goto end;
    EVP_PKEY_free(got);
    got = NULL;
    if (!TEST_ptr(got = d2i_AutoPrivateKey_ex(NULL, &p, sizeof(der), ctx, NULL))
        || !TEST_ptr_eq(p, der + sizeof(der))
        || !TEST_true(EVP_PKEY_is_a(got, "KEYCODEC-TEST")))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(got);
    BIO_free(in);
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(ctx);
    return ok;
}

#ifndef OPENSSL_NO_RSA
/** @brief Check encrypted PKCS#8 PEM fallback, ownership and password counts. */
static int encrypted_pem_fallback(EVP_PKEY *key)
{
    BIO *out = NULL, *in = NULL;
    EVP_PKEY *got = NULL;
    struct hl_pass pass = { 0, 0, 0 };
    char *bytes;
    long len;
    int ok = 0;

    if (!TEST_ptr(out = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PrivateKey_ex(out, key, EVP_aes_256_cbc(),
            password, sizeof(password) - 1, NULL, NULL, testctx, NULL))
        || !TEST_long_gt(len = BIO_get_mem_data(out, &bytes), 0)
        || !TEST_ptr(in = BIO_new_mem_buf(bytes, len))
        || !TEST_true(EVP_PKEY_up_ref(key)))
        goto end;
    got = key;
    if (!TEST_int_eq(ossl_decoder_try_read_pem_direct(in, EVP_PKEY_KEYPAIR,
                         testctx, NULL, &got),
            OSSL_DECODER_DIRECT_FALLBACK)
        || !TEST_ptr_eq(got, key)
        || !TEST_ptr(PEM_read_bio_PrivateKey_ex(out, &got,
            hl_password, &pass, testctx, NULL))
        || !TEST_true(private_equal(key, got))
        || !TEST_int_eq(pass.calls, 1))
        goto end;
    EVP_PKEY_free(got);
    got = NULL;
    BIO_free(in);
    in = NULL;
    if (!TEST_ptr(in = BIO_new_mem_buf(bytes, len))
        || !TEST_true(EVP_PKEY_up_ref(key)))
        goto end;
    got = key;
    pass = (struct hl_pass) { 0, 0, 1 };
    if (!TEST_ptr_null(PEM_read_bio_PrivateKey_ex(in, &got,
            hl_password, &pass, testctx, NULL))
        || !TEST_ptr_eq(got, key)
        || !TEST_int_eq(pass.calls, 1))
        goto end;
    ERR_clear_error();
    ok = 1;
end:
    EVP_PKEY_free(got);
    BIO_free(in);
    BIO_free(out);
    return ok;
}

/** @brief Check PEM selection, including skipped plaintext and encrypted private keys. */
static int mixed_pem(EVP_PKEY *key)
{
    BIO *bio = NULL;
    EVP_PKEY *got = NULL;
    int ok = 0;
    struct hl_pass pass = { 0, 1, 0 };

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PUBKEY(bio, key))
        || !TEST_true(PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL))
        || !TEST_ptr(got = PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, NULL, testctx, NULL))
        || !TEST_true(private_equal(key, got)))
        goto end;
    EVP_PKEY_free(got);
    got = NULL;
    BIO_free(bio);
    bio = NULL;
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL))
        || !TEST_true(PEM_write_bio_PrivateKey_ex(bio, key, EVP_aes_256_cbc(),
            NULL, 0, hl_password, &pass, testctx, NULL))
        || !TEST_int_eq(pass.calls, 1)
        || !TEST_true(PEM_write_bio_PUBKEY(bio, key)))
        goto end;
    pass = (struct hl_pass) { 0, 0, 0 };
    if (!TEST_ptr(got = PEM_read_bio_PUBKEY_ex(bio, NULL, hl_password, &pass, testctx, NULL))
        || !TEST_int_eq(EVP_PKEY_eq(key, got), 1)
        || !TEST_int_eq(pass.calls, 0))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(got);
    BIO_free(bio);
    return ok;
}

/** @brief Check traditional RSA PEM replay and password count after fallback. */
static int traditional_pem(EVP_PKEY *key, int encrypted)
{
    BIO *out = NULL, *probe = NULL, *in = NULL, *producer = NULL;
    EVP_PKEY *got = NULL;
    struct hl_pass pass = { 0, 0, 0 };
    char *bytes;
    long len;
    int ok = 0;

    if (!TEST_ptr(out = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PrivateKey_traditional(out, key,
            encrypted ? EVP_aes_256_cbc() : NULL,
            password, sizeof(password) - 1, NULL, NULL))
        || !TEST_long_gt(len = BIO_get_mem_data(out, &bytes), 0)
        || !TEST_ptr(probe = BIO_new_mem_buf(bytes, (int)len))
        || !TEST_int_eq(ossl_decoder_try_read_pem_direct(probe, EVP_PKEY_KEYPAIR,
                            testctx, NULL, &got),
            OSSL_DECODER_DIRECT_FALLBACK)
        || !TEST_ptr_null(got)
        || !TEST_int_eq(pass.calls, 0)
        || !TEST_int_gt(BIO_new_bio_pair(&in, 0, &producer, 0), 0)
        || !TEST_int_eq(BIO_write(producer, bytes, (int)len), len))
        goto end;
    BIO_free(probe);
    if (!TEST_ptr(probe = BIO_new(BIO_f_readbuffer())))
        goto end;
    /* BIO pairs do not provide seek/tell; the read buffer supplies replay
     * after the direct route declines the traditional PEM record. */
    in = BIO_push(probe, in);
    probe = NULL;
    if (!TEST_ptr(got = PEM_read_bio_PrivateKey_ex(in, NULL, hl_password, &pass, testctx, NULL))
        || !TEST_true(private_equal(key, got))
        || !TEST_int_eq(pass.calls, encrypted))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(got);
    BIO_free(probe);
    BIO_free_all(in);
    BIO_free(producer);
    BIO_free(out);
    return ok;
}

/** @brief Check compatibility fallback for an indefinite-length PKCS#8 PEM envelope. */
static int ber_pem(EVP_PKEY *key)
{
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    BIO *bio = NULL;
    EVP_PKEY *got = NULL;
    unsigned char *der = NULL, *ber = NULL;
    const unsigned char *p;
    long bodylen = 0;
    int len = 0, tag, cls, flags, ok = 0;

    if (!TEST_ptr(p8 = EVP_PKEY2PKCS8(key))
        || !TEST_int_gt(len = i2d_PKCS8_PRIV_KEY_INFO(p8, &der), 0))
        goto end;
    p = der;
    flags = ASN1_get_object(&p, &bodylen, &tag, &cls, len);
    if (!TEST_int_eq(flags, V_ASN1_CONSTRUCTED)
        || !TEST_long_gt(bodylen, 0)
        || !TEST_long_lt(bodylen, len)
        || !TEST_ptr(ber = OPENSSL_malloc(bodylen + 4)))
        goto end;
    ber[0] = V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED;
    ber[1] = TEST_ASN1_LONG_FORM;
    memcpy(ber + 2, p, bodylen);
    ber[bodylen + 2] = ber[bodylen + 3] = 0;
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_int_gt(PEM_write_bio(bio, PEM_STRING_PKCS8INF, "", ber, bodylen + 4), 0)
        || !TEST_ptr(got = PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, NULL, testctx, NULL))
        || !TEST_true(private_equal(key, got)))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(got);
    PKCS8_PRIV_KEY_INFO_free(p8);
    BIO_free(bio);
    OPENSSL_clear_free(der, len > 0 ? (size_t)len : 0);
    OPENSSL_clear_free(ber, len > 0 ? (size_t)bodylen + 4 : 0);
    return ok;
}

/** @brief Check truncated DER and type mismatches preserve the fast-route outputs. */
static int malformed_der(EVP_PKEY *key)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    EVP_PKEY *got = NULL;
    int len = 0, i, ok = 0;
    unsigned long previous_error;
    BIO *bio = NULL;

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(i2d_PKCS8PrivateKey_bio(bio, key, NULL, NULL, 0, NULL, NULL)))
        goto end;
    len = BIO_get_mem_data(bio, &der);
    if (!TEST_int_gt(len, 0))
        goto end;
    ERR_clear_error();
    ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
    previous_error = ERR_peek_last_error();
    p = der;
    if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &p, 1, NULL, testctx, NULL), OSSL_DECODER_DIRECT_FALLBACK)
        || !TEST_ptr_null(got)
        || !TEST_ptr_eq(p, der)
        || !TEST_ulong_eq(ERR_get_error(), previous_error)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;
    for (i = 0; i < len; i++) {
        p = der;
        if (!TEST_int_ne(ossl_decoder_try_read_pkcs8_der_direct(&got, &p, i, NULL, testctx, NULL), 1)
            || !TEST_ptr_null(got)
            || !TEST_ptr_eq(p, der))
            goto end;
        ERR_clear_error();
    }
    /* A type mismatch must leave both destination and input alone. */
    if (!TEST_true(EVP_PKEY_up_ref(key)))
        goto end;
    got = key;
    p = der;
    ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
    previous_error = ERR_peek_last_error();
    if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &p, len, "EC", testctx, NULL), OSSL_DECODER_DIRECT_FALLBACK)
        || !TEST_ptr_eq(got, key)
        || !TEST_ptr_eq(p, der)
        || !TEST_ulong_eq(ERR_get_error(), previous_error)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(got);
    BIO_free(bio);
    return ok;
}

/** @brief Check that longer nonminimal length encodings retain compatibility. */
static int noncanonical_der(EVP_PKEY *key)
{
    BIO *out = NULL, *pem = NULL;
    EVP_PKEY *got = NULL;
    unsigned char *der, *noncanonical = NULL;
    const unsigned char *p;
    long len;
    int ok = 0;

    if (!TEST_ptr(out = BIO_new(BIO_s_mem()))
        || !TEST_true(i2d_PKCS8PrivateKey_bio(out, key, NULL, NULL, 0, NULL, NULL))
        || !TEST_long_gt(len = BIO_get_mem_data(out, &der), 2)
        || !TEST_ptr(noncanonical = OPENSSL_malloc(len + 1)))
        goto end;
    noncanonical[0] = V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED;
    if ((der[1] & TEST_ASN1_LONG_FORM) != 0) {
        noncanonical[1] = der[1] + 1;
        noncanonical[2] = 0;
    } else {
        noncanonical[1] = TEST_ASN1_LONG_FORM | 1;
        noncanonical[2] = der[1];
    }
    memcpy(noncanonical + 3, der + 2, len - 2);
    p = noncanonical;
    if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &p, len + 1, NULL, testctx, NULL), OSSL_DECODER_DIRECT_FALLBACK)
        || !TEST_ptr_null(got)
        || !TEST_ptr_eq(p, noncanonical)
        || !TEST_ptr(got = d2i_AutoPrivateKey_ex(NULL, &p, len + 1, testctx, NULL))
        || !TEST_ptr_eq(p, noncanonical + len + 1)
        || !TEST_true(private_equal(key, got)))
        goto end;
    EVP_PKEY_free(got);
    got = NULL;
    if (!TEST_ptr(pem = BIO_new(BIO_s_mem()))
        || !TEST_int_gt(PEM_write_bio(pem, PEM_STRING_PKCS8INF, "", noncanonical, len + 1), 0)
        || !TEST_ptr(got = PEM_read_bio_PrivateKey_ex(pem, NULL, NULL, NULL, testctx, NULL))
        || !TEST_true(private_equal(key, got)))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(got);
    OPENSSL_clear_free(noncanonical, noncanonical != NULL ? (size_t)len + 1 : 0);
    BIO_free(pem);
    BIO_free(out);
    return ok;
}

/** @brief Check fallback for a valid PKCS#8 container larger than the PACKET limit. */
static int large_pkcs8(EVP_PKEY *key)
{
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    EVP_PKEY *got = NULL;
    unsigned char *attribute = NULL, *der = NULL;
    const unsigned char *p;
    BIO *pem = NULL;
    struct hl_pass pass = { 0, 0, 0 };
    int len = 0, ok = 0;

    if (!TEST_ptr(p8 = EVP_PKEY2PKCS8(key))
        || !TEST_ptr(attribute = OPENSSL_zalloc(TEST_LARGE_ATTRIBUTE_SIZE))
        || !TEST_true(PKCS8_pkey_add1_attr_by_NID(p8, NID_localKeyID, V_ASN1_OCTET_STRING,
            attribute, TEST_LARGE_ATTRIBUTE_SIZE))
        || !TEST_int_gt(len = i2d_PKCS8_PRIV_KEY_INFO(p8, &der), UINT16_MAX))
        goto end;
    p = der;
    if (!TEST_int_eq(ossl_decoder_try_read_pkcs8_der_direct(&got, &p, len, NULL, testctx, NULL), OSSL_DECODER_DIRECT_FALLBACK)
        || !TEST_ptr_null(got)
        || !TEST_ptr_eq(p, der)
        || !TEST_ptr(got = d2i_AutoPrivateKey_ex(NULL, &p, len, testctx, NULL))
        || !TEST_ptr_eq(p, der + len)
        || !TEST_true(private_equal(key, got)))
        goto end;
    EVP_PKEY_free(got);
    got = NULL;
    if (!TEST_ptr(pem = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PKCS8_PRIV_KEY_INFO(pem, p8))
        || !TEST_int_eq(ossl_decoder_try_read_pem_direct(pem, EVP_PKEY_KEYPAIR,
                            testctx, NULL, &got),
            OSSL_DECODER_DIRECT_FALLBACK)
        || !TEST_ptr_null(got)
        || !TEST_int_eq(pass.calls, 0)
        || !TEST_int_gt(BIO_reset(pem), 0)
        || !TEST_true(PEM_write_bio_PKCS8_PRIV_KEY_INFO(pem, p8))
        || !TEST_ptr(got = PEM_read_bio_PrivateKey_ex(pem, NULL, hl_password, &pass, testctx, NULL))
        || !TEST_true(private_equal(key, got))
        || !TEST_int_eq(pass.calls, 0))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(got);
    PKCS8_PRIV_KEY_INFO_free(p8);
    BIO_free(pem);
    OPENSSL_clear_free(attribute, TEST_LARGE_ATTRIBUTE_SIZE);
    OPENSSL_clear_free(der, len > 0 ? (size_t)len : 0);
    return ok;
}
#endif

static const char *types[] = {
#ifndef OPENSSL_NO_RSA
    "RSA", "RSA-PSS",
#endif
#ifndef OPENSSL_NO_EC
    "EC",
#endif
#ifndef OPENSSL_NO_ML_KEM
    "ML-KEM-768",
#endif
#ifndef OPENSSL_NO_ECX
    "ED25519",
#endif
    NULL
};

/** @brief Run routing and compatibility checks for one enabled key algorithm. */
static int test_algorithm(int index)
{
    const char *type = types[index];
    EVP_PKEY_CTX *gen = NULL;
    EVP_PKEY *key = NULL;
    int ok = 0;

    if (fips && strcmp(type, "ED25519") == 0)
        return TEST_skip("Ed25519 is outside this FIPS test policy");
    if (!TEST_ptr(gen = EVP_PKEY_CTX_new_from_name(testctx, type, NULL))
        || !TEST_int_gt(EVP_PKEY_keygen_init(gen), 0))
        goto end;
#ifndef OPENSSL_NO_RSA
    if (strcmp(type, "RSA-PSS") == 0) {
        if (!TEST_int_gt(EVP_PKEY_CTX_set_rsa_keygen_bits(gen, 2048), 0)
            || !TEST_int_gt(EVP_PKEY_CTX_set_rsa_pss_keygen_md(gen, EVP_sha256()), 0)
            || !TEST_int_gt(EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(gen, EVP_sha256()), 0)
            || !TEST_int_gt(EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(gen, 32), 0))
            goto end;
    }
#endif
    if (strcmp(type, "EC") == 0
        && !TEST_int_gt(EVP_PKEY_CTX_set_group_name(gen, "prime256v1"), 0))
        goto end;
    if (!TEST_int_gt(EVP_PKEY_generate(gen, &key), 0)
        || !TEST_true(direct_dispatch(testctx, key)))
        goto end;
#ifndef OPENSSL_NO_RSA
    if (strcmp(type, "RSA") == 0) {
        if (!TEST_true(encrypted_pem_fallback(key))
            || !TEST_true(concatenated_der(key))
            || !TEST_true(mixed_pem(key))
            || !TEST_true(traditional_pem(key, 0)))
            goto end;
        if (!fips && !TEST_true(traditional_pem(key, 1)))
            goto end;
        if (!TEST_true(malformed_der(key))
            || !TEST_true(noncanonical_der(key))
            || !TEST_true(large_pkcs8(key))
            || !TEST_true(ber_pem(key)))
            goto end;
    }
#endif
    if (fips && !TEST_false(OSSL_PROVIDER_available(testctx, "default")))
        goto end;
    ok = 1;
end:
    EVP_PKEY_CTX_free(gen);
    EVP_PKEY_free(key);
    return ok;
}

/** @brief Initialise provider contexts and register the routing regression tests. */
int setup_tests(void)
{
    const char *config = test_get_argument(0);

    if (!TEST_ptr(testctx = OSSL_LIB_CTX_new()))
        return 0;
    if (config != NULL) {
        fips = 1;
        if (!TEST_true(OSSL_LIB_CTX_load_config(testctx, config))
            || !TEST_true(EVP_set_default_properties(testctx, "fips=yes")))
            return 0;
    } else if (!TEST_ptr(testprov = OSSL_PROVIDER_load(testctx, "default"))) {
        return 0;
    }
    if (!TEST_true(OSSL_PROVIDER_add_builtin(testctx, "keycodec-noise", direct_test_provider_init)))
        return 0;
    ADD_ALL_TESTS(test_algorithm, OSSL_NELEM(types) - 1);
    ADD_TEST(direct_custom_oid);
    ADD_TEST(custom_nonstandard);
    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(testprov);
    OSSL_LIB_CTX_free(testctx);
}
