/*
 * Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/pkcs12.h>
#include <openssl/trace.h>

#include "testutil.h"

static int test_trace_categories(void)
{
    int cat_num;

    for (cat_num = -1; cat_num <= OSSL_TRACE_CATEGORY_NUM + 1; ++cat_num) {
        const char *cat_name = OSSL_trace_get_category_name(cat_num);
        const char *expected_cat_name = NULL;
        int ret_cat_num;

#define SET_EXPECTED_CAT_NAME(name) \
    expected_cat_name = #name;      \
    break
        switch (cat_num) {
        case OSSL_TRACE_CATEGORY_ALL:
            SET_EXPECTED_CAT_NAME(ALL);
        case OSSL_TRACE_CATEGORY_TRACE:
            SET_EXPECTED_CAT_NAME(TRACE);
        case OSSL_TRACE_CATEGORY_INIT:
            SET_EXPECTED_CAT_NAME(INIT);
        case OSSL_TRACE_CATEGORY_TLS:
            SET_EXPECTED_CAT_NAME(TLS);
        case OSSL_TRACE_CATEGORY_TLS_CIPHER:
            SET_EXPECTED_CAT_NAME(TLS_CIPHER);
        case OSSL_TRACE_CATEGORY_CONF:
            SET_EXPECTED_CAT_NAME(CONF);
        case OSSL_TRACE_CATEGORY_PKCS5V2:
            SET_EXPECTED_CAT_NAME(PKCS5V2);
        case OSSL_TRACE_CATEGORY_PKCS12_KEYGEN:
            SET_EXPECTED_CAT_NAME(PKCS12_KEYGEN);
        case OSSL_TRACE_CATEGORY_PKCS12_DECRYPT:
            SET_EXPECTED_CAT_NAME(PKCS12_DECRYPT);
        case OSSL_TRACE_CATEGORY_X509V3_POLICY:
            SET_EXPECTED_CAT_NAME(X509V3_POLICY);
        case OSSL_TRACE_CATEGORY_BN_CTX:
            SET_EXPECTED_CAT_NAME(BN_CTX);
        case OSSL_TRACE_CATEGORY_CMP:
            SET_EXPECTED_CAT_NAME(CMP);
        case OSSL_TRACE_CATEGORY_STORE:
            SET_EXPECTED_CAT_NAME(STORE);
        case OSSL_TRACE_CATEGORY_DECODER:
            SET_EXPECTED_CAT_NAME(DECODER);
        case OSSL_TRACE_CATEGORY_ENCODER:
            SET_EXPECTED_CAT_NAME(ENCODER);
        case OSSL_TRACE_CATEGORY_REF_COUNT:
            SET_EXPECTED_CAT_NAME(REF_COUNT);
        case OSSL_TRACE_CATEGORY_HTTP:
            SET_EXPECTED_CAT_NAME(HTTP);
        case OSSL_TRACE_CATEGORY_PROVIDER:
            SET_EXPECTED_CAT_NAME(PROVIDER);
        case OSSL_TRACE_CATEGORY_QUERY:
            SET_EXPECTED_CAT_NAME(QUERY);
        default:
            if (cat_num == -1 || cat_num >= OSSL_TRACE_CATEGORY_NUM)
                expected_cat_name = NULL;
            break;
        }
#undef SET_EXPECTED_CAT_NAME

        if (!TEST_str_eq(cat_name, expected_cat_name))
            return 0;
        ret_cat_num = OSSL_trace_get_category_num(cat_name);
        if (cat_num < OSSL_TRACE_CATEGORY_NUM)
            if (!TEST_int_eq(cat_num, ret_cat_num))
                return 0;
    }

    return 1;
}

#ifndef OPENSSL_NO_TRACE

#define OSSL_START "xyz-"
#define OSSL_HELLO "Hello World\n"
/* OSSL_STR80 must have length OSSL_TRACE_STRING_MAX */
#define OSSL_STR80 "1234567890123456789012345678901234567890123456789012345678901234567890123456789\n"
#define OSSL_STR81 (OSSL_STR80 "x")
#define OSSL_CTRL "A\xfe\nB"
#define OSSL_MASKED "A \nB"
#define OSSL_BYE "Good Bye Universe\n"
#define OSSL_END "-abc"

#define trace_string(text, full, str) \
    OSSL_trace_string(trc_out, text, full, (unsigned char *)(str), strlen(str))

static int put_trace_output(void)
{
    int res = 1;

    OSSL_TRACE_BEGIN(HTTP)
    {
        res = TEST_int_eq(BIO_printf(trc_out, OSSL_HELLO), (int)strlen(OSSL_HELLO));
        res += TEST_int_eq(trace_string(0, 0, OSSL_STR80), (int)strlen(OSSL_STR80));
        res += TEST_int_eq(trace_string(0, 0, OSSL_STR81), (int)strlen(OSSL_STR80));
        res += TEST_int_eq(trace_string(1, 1, OSSL_CTRL), (int)strlen(OSSL_CTRL));
        res += TEST_int_eq(trace_string(0, 1, OSSL_MASKED), (int)strlen(OSSL_MASKED) + 1); /* newline added */
        res += TEST_int_eq(BIO_printf(trc_out, OSSL_BYE), (int)strlen(OSSL_BYE));
        res = res == 6;
        /* not using '&&' but '+' to catch potentially multiple test failures */
    }
    OSSL_TRACE_END(HTTP);
    return res;
}

static int test_trace_channel(void)
{
    static const char expected[] = OSSL_START "\n" OSSL_HELLO OSSL_STR80 "[len 81 limited to 80]: " OSSL_STR80
        OSSL_CTRL OSSL_MASKED "\n" OSSL_BYE OSSL_END "\n";
    static const size_t expected_len = sizeof(expected) - 1;
    BIO *bio = NULL;
    char *p_buf = NULL;
    long len = 0;
    int ret = 0;

    bio = BIO_new(BIO_s_mem());
    if (!TEST_ptr(bio))
        goto end;

    if (!TEST_int_eq(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_HTTP, bio), 1)) {
        BIO_free(bio);
        goto end;
    }

    if (!TEST_true(OSSL_trace_enabled(OSSL_TRACE_CATEGORY_HTTP)))
        goto end;

    if (!TEST_int_eq(OSSL_trace_set_prefix(OSSL_TRACE_CATEGORY_HTTP,
                         OSSL_START),
            1))
        goto end;
    if (!TEST_int_eq(OSSL_trace_set_suffix(OSSL_TRACE_CATEGORY_HTTP,
                         OSSL_END),
            1))
        goto end;

    ret = put_trace_output();
    len = BIO_get_mem_data(bio, &p_buf);
    if (!TEST_size_t_eq(len, expected_len) || !TEST_strn_eq(p_buf, expected, len))
        ret = 0;
    ret = TEST_int_eq(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_HTTP, NULL), 1)
        && ret;

end:
    return ret;
}

static int trace_cb_failure;
static int trace_cb_called;

static size_t trace_cb(const char *buffer, size_t count,
    int category, int cmd, void *data)
{
    trace_cb_called = 1;
    if (!TEST_true(category == OSSL_TRACE_CATEGORY_TRACE))
        trace_cb_failure = 1;
    return count;
}

static int test_trace_callback(void)
{
    int ret = 0;

    if (!TEST_true(OSSL_trace_set_callback(OSSL_TRACE_CATEGORY_TRACE, trace_cb,
            NULL)))
        goto end;

    put_trace_output();

    if (!TEST_false(trace_cb_failure) || !TEST_true(trace_cb_called))
        goto end;

    ret = 1;
end:
    return ret;
}

/**
 * @brief Copy nonempty memory-BIO trace output into a NUL-terminated string.
 * @param bio The memory BIO receiving trace output.
 * @returns An allocated string, or NULL on error or empty trace output.
 */
static char *get_trace_output(BIO *bio)
{
    char *buf = NULL;
    long len = BIO_get_mem_data(bio, &buf);

    if (!TEST_long_gt(len, 0))
        return NULL;
    return OPENSSL_strndup(buf, (size_t)len);
}

/** @brief Check that PBKDF2 tracing excludes passwords and derived keys. */
static int test_pkcs5_trace(void)
{
    static const char password[] = "password";
    static const unsigned char salt[] = "salt";
    /* SHA-256, iteration 1, from evppbe_pbkdf2.txt. */
    static const unsigned char expected[] = {
        0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c,
        0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
        0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48,
        0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b
    };
    unsigned char key[sizeof(expected)];
    BIO *bio = NULL;
    char *trace = NULL, *password_hex = NULL, *key_hex = NULL;
    int attached = 0, ret = 0;

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_PKCS5V2, bio)))
        goto end;
    attached = 1;
    if (!TEST_true(PKCS5_PBKDF2_HMAC(password, sizeof(password) - 1,
            salt, sizeof(salt) - 1, 1, EVP_sha256(), sizeof(key), key))
        || !TEST_mem_eq(key, sizeof(key), expected, sizeof(expected))
        || !TEST_ptr(trace = get_trace_output(bio))
        || !TEST_ptr(password_hex = OPENSSL_buf2hexstr(
                         (const unsigned char *)password, sizeof(password) - 1))
        || !TEST_ptr(key_hex = OPENSSL_buf2hexstr(expected, sizeof(expected))))
        goto end;
    ret = TEST_ptr_null(strstr(trace, password));
    ret &= TEST_ptr_null(strstr(trace, password_hex));
    ret &= TEST_ptr_null(strstr(trace, key_hex));
end:
    if (attached)
        ret = TEST_true(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_PKCS5V2, NULL))
            && ret;
    else
        BIO_free(bio);
    OPENSSL_free(trace);
    OPENSSL_free(password_hex);
    OPENSSL_free(key_hex);
    return ret;
}

/** @brief Check that PKCS#12 key-generation traces exclude secrets. */
static int test_pkcs12_keygen_trace(void)
{
    static const char password[] = "smeg";
    /* SHA-1, ID 1, iteration 1, from evppbe_pkcs12.txt. */
    static const unsigned char unipass[] = {
        0x00, 0x73, 0x00, 0x6d, 0x00, 0x65, 0x00, 0x67, 0x00, 0x00
    };
    static const unsigned char expected[] = {
        0x8a, 0xaa, 0xe6, 0x29, 0x7b, 0x6c, 0xb0, 0x46,
        0x42, 0xab, 0x5b, 0x07, 0x78, 0x51, 0x28, 0x4e,
        0xb7, 0x12, 0x8f, 0x1a, 0x2a, 0x7f, 0xbc, 0xa3
    };
    unsigned char salt[] = { 0x0a, 0x58, 0xcf, 0x64, 0x53, 0x0d, 0x82, 0x3f };
    unsigned char key[sizeof(expected)];
    BIO *bio = NULL;
    char *trace = NULL, *password_hex = NULL, *key_hex = NULL;
    int attached = 0, ret = 0;

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_PKCS12_KEYGEN, bio)))
        goto end;
    attached = 1;
    if (!TEST_true(PKCS12_key_gen_utf8_ex(password, sizeof(password) - 1,
            salt, sizeof(salt), PKCS12_KEY_ID, 1, sizeof(key), key,
            EVP_sha1(), NULL, NULL))
        || !TEST_mem_eq(key, sizeof(key), expected, sizeof(expected))
        || !TEST_ptr(trace = get_trace_output(bio))
        || !TEST_ptr(password_hex = OPENSSL_buf2hexstr(unipass, sizeof(unipass)))
        || !TEST_ptr(key_hex = OPENSSL_buf2hexstr(expected, sizeof(expected))))
        goto end;
    ret = TEST_ptr_null(strstr(trace, password));
    ret &= TEST_ptr_null(strstr(trace, password_hex));
    ret &= TEST_ptr_null(strstr(trace, key_hex));
end:
    if (attached)
        ret = TEST_true(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_PKCS12_KEYGEN, NULL))
            && ret;
    else
        BIO_free(bio);
    OPENSSL_free(trace);
    OPENSSL_free(password_hex);
    OPENSSL_free(key_hex);
    return ret;
}

/** @brief Check that PKCS#12 decryption traces exclude decrypted content. */
static int test_pkcs12_decrypt_trace(void)
{
    static const char password[] = "trace-test-password";
    /* The sentinel and its DER header fit within one BIO_dump() row. */
    static const unsigned char plaintext[] = "Tr4ceSecret!";
    unsigned char salt[] = "trace-test-salt";
    unsigned char iv[16] = { 0 };
    ASN1_OCTET_STRING *input = NULL, *encrypted = NULL, *decrypted = NULL;
    X509_ALGOR *algor = NULL;
    BIO *bio = NULL;
    char *trace = NULL, *plaintext_hex = NULL;
    int attached = 0, ret = 0;

    if (!TEST_ptr(input = ASN1_OCTET_STRING_new())
        || !TEST_true(ASN1_OCTET_STRING_set(input, plaintext, sizeof(plaintext) - 1))
        || !TEST_ptr(algor = PKCS5_pbe2_set_iv(EVP_aes_256_cbc(), 1,
                         salt, sizeof(salt) - 1, iv, NID_hmacWithSHA256))
        || !TEST_ptr(encrypted = PKCS12_item_i2d_encrypt(algor,
                         ASN1_ITEM_rptr(ASN1_OCTET_STRING), password,
                         sizeof(password) - 1, input, 1))
        || !TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_PKCS12_DECRYPT, bio)))
        goto end;
    attached = 1;
    if (!TEST_ptr(decrypted = PKCS12_item_decrypt_d2i(algor,
                      ASN1_ITEM_rptr(ASN1_OCTET_STRING), password,
                      sizeof(password) - 1, encrypted, 1))
        || !TEST_mem_eq(ASN1_STRING_get0_data(decrypted), ASN1_STRING_get_length(decrypted),
            plaintext, sizeof(plaintext) - 1)
        || !TEST_ptr(trace = get_trace_output(bio))
        || !TEST_ptr(plaintext_hex = OPENSSL_buf2hexstr(plaintext, sizeof(plaintext) - 1)))
        goto end;
    ret = TEST_ptr_null(strstr(trace, (const char *)plaintext));
    ret &= TEST_ptr_null(strstr(trace, plaintext_hex));
    ret &= TEST_ptr_null(strstr(trace, "54 72 34 63 65 53"));
end:
    if (attached)
        ret = TEST_true(OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_PKCS12_DECRYPT, NULL))
            && ret;
    else
        BIO_free(bio);
    OPENSSL_free(trace);
    OPENSSL_free(plaintext_hex);
    ASN1_OCTET_STRING_free(input);
    ASN1_OCTET_STRING_free(encrypted);
    ASN1_OCTET_STRING_free(decrypted);
    X509_ALGOR_free(algor);
    return ret;
}
#endif

OPT_TEST_DECLARE_USAGE("\n")

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    ADD_TEST(test_trace_categories);
#ifndef OPENSSL_NO_TRACE
    ADD_TEST(test_trace_channel);
    ADD_TEST(test_trace_callback);
    ADD_TEST(test_pkcs5_trace);
    ADD_TEST(test_pkcs12_keygen_trace);
    ADD_TEST(test_pkcs12_decrypt_trace);
#endif
    return 1;
}

void cleanup_tests(void)
{
}
