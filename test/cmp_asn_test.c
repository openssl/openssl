/*
 * Copyright 2007-2023 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright Nokia 2007-2019
 * Copyright Siemens AG 2015-2019
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "helpers/cmp_testlib.h"

static unsigned char rand_data[OSSL_CMP_TRANSACTIONID_LENGTH];

typedef struct test_fixture {
    const char *test_case_name;
    int expected;
    ASN1_OCTET_STRING *src_string;
    ASN1_OCTET_STRING *tgt_string;

} CMP_ASN_TEST_FIXTURE;

static CMP_ASN_TEST_FIXTURE *set_up(const char *const test_case_name)
{
    CMP_ASN_TEST_FIXTURE *fixture;

    if (!TEST_ptr(fixture = OPENSSL_zalloc(sizeof(*fixture))))
        return NULL;
    fixture->test_case_name = test_case_name;
    return fixture;
}

static void tear_down(CMP_ASN_TEST_FIXTURE *fixture)
{
    ASN1_OCTET_STRING_free(fixture->src_string);
    if (fixture->tgt_string != fixture->src_string)
        ASN1_OCTET_STRING_free(fixture->tgt_string);

    OPENSSL_free(fixture);
}

static int execute_cmp_asn1_get_int_test(CMP_ASN_TEST_FIXTURE *fixture)
{
    int res = 0;
    ASN1_INTEGER *asn1integer = ASN1_INTEGER_new();
    const int good_int = 77;
    const int64_t max_int = INT_MAX;

    if (!TEST_ptr(asn1integer))
        return res;

    if (!TEST_true(ASN1_INTEGER_set(asn1integer, good_int))) {
        ASN1_INTEGER_free(asn1integer);
        return 0;
    }
    res = TEST_int_eq(good_int, ossl_cmp_asn1_get_int(asn1integer));
    if (res == 0)
        goto err;

    res = 0;
    if (!TEST_true(ASN1_INTEGER_set_int64(asn1integer, max_int + 1)))
        goto err;
    res = TEST_int_eq(-2, ossl_cmp_asn1_get_int(asn1integer));

err:
    ASN1_INTEGER_free(asn1integer);
    return res;
}

static int test_cmp_asn1_get_int(void)
{
    SETUP_TEST_FIXTURE(CMP_ASN_TEST_FIXTURE, set_up);
    fixture->expected = 1;
    EXECUTE_TEST(execute_cmp_asn1_get_int_test, tear_down);
    return result;
}

static int execute_CMP_ASN1_OCTET_STRING_set1_test(CMP_ASN_TEST_FIXTURE *
        fixture)
{
    if (!TEST_int_eq(fixture->expected,
            ossl_cmp_asn1_octet_string_set1(&fixture->tgt_string,
                fixture->src_string)))
        return 0;
    if (fixture->expected != 0)
        return TEST_int_eq(0, ASN1_OCTET_STRING_cmp(fixture->tgt_string, fixture->src_string));
    return 1;
}

static int test_ASN1_OCTET_STRING_set(void)
{
    SETUP_TEST_FIXTURE(CMP_ASN_TEST_FIXTURE, set_up);
    fixture->expected = 1;
    if (!TEST_ptr(fixture->tgt_string = ASN1_OCTET_STRING_new())
        || !TEST_ptr(fixture->src_string = ASN1_OCTET_STRING_new())
        || !TEST_true(ASN1_OCTET_STRING_set(fixture->src_string, rand_data,
            sizeof(rand_data)))) {
        tear_down(fixture);
        fixture = NULL;
    }
    EXECUTE_TEST(execute_CMP_ASN1_OCTET_STRING_set1_test, tear_down);
    return result;
}

static int test_ASN1_OCTET_STRING_set_tgt_is_src(void)
{
    SETUP_TEST_FIXTURE(CMP_ASN_TEST_FIXTURE, set_up);
    fixture->expected = 1;
    if (!TEST_ptr(fixture->src_string = ASN1_OCTET_STRING_new())
        || !(fixture->tgt_string = fixture->src_string)
        || !TEST_true(ASN1_OCTET_STRING_set(fixture->src_string, rand_data,
            sizeof(rand_data)))) {
        tear_down(fixture);
        fixture = NULL;
    }
    EXECUTE_TEST(execute_CMP_ASN1_OCTET_STRING_set1_test, tear_down);
    return result;
}

/* InfoTypeAndValue with infoType 1.2.3.4.5 not specifically supported, UTF8String "en" */
static const unsigned char itav_generic_der[] = {
    0x30, 0x0a, 0x06, 0x04, 0x2a, 0x03, 0x04, 0x05, 0x0c, 0x02, 'e', 'n'
};

/* InfoTypeAndValue with infoType id-it-confirmWaitTime, GeneralizedTime */
static const unsigned char itav_confirmWaitTime_der[] = {
    0x30, 0x1b, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x04, 0x0e,
    0x18, 0x0f, '2', '0', '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'
};

static int test_ITAV_get0_value(void)
{
    const unsigned char *p1 = itav_generic_der, *p2 = itav_confirmWaitTime_der;
    OSSL_CMP_ITAV *itav_generic = d2i_OSSL_CMP_ITAV(NULL, &p1, sizeof(itav_generic_der));
    OSSL_CMP_ITAV *itav_confirmWaitTime = d2i_OSSL_CMP_ITAV(NULL, &p2, sizeof(itav_confirmWaitTime_der));
    ASN1_TYPE *val;
    int res = TEST_ptr(itav_generic)
        && TEST_ptr(val = OSSL_CMP_ITAV_get0_value(itav_generic))
        && TEST_int_eq(ASN1_TYPE_get(val), V_ASN1_UTF8STRING)
        && TEST_ptr(itav_confirmWaitTime)
        /* the value is held as ASN1_GENERALIZEDTIME, not as ASN1_TYPE */
        && TEST_ptr_null(OSSL_CMP_ITAV_get0_value(itav_confirmWaitTime));

    OSSL_CMP_ITAV_free(itav_generic);
    OSSL_CMP_ITAV_free(itav_confirmWaitTime);
    return res;
}

static int test_ATAV_get0_value(void)
{
    ASN1_OBJECT *type = OBJ_txt2obj("1.2.3.4.5", 1);
    ASN1_TYPE *val = ASN1_TYPE_new();
    OSSL_CMP_ATAV *atav_generic = NULL, *atav_rsaKeyLen = NULL;
    int res = 0;

    if (!TEST_ptr(type) || !TEST_ptr(val)
        || !TEST_ptr((ASN1_TYPE_set(val, V_ASN1_NULL, NULL),
            atav_generic = OSSL_CMP_ATAV_create(type, val)))) {
        ASN1_OBJECT_free(type);
        ASN1_TYPE_free(val);
        return 0;
    }
    res = TEST_ptr_eq(OSSL_CMP_ATAV_get0_value(atav_generic), val)
        && TEST_ptr(atav_rsaKeyLen = OSSL_CMP_ATAV_new_rsaKeyLen(2048))
        /* the value is held as ASN1_INTEGER, not as ASN1_TYPE */
        && TEST_ptr_null(OSSL_CMP_ATAV_get0_value(atav_rsaKeyLen));

    OSSL_CMP_ATAV_free(atav_generic);
    OSSL_CMP_ATAV_free(atav_rsaKeyLen);
    return res;
}

void cleanup_tests(void)
{
    return;
}

int setup_tests(void)
{
    RAND_bytes(rand_data, OSSL_CMP_TRANSACTIONID_LENGTH);
    /* ASN.1 related tests */
    ADD_TEST(test_cmp_asn1_get_int);
    ADD_TEST(test_ASN1_OCTET_STRING_set);
    ADD_TEST(test_ASN1_OCTET_STRING_set_tgt_is_src);
    ADD_TEST(test_ITAV_get0_value);
    ADD_TEST(test_ATAV_get0_value);
    return 1;
}
