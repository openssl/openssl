/*
 * Copyright 2023 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/quic_lcidm.h"
#include "testutil.h"

static char ptrs[8];

static const QUIC_CONN_ID cid8_1 = { 8, { 1 } };
static const QUIC_CONN_ID cid8_2 = { 8, { 2 } };
static const QUIC_CONN_ID cid8_3 = { 8, { 3 } };
static const QUIC_CONN_ID cid8_4 = { 8, { 4 } };
static const QUIC_CONN_ID cid8_5 = { 8, { 5 } };

static int test_lcidm(void)
{
    int testresult = 0;
    QUIC_LCIDM *lcidm;
    size_t lcid_len = 10; /* != ODCID len */
    QUIC_CONN_ID lcid_1, lcid_dummy, lcid_init = { 0 };
    OSSL_QUIC_FRAME_NEW_CONN_ID ncid_frame_1, ncid_frame_2, ncid_frame_3;
    void *opaque = NULL;
    uint64_t seq_num = UINT64_MAX;
    int did_retire = 0;

    if (!TEST_ptr(lcidm = ossl_quic_lcidm_new(NULL, lcid_len, NULL, 0)))
        goto err;

    if (!TEST_size_t_eq(ossl_quic_lcidm_get_lcid_len(lcidm), lcid_len))
        goto err;

    if (!TEST_true(ossl_quic_lcidm_enrol_odcid(lcidm, ptrs + 0, &cid8_1))
        || !TEST_false(ossl_quic_lcidm_enrol_odcid(lcidm, ptrs + 0, &cid8_2))
        || !TEST_false(ossl_quic_lcidm_enrol_odcid(lcidm, ptrs + 1, &cid8_1))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 1), 0)
        || !TEST_true(ossl_quic_lcidm_enrol_odcid(lcidm, ptrs + 1, &cid8_3))
        || !TEST_false(ossl_quic_lcidm_enrol_odcid(lcidm, ptrs + 1, &cid8_4))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 0), 1)
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 1), 1)
        || !TEST_true(ossl_quic_lcidm_retire_odcid(lcidm, ptrs + 0))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 0), 0)
        || !TEST_false(ossl_quic_lcidm_enrol_odcid(lcidm, ptrs + 0, &cid8_1))
        || !TEST_false(ossl_quic_lcidm_enrol_odcid(lcidm, ptrs + 0, &cid8_5))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 0), 0)

        || !TEST_true(ossl_quic_lcidm_generate_initial(lcidm, ptrs + 2, &lcid_1))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 2), 1)
        || !TEST_false(ossl_quic_lcidm_generate_initial(lcidm, ptrs + 2, &lcid_init))
        || !TEST_true(ossl_quic_lcidm_generate(lcidm, ptrs + 2, &ncid_frame_1))
        || !TEST_true(ossl_quic_lcidm_generate(lcidm, ptrs + 2, &ncid_frame_2))
        || !TEST_true(ossl_quic_lcidm_generate(lcidm, ptrs + 2, &ncid_frame_3))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 2), 4)
        || !TEST_true(ossl_quic_lcidm_lookup(lcidm, &lcid_1, &seq_num, &opaque))
        || !TEST_ptr_eq(opaque, ptrs + 2)
        || !TEST_uint64_t_eq(seq_num, 0)
        || !TEST_true(ossl_quic_lcidm_lookup(lcidm, &ncid_frame_1.conn_id,
            &seq_num, &opaque))
        || !TEST_ptr_eq(opaque, ptrs + 2)
        || !TEST_uint64_t_eq(seq_num, 1)
        || !TEST_true(ossl_quic_lcidm_lookup(lcidm, &ncid_frame_2.conn_id,
            &seq_num, &opaque))
        || !TEST_ptr_eq(opaque, ptrs + 2)
        || !TEST_uint64_t_eq(seq_num, 2)
        || !TEST_true(ossl_quic_lcidm_lookup(lcidm, &ncid_frame_3.conn_id,
            &seq_num, &opaque))
        || !TEST_ptr_eq(opaque, ptrs + 2)
        || !TEST_uint64_t_eq(seq_num, 3)
        || !TEST_true(ossl_quic_lcidm_retire(lcidm, ptrs + 2, 2, NULL,
            &lcid_dummy, &seq_num, &did_retire))
        || !TEST_true(did_retire)
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 2), 3)
        || !TEST_true(ossl_quic_lcidm_retire(lcidm, ptrs + 2, 2, NULL,
            &lcid_dummy, &seq_num, &did_retire))
        || !TEST_true(did_retire)
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 2), 2)
        || !TEST_true(ossl_quic_lcidm_retire(lcidm, ptrs + 2, 2, NULL,
            &lcid_dummy, &seq_num, &did_retire))
        || !TEST_false(did_retire)
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 2), 2)
        || !TEST_false(ossl_quic_lcidm_lookup(lcidm, &lcid_init,
            &seq_num, &opaque))
        || !TEST_false(ossl_quic_lcidm_lookup(lcidm, &ncid_frame_1.conn_id,
            &seq_num, &opaque))
        || !TEST_true(ossl_quic_lcidm_lookup(lcidm, &ncid_frame_2.conn_id,
            &seq_num, &opaque))
        || !TEST_true(ossl_quic_lcidm_cull(lcidm, ptrs + 2))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_num_active_lcid(lcidm, ptrs + 2), 0))
        goto err;

    testresult = 1;
err:
    ossl_quic_lcidm_free(lcidm);
    return testresult;
}

static int cid_has_prefix(const QUIC_CONN_ID *cid, size_t lcid_len,
    const unsigned char *prefix, size_t prefix_len)
{
    if (!TEST_size_t_eq(cid->id_len, lcid_len))
        return 0;
#ifndef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    /* The prefix is not applied in fuzzing builds, see lcidm_generate_cid() */
    if (!TEST_mem_eq(cid->id, prefix_len, prefix, prefix_len))
        return 0;
#endif
    return 1;
}

/*
 * Check that every CID generated by an LCIDM created with a prefix begins
 * with that prefix, for each valid prefix length.
 */
static int test_lcidm_prefix(int idx)
{
    static const unsigned char prefix[] = {
        0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03
    };
    int testresult = 0;
    QUIC_LCIDM *lcidm;
    size_t lcid_len = 8;
    size_t prefix_len = (size_t)idx + 1; /* 1 .. lcid_len - 1 */
    QUIC_CONN_ID lcid_1, unused_cid;
    OSSL_QUIC_FRAME_NEW_CONN_ID ncid_frame;
    void *opaque = NULL;
    uint64_t seq_num = UINT64_MAX;
    int i;

    if (!TEST_ptr(lcidm = ossl_quic_lcidm_new(NULL, lcid_len,
                      prefix, prefix_len)))
        goto err;

    if (!TEST_true(ossl_quic_lcidm_generate_initial(lcidm, ptrs + 0, &lcid_1))
        || !cid_has_prefix(&lcid_1, lcid_len, prefix, prefix_len)
        || !TEST_true(ossl_quic_lcidm_lookup(lcidm, &lcid_1, &seq_num, &opaque))
        || !TEST_ptr_eq(opaque, ptrs + 0)
        || !TEST_uint64_t_eq(seq_num, 0))
        goto err;

    for (i = 0; i < 4; i++)
        if (!TEST_true(ossl_quic_lcidm_generate(lcidm, ptrs + 0, &ncid_frame))
            || !cid_has_prefix(&ncid_frame.conn_id, lcid_len,
                prefix, prefix_len)
            || !TEST_true(ossl_quic_lcidm_lookup(lcidm, &ncid_frame.conn_id,
                &seq_num, &opaque))
            || !TEST_ptr_eq(opaque, ptrs + 0))
            goto err;

    /* CIDs used for Retry packets come from the same generator */
    if (!TEST_true(ossl_quic_lcidm_get_unused_cid(lcidm, &unused_cid))
        || !cid_has_prefix(&unused_cid, lcid_len, prefix, prefix_len))
        goto err;

    testresult = 1;
err:
    ossl_quic_lcidm_free(lcidm);
    return testresult;
}

static int test_lcidm_prefix_limits(void)
{
    static const unsigned char prefix[QUIC_MAX_CONN_ID_LEN + 1] = { 0 };
    QUIC_LCIDM *lcidm = NULL;
    int testresult = 0;

    /* The prefix must be strictly shorter than the LCID length */
    if (!TEST_ptr_null(lcidm = ossl_quic_lcidm_new(NULL, 8, prefix, 8))
        || !TEST_ptr_null(lcidm = ossl_quic_lcidm_new(NULL, 8, prefix, 9))
        || !TEST_ptr_null(lcidm = ossl_quic_lcidm_new(NULL, QUIC_MAX_CONN_ID_LEN,
                              prefix, QUIC_MAX_CONN_ID_LEN))
        || !TEST_ptr_null(lcidm = ossl_quic_lcidm_new(NULL, QUIC_MAX_CONN_ID_LEN,
                              prefix, QUIC_MAX_CONN_ID_LEN + 1)))
        goto err;

    /* The longest permitted prefix */
    if (!TEST_ptr(lcidm = ossl_quic_lcidm_new(NULL, QUIC_MAX_CONN_ID_LEN,
                      prefix, QUIC_MAX_CONN_ID_LEN - 1)))
        goto err;
    ossl_quic_lcidm_free(lcidm);

    /* No prefix */
    if (!TEST_ptr(lcidm = ossl_quic_lcidm_new(NULL, 8, NULL, 0)))
        goto err;
    ossl_quic_lcidm_free(lcidm);

    /*
     * A zero-length LCID (client side) accepts a prefix, which is then
     * simply not used.
     */
    if (!TEST_ptr(lcidm = ossl_quic_lcidm_new(NULL, 0, prefix, 4))
        || !TEST_size_t_eq(ossl_quic_lcidm_get_lcid_len(lcidm), 0))
        goto err;

    testresult = 1;
err:
    ossl_quic_lcidm_free(lcidm);
    return testresult;
}

int setup_tests(void)
{
    ADD_TEST(test_lcidm);
    ADD_ALL_TESTS(test_lcidm_prefix, 7);
    ADD_TEST(test_lcidm_prefix_limits);
    return 1;
}
