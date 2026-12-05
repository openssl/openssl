/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include "crypto/x509_turducken.h"
#include "internal/nelem.h"
#include "testutil.h"

/*
 * Each data file holds an outer certificate followed by the alternate
 * certificates ossl_x509_turducken_next() returns for it, in order.  Each
 * case also gives the number of alternate_issuer_info entries that are not
 * usable, for which ossl_x509_turducken_next() returns no certificate.
 */
#define MAX_CERTS 8

static const char *datadir;

/* The signatureAlgorithm of every alternate certificate: ML-DSA-44. */
static const uint8_t ml_dsa_44[] = {
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x11
};

static const struct {
    const char *file;
    int init;
    size_t unusable;
} cases[] = {
    { "good.pem", 1, 0 },
    { "two.pem", 1, 1 },
    { "many.pem", 1, 3 },
    { "skip_forbidden_alternate.pem", 1, 1 },
    { "skip_forbidden_outer.pem", 1, 1 },
    { "skip_count_too_large.pem", 1, 1 },
    { "skip_trailing_bytes.pem", 1, 1 },
    { "framing_break.pem", 1, 0 },
    { "multiple_outer_extensions.pem", 1, 0 },
    { "common_zero_and_one.pem", 1, 0 },
    { "empty_issuer_extensions.pem", 1, 0 },
    { "empty_outer_extensions.pem", 1, 0 },
    { "unknown_extensions.pem", 1, 0 },
    { "forbidden_subject_key_identifier.pem", 1, 1 },
    { "forbidden_key_usage.pem", 1, 1 },
    { "forbidden_subject_alt_name.pem", 1, 1 },
    { "forbidden_subject_directory_attributes.pem", 1, 1 },
    { "forbidden_basic_constraints.pem", 1, 1 },
    { "forbidden_name_constraints.pem", 1, 1 },
    { "forbidden_ext_key_usage.pem", 1, 1 },
    { "forbidden_subject_info_access.pem", 1, 1 },
    { "forbidden_cabf_organization_identifier.pem", 1, 1 },
    { "not_turducken.pem", 0, 0 },
    { "sct_not_last.pem", 0, 0 },
    { "duplicate_sct.pem", 0, 0 },
    { "version_v2.pem", 0, 0 },
    { "unique_id.pem", 0, 0 },
    { "empty_list.pem", 0, 0 },
};

static size_t read_certs(const char *file, uint8_t **der, long *der_len)
{
    char *path = test_mk_file_path(datadir, file);
    BIO *bio = NULL;
    char *name = NULL, *header = NULL;
    size_t count = 0;

    if (!TEST_ptr(path) || !TEST_ptr(bio = BIO_new_file(path, "r")))
        goto end;
    while (count < MAX_CERTS
        && PEM_read_bio(bio, &name, &header, &der[count], &der_len[count])) {
        OPENSSL_free(name);
        OPENSSL_free(header);
        count++;
    }
    ERR_clear_error();
end:
    BIO_free(bio);
    OPENSSL_free(path);
    return count;
}

/* Sets tbs to the TBSCertificate of the Certificate in der. */
static int get_tbs(const uint8_t *der, long der_len, CBS *tbs)
{
    CBS in, cert;

    CBS_init(&in, der, (size_t)der_len);
    return TEST_true(CBS_get_asn1(&in, &cert, CBS_ASN1_SEQUENCE))
        && TEST_true(CBS_get_asn1_element(&cert, tbs, CBS_ASN1_SEQUENCE));
}

/*
 * Checks that turducken returns exactly the alternate certificates in
 * certs[1] to certs[count - 1], in order, with unusable entries that
 * return no certificate, and then no more.
 */
static int check_alternates(OSSL_X509_TURDUCKEN *turducken, uint8_t **certs,
    long *certs_len, size_t count, size_t unusable)
{
    CBS sig_alg;
    uint8_t *der = NULL;
    size_t der_len, i = 1, skipped = 0;
    int ret = 0;

    while (ossl_x509_turducken_next(turducken, &sig_alg, &der, &der_len)) {
        if (der == NULL) {
            skipped++;
            continue;
        }
        if (!TEST_size_t_lt(i, count)
            || !TEST_mem_eq(der, der_len, certs[i], (size_t)certs_len[i])
            || !TEST_mem_eq(CBS_data(&sig_alg), CBS_len(&sig_alg), ml_dsa_44,
                sizeof(ml_dsa_44)))
            goto end;
        OPENSSL_free(der);
        der = NULL;
        i++;
    }
    if (!TEST_size_t_eq(i, count)
        || !TEST_size_t_eq(skipped, unusable)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;
    ret = 1;
end:
    OPENSSL_free(der);
    return ret;
}

static int test_turducken(int idx)
{
    uint8_t *certs[MAX_CERTS] = { NULL };
    long certs_len[MAX_CERTS];
    size_t count, i;
    OSSL_X509_TURDUCKEN turducken;
    CBS tbs;
    int ret = 0;

    if (!TEST_size_t_gt(count = read_certs(cases[idx].file, certs, certs_len),
            0)
        || !get_tbs(certs[0], certs_len[0], &tbs)
        || !TEST_int_eq(ossl_x509_turducken_init(&turducken, CBS_data(&tbs),
                            CBS_len(&tbs)),
            cases[idx].init)
        || (cases[idx].init
            && !check_alternates(&turducken, certs, certs_len, count,
                cases[idx].unusable)))
        goto end;
    ret = 1;
end:
    for (i = 0; i < MAX_CERTS; i++)
        OPENSSL_free(certs[i]);
    return ret;
}

static int test_turducken_x509(int idx)
{
    uint8_t *certs[MAX_CERTS] = { NULL };
    long certs_len[MAX_CERTS];
    size_t count, i;
    OSSL_X509_TURDUCKEN turducken;
    const unsigned char *p;
    X509 *x = NULL;
    int ret = 0;

    if (!TEST_size_t_gt(count = read_certs(cases[idx].file, certs, certs_len),
            0))
        goto end;
    p = certs[0];
    if (!TEST_ptr(x = d2i_X509(NULL, &p, certs_len[0]))
        || !TEST_int_eq(ossl_x509_turducken_init_x509(&turducken, x),
            cases[idx].init)
        || (cases[idx].init
            && !check_alternates(&turducken, certs, certs_len, count,
                cases[idx].unusable)))
        goto end;
    ret = 1;
end:
    X509_free(x);
    for (i = 0; i < MAX_CERTS; i++)
        OPENSSL_free(certs[i]);
    return ret;
}

/*
 * ossl_x509_turducken_init_x509() refuses a certificate whose
 * signatureAlgorithm differs from its TBSCertificate signature, and a
 * certificate modified since it was decoded.
 */
static int test_turducken_x509_refused(void)
{
    uint8_t *certs[MAX_CERTS] = { NULL };
    long certs_len[MAX_CERTS];
    OSSL_X509_TURDUCKEN turducken;
    const unsigned char *p;
    X509 *mismatch = NULL, *modified = NULL;
    CBS tbs;
    size_t i;
    int ret = 0;

    if (!TEST_size_t_gt(read_certs("signature_mismatch.pem", certs,
                            certs_len),
            0))
        goto end;
    p = certs[0];
    if (!TEST_ptr(mismatch = d2i_X509(NULL, &p, certs_len[0]))
        || !get_tbs(certs[0], certs_len[0], &tbs)
        || !TEST_true(ossl_x509_turducken_init(&turducken, CBS_data(&tbs),
            CBS_len(&tbs)))
        || !TEST_false(ossl_x509_turducken_init_x509(&turducken, mismatch)))
        goto end;
    for (i = 0; i < MAX_CERTS; i++) {
        OPENSSL_free(certs[i]);
        certs[i] = NULL;
    }

    if (!TEST_size_t_gt(read_certs("good.pem", certs, certs_len), 0))
        goto end;
    p = certs[0];
    if (!TEST_ptr(modified = d2i_X509(NULL, &p, certs_len[0]))
        || !TEST_true(ossl_x509_turducken_init_x509(&turducken, modified))
        || !TEST_true(X509_set_version(modified, X509_VERSION_2))
        || !TEST_false(ossl_x509_turducken_init_x509(&turducken, modified)))
        goto end;
    ret = 1;
end:
    X509_free(mismatch);
    X509_free(modified);
    for (i = 0; i < MAX_CERTS; i++)
        OPENSSL_free(certs[i]);
    return ret;
}

static int test_turducken_exact_input(void)
{
    uint8_t *certs[MAX_CERTS] = { NULL };
    long certs_len[MAX_CERTS];
    uint8_t *longer = NULL;
    OSSL_X509_TURDUCKEN turducken;
    CBS tbs;
    size_t len, i;
    int ret = 0;

    if (!TEST_size_t_gt(read_certs("good.pem", certs, certs_len), 0)
        || !get_tbs(certs[0], certs_len[0], &tbs))
        goto end;
    len = CBS_len(&tbs);
    if (!TEST_ptr(longer = OPENSSL_malloc(len + 1)))
        goto end;
    memcpy(longer, CBS_data(&tbs), len);
    longer[len] = 0;
    if (!TEST_true(ossl_x509_turducken_init(&turducken, longer, len))
        || !TEST_false(ossl_x509_turducken_init(&turducken, longer, len + 1))
        || !TEST_false(ossl_x509_turducken_init(&turducken, longer, len - 1)))
        goto end;
    ret = 1;
end:
    OPENSSL_free(longer);
    for (i = 0; i < MAX_CERTS; i++)
        OPENSSL_free(certs[i]);
    return ret;
}

OPT_TEST_DECLARE_USAGE("datadir\n")

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }
    if (!TEST_ptr(datadir = test_get_argument(0)))
        return 0;

    ADD_ALL_TESTS(test_turducken, OSSL_NELEM(cases));
    ADD_ALL_TESTS(test_turducken_x509, OSSL_NELEM(cases));
    ADD_TEST(test_turducken_exact_input);
    ADD_TEST(test_turducken_x509_refused);
    return 1;
}
