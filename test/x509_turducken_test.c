/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include "internal/nelem.h"
#include "testutil.h"

/*
 * Each data file holds an outer certificate followed by the alternate
 * certificates X509_get_alternate_certificate() returns for it, in order.
 * Each case also gives the number of alternate_issuer_info entries that are
 * malformed, for which X509_get_alternate_certificate() returns NULL.
 */
#define MAX_CERTS 8

static const char *datadir;

static const struct {
    const char *file;
    int has_alternates;
    size_t malformed;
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
    { "signature_mismatch.pem", 0, 0 },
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

static X509 *decode_cert(const uint8_t *der, long der_len)
{
    const unsigned char *p = der;

    return d2i_X509(NULL, &p, der_len);
}

/* Checks that alt encodes to exactly the expected DER. */
static int check_alternate(X509 *alt, const uint8_t *expected,
    long expected_len)
{
    unsigned char *der = NULL;
    int der_len, ret;

    ret = TEST_int_gt(der_len = i2d_X509(alt, &der), 0)
        && TEST_mem_eq(der, (size_t)der_len, expected, (size_t)expected_len);
    OPENSSL_free(der);
    return ret;
}

/*
 * Checks that X509_get_alternate_certificate() returns exactly the alternate
 * certificates in certs[1] to certs[count - 1], in order, with NULL for
 * malformed entries, for each of the X509_get_num_alternate_certificates()
 * entries, and NULL past them.
 */
static int test_turducken(int idx)
{
    uint8_t *certs[MAX_CERTS] = { NULL };
    long certs_len[MAX_CERTS];
    size_t count, alt_count, alt_idx, i = 1, malformed = 0;
    X509 *x = NULL, *alt = NULL;
    int ret = 0;

    if (!TEST_size_t_gt(count = read_certs(cases[idx].file, certs, certs_len),
            0)
        || !TEST_ptr(x = decode_cert(certs[0], certs_len[0])))
        goto end;
    alt_count = X509_get_num_alternate_certificates(x);
    for (alt_idx = 0; alt_idx < alt_count; alt_idx++) {
        if ((alt = X509_get_alternate_certificate(x, alt_idx)) == NULL) {
            malformed++;
            continue;
        }
        if (!TEST_size_t_lt(i, count)
            || !check_alternate(alt, certs[i], certs_len[i]))
            goto end;
        X509_free(alt);
        alt = NULL;
        i++;
    }
    if (!TEST_ptr_null(alt = X509_get_alternate_certificate(x, alt_count))
        || (!cases[idx].has_alternates && !TEST_size_t_eq(alt_count, 0))
        || !TEST_size_t_eq(i, count)
        || !TEST_size_t_eq(malformed, cases[idx].malformed)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;
    ret = 1;
end:
    X509_free(alt);
    X509_free(x);
    for (i = 0; i < MAX_CERTS; i++)
        OPENSSL_free(certs[i]);
    return ret;
}

/* A certificate modified since it was decoded has no alternates. */
static int test_turducken_modified(void)
{
    uint8_t *certs[MAX_CERTS] = { NULL };
    long certs_len[MAX_CERTS];
    X509 *x = NULL, *alt = NULL;
    size_t i;
    int ret = 0;

    if (!TEST_size_t_gt(read_certs("good.pem", certs, certs_len), 0)
        || !TEST_ptr(x = decode_cert(certs[0], certs_len[0]))
        || !TEST_size_t_eq(X509_get_num_alternate_certificates(x), 1)
        || !TEST_ptr(alt = X509_get_alternate_certificate(x, 0)))
        goto end;
    X509_free(alt);
    alt = NULL;
    if (!TEST_true(X509_set_version(x, X509_VERSION_2))
        || !TEST_size_t_eq(X509_get_num_alternate_certificates(x), 0)
        || !TEST_ptr_null(alt = X509_get_alternate_certificate(x, 0)))
        goto end;
    ret = 1;
end:
    X509_free(alt);
    X509_free(x);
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
    ADD_TEST(test_turducken_modified);
    return 1;
}
