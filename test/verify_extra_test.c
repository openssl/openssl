/*
 * Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include "internal/nelem.h"
#include <openssl/provider.h>
#include "testutil.h"

static const char *certs_dir;
static char *root_f = NULL;
static char *roots_f = NULL;
static char *untrusted_f = NULL;
static char *bad_f = NULL;
static char *req_f = NULL;
static char *sroot_cert = NULL;
static char *ca_cert = NULL;
static char *ee_cert = NULL;

#define load_cert_from_file(file) load_cert_pem(file, NULL)

/*-
 * Test for CVE-2015-1793 (Alternate Chains Certificate Forgery)
 *
 * Chain is as follows:
 *
 * rootCA (self-signed)
 *   |
 * interCA
 *   |
 * subinterCA       subinterCA (self-signed)
 *   |                   |
 * leaf ------------------
 *   |
 * bad
 *
 * rootCA, interCA, subinterCA, subinterCA (ss) all have CA=TRUE
 * leaf and bad have CA=FALSE
 *
 * subinterCA and subinterCA (ss) have the same subject name and keys
 *
 * interCA (but not rootCA) and subinterCA (ss) are in the trusted store
 * (roots.pem)
 * leaf and subinterCA are in the untrusted list (untrusted.pem)
 * bad is the certificate being verified (bad.pem)
 *
 * Versions vulnerable to CVE-2015-1793 will fail to detect that leaf has
 * CA=FALSE, and will therefore incorrectly verify bad
 *
 */
static int test_alt_chains_cert_forgery(void)
{
    int ret = 0;
    int i;
    X509 *x = NULL;
    STACK_OF(X509) *untrusted = NULL;
    X509_STORE_CTX *sctx = NULL;
    X509_STORE *store = NULL;
    X509_LOOKUP *lookup = NULL;

    store = X509_STORE_new();
    if (store == NULL)
        goto err;

    lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    if (lookup == NULL)
        goto err;
    if (X509_LOOKUP_load_file(lookup, roots_f, X509_FILETYPE_PEM) <= 0)
        goto err;

    untrusted = load_certs_pem(untrusted_f);

    if ((x = load_cert_from_file(bad_f)) == NULL)
        goto err;

    sctx = X509_STORE_CTX_new();
    if (sctx == NULL)
        goto err;

    if (!X509_STORE_CTX_init(sctx, store, x, untrusted))
        goto err;

    i = X509_verify_cert(sctx);

    if (i == 0 && X509_STORE_CTX_get_error(sctx) == X509_V_ERR_INVALID_CA) {
        /* This is the result we were expecting: Test passed */
        ret = 1;
    }
err:
    X509_STORE_CTX_free(sctx);
    X509_free(x);
    OSSL_STACK_OF_X509_free(untrusted);
    X509_STORE_free(store);
    return ret;
}

static int test_distinguishing_id(void)
{
    X509 *x = NULL;
    int ret = 0;
    ASN1_OCTET_STRING *v = NULL;
    const ASN1_OCTET_STRING *v2 = NULL;
    char *distid = "this is an ID";

    x = load_cert_from_file(bad_f);
    if (x == NULL)
        goto err;

    v = ASN1_OCTET_STRING_new();
    if (v == NULL)
        goto err;

    if (!ASN1_OCTET_STRING_set(v, (unsigned char *)distid,
            (int)strlen(distid))) {
        ASN1_OCTET_STRING_free(v);
        goto err;
    }

    X509_set0_distinguishing_id(x, v);

    v2 = X509_get0_distinguishing_id(x);
    if (!TEST_ptr(v2)
        || !TEST_int_eq(ASN1_OCTET_STRING_cmp(v, v2), 0))
        goto err;

    ret = 1;
err:
    X509_free(x);
    return ret;
}

static int test_req_distinguishing_id(void)
{
    X509_REQ *x = NULL;
    BIO *bio = NULL;
    int ret = 0;
    ASN1_OCTET_STRING *v = NULL, *v2 = NULL;
    char *distid = "this is an ID";

    bio = BIO_new_file(req_f, "r");
    if (bio == NULL)
        goto err;

    x = PEM_read_bio_X509_REQ(bio, NULL, 0, NULL);
    if (x == NULL)
        goto err;

    v = ASN1_OCTET_STRING_new();
    if (v == NULL)
        goto err;

    if (!ASN1_OCTET_STRING_set(v, (unsigned char *)distid,
            (int)strlen(distid))) {
        ASN1_OCTET_STRING_free(v);
        goto err;
    }

    X509_REQ_set0_distinguishing_id(x, v);

    v2 = X509_REQ_get0_distinguishing_id(x);
    if (!TEST_ptr(v2)
        || !TEST_int_eq(ASN1_OCTET_STRING_cmp(v, v2), 0))
        goto err;

    ret = 1;
err:
    X509_REQ_free(x);
    BIO_free(bio);
    return ret;
}

static int test_self_signed(const char *filename, int use_trusted, int expected)
{
    X509 *cert = load_cert_from_file(filename); /* may result in NULL */
    STACK_OF(X509) *trusted = sk_X509_new_null();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int ret;

    ret = TEST_int_eq(X509_self_signed(cert, 1), expected);

    if (cert != NULL) {
        if (use_trusted)
            ret = ret && TEST_true(sk_X509_push(trusted, cert));
        ret = ret && TEST_true(X509_STORE_CTX_init(ctx, NULL, cert, NULL));
        X509_STORE_CTX_set0_trusted_stack(ctx, trusted);
        ret = ret && TEST_int_eq(X509_verify_cert(ctx), expected);
    }

    X509_STORE_CTX_free(ctx);
    sk_X509_free(trusted);
    X509_free(cert);
    return ret;
}

static const char *multiname_cert[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIFnDCCBISgAwIBAgIUTgfdSQm2hjgUZoA8jeQX7sDPAoowDQYJKoZIhvcNAQEL\n"
    "BQAwgYUxCzAJBgNVBAYTAkNBMRAwDgYDVQQIDAdBbGJlcnRhMREwDwYDVQQHDAhF\n"
    "ZG1vbnRvbjERMA8GA1UECgwITXVwcGV0cnkxITAfBgNVBAsMGFN0YXRsZXIgYW5k\n"
    "IFdhbGRvcmYgUiBVUzEbMBkGA1UEAwwSYmVha2VyLm11cHBldHJ5LmNhMB4XDTI2\n"
    "MDExMjIwNTUwOVoXDTI3MDExMjIwNTUwOVowgYUxCzAJBgNVBAYTAkNBMRAwDgYD\n"
    "VQQIDAdBbGJlcnRhMREwDwYDVQQHDAhFZG1vbnRvbjERMA8GA1UECgwITXVwcGV0\n"
    "cnkxITAfBgNVBAsMGFN0YXRsZXIgYW5kIFdhbGRvcmYgUiBVUzEbMBkGA1UEAwwS\n"
    "YmVha2VyLm11cHBldHJ5LmNhMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC\n"
    "AQEA+EsGQCX4YyZF3QbVcFUcWpYDp8MJHr5vF0cosvj9afGPhpLREWR7EmnNA8Gf\n"
    "wb+ef/jNrDg8W81uDD3N29PvbM+hHAQPaHrRupQZ+W+uIVEAu/lpI359jIRS1Sey\n"
    "IcU2vIgn3Tlnv4UX3o3QMyH8+RcCvSNrWu4+f9ipMAy/xq3PWBm+fHi/+bI03eDy\n"
    "0xNm8kpXbhqZQiZ1tAhsTa3V2pIufqAnctDgl2GUHtfmKO095OHimjhQXHxO8Ctk\n"
    "R+vFv0nleJoAAfkmaMdtdTd1O8m3AtQv6xQC4X5Tu/+FKKQOXjf/8OtqW2lrlxxR\n"
    "pbFuy66I9HVyf+gGWEbZyqbCpwIDAQABo4ICADCCAfwwggG3BgNVHREEggGuMIIB\n"
    "qoILbXVwcGV0cnkuY2GCD3d3dy5tdXBwZXRyeS5jYYITc3RhdGxlci5tdXBwZXRy\n"
    "eS5jYYITd2FsZG9yZi5tdXBwZXRyeS5jYYETc3RhdGxlckBtdXBwdGVyeS5jYYET\n"
    "d2FsZG9yZkBtdXBwdGVyeS5jYYcExikABIcQIAEFA7o+AAAAAAAAAAIAMIcEqveq\n"
    "AocQKAEBuAAQAAAAAAAAAAAAC4cEwCEEDIcQIAEFAAACAAAAAAAAAAAADIcExwdb\n"
    "DYcQIAEFAAAtAAAAAAAAAAAADYcEwMvmCocQIAEFAACoAAAAAAAAAAAADocEwAUF\n"
    "8YcQIAEFAAAvAAAAAAAAAAAAD4cEwHAkBIcQIAEFAAASAAAAAAAAAAANDYcExmG+\n"
    "NYcQIAEFAAABAAAAAAAAAAAAU4cEwCSUEYcQIAEH/gAAAAAAAAAAAAAAU4cEwDqA\n"
    "HocQIAEFAwwnAAAAAAAAAAIAMIcEwQAOgYcQIAEH/QAAAAAAAAAAAAAAAYcExwdT\n"
    "KocQIAEFAACfAAAAAAAAAAAAQocEygwbIYcQIAENwwAAAAAAAAAAAAAANTALBgNV\n"
    "HQ8EBAMCBDAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFCutBN63ufhB\n"
    "IY4dOuFcYfC3p+mMMA0GCSqGSIb3DQEBCwUAA4IBAQBBWfTvwxV1s3xaS5Ko6T7B\n"
    "vS7TPih0MO8auv0mvZXG3jy/LfAfgu05PbGIf0dzFhBpoZD0VrrugmdemLkJd+u6\n"
    "pbEttGFZtcGb//MtjUAYQnEq6fYgDeT0dGU0upwQPWGgh5LpFSab+71C6Ofc3YFM\n"
    "WPH7UaRBUV2mqNtUokOce6kYtl97St7p6cGpQW9Q1uFQODvAm3ZPq/YNGnTJAOdb\n"
    "9UX8Td1T5fH86H0hb6qB0AEhVdgjPUgs33zYNWRPg8fYleT6w1MpE2HaUqqhld3B\n"
    "ZtVZ5IznkY+8qH0rua89m4TV3qzUqNVUL0uxkWnQI3W8g3Adin7QN3EA6ZYrTD3q\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const time_t multiname_valid_at = 1768253189;

static const char *multiname_dnsnames[] = {
    "muppetry.ca",
    "www.muppetry.ca",
    "statler.muppetry.ca",
    "waldorf.muppetry.ca",
    NULL,
};

static const char *multiname_emails[] = {
    "statler@mupptery.ca",
    "waldorf@mupptery.ca",
    NULL,
};

static const char *multiname_ips[] = {
    "198.41.0.4",
    "2001:503:ba3e::2:30",
    "170.247.170.2",
    "2801:1b8:10::b",
    "192.33.4.12",
    "2001:500:2::c",
    "199.7.91.13",
    "2001:500:2d::d",
    "192.203.230.10",
    "2001:500:a8::e",
    "192.5.5.241",
    "2001:500:2f::f",
    "192.112.36.4",
    "2001:500:12::d0d",
    "198.97.190.53",
    "2001:500:1::53",
    "192.36.148.17",
    "2001:7fe::53",
    "192.58.128.30",
    "2001:503:c27::2:30",
    "193.0.14.129",
    "2001:7fd::1",
    "199.7.83.42",
    "2001:500:9f::42",
    "202.12.27.33",
    "2001:dc3::35",
    NULL,
};

static int test_multiname_selfsigned(void)
{
    X509 *cert = NULL;
    X509_STORE_CTX *ctx = NULL;
    X509_STORE *store = NULL;
    X509_VERIFY_PARAM *vpm = NULL;
    int fails = 0;
    int ret = 0;

    if (!TEST_ptr((cert = X509_from_strings(multiname_cert))))
        goto err;

    if (!TEST_true(X509_self_signed(cert, 1)))
        goto err;

    if (!TEST_ptr(store = X509_STORE_new()))
        goto err;

    if (!TEST_true(X509_STORE_add_cert(store, cert)))
        goto err;

    if (!TEST_ptr((vpm = X509_STORE_get0_param(store))))
        goto err;

    if (!TEST_ptr(ctx = X509_STORE_CTX_new()))
        goto err;

    X509_VERIFY_PARAM_set_time(vpm, multiname_valid_at);

    for (size_t i = 0; multiname_dnsnames[i] != NULL; i++) {
        /* Try one not in the certificate */
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, "bunsen.muppetry.ca", 0)))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_false(X509_verify_cert(ctx))) {
            TEST_info("Verify succeeded for non-present name bunsen.muppetry.ca\n");
            goto err;
        }
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, NULL, 0)))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx)))
            goto err;
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, multiname_dnsnames[i], strlen(multiname_dnsnames[i]))))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx))) {
            TEST_info("Verify failed for initial name %s\n", multiname_dnsnames[i]);
            fails++;
        }
        X509_STORE_CTX_cleanup(ctx);
        for (size_t j = 0; multiname_dnsnames[j] != NULL; j++) {
            if (j != i) {
                if (!TEST_true(X509_VERIFY_PARAM_add1_host(vpm, multiname_dnsnames[j], 0)))
                    goto err;
                if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
                    goto err;
                if (!TEST_true(X509_verify_cert(ctx))) {
                    TEST_info("Verify failed with added name %s\n", multiname_dnsnames[j]);
                    fails++;
                }
                X509_STORE_CTX_cleanup(ctx);
            }
        }
        /* Try the CN */
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, "beaker.muppetry.ca", 0)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx))) {
            TEST_info("Verify failed for CN name beaker.muppetry.ca\n");
            fails++;
        }
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, NULL, 0)))
            goto err;
        /* Try the domain with . */
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, ".muppetry.ca", 0)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx))) {
            TEST_info("Verify failed for domain name .muppetry.ca\n");
            fails++;
        }
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, NULL, 0)))
            goto err;
    }

    for (size_t i = 0; multiname_emails[i] != NULL; i++) {
        /* Try one not in the certificate */
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, "bunsen@muppetry.ca", 0)))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_false(X509_verify_cert(ctx))) {
            TEST_info("Verify succeeded for non-present name bunsen@muppetry.ca\n");
            goto err;
        }
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, NULL, 0)))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx)))
            goto err;
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, multiname_emails[i], strlen(multiname_emails[i]))))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx))) {
            TEST_info("Verify failed for initial name %s\n", multiname_emails[i]);
            fails++;
        }
        X509_STORE_CTX_cleanup(ctx);
        for (size_t j = 0; multiname_emails[j] != NULL; j++) {
            if (j != i) {
                if (!TEST_true(X509_VERIFY_PARAM_add1_rfc822(vpm, multiname_emails[j], 0)))
                    goto err;
                if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
                    goto err;
                if (!TEST_true(X509_verify_cert(ctx))) {
                    TEST_info("Verify failed with added name %s\n", multiname_emails[j]);
                    fails++;
                }
                X509_STORE_CTX_cleanup(ctx);
            }
        }
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, NULL, 0)))
            goto err;
    }

    for (size_t i = 0; multiname_ips[i] != NULL; i++) {
        /* Try one not in the certificate */
        if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, "8.8.8.8")))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_false(X509_verify_cert(ctx))) {
            TEST_info("Verify succeeded for non-present name 8.8.8.8\n");
            goto err;
        }
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, NULL)))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx)))
            goto err;
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, multiname_ips[i])))
            goto err;
        if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
            goto err;
        if (!TEST_true(X509_verify_cert(ctx))) {
            TEST_info("Verify failed for initial name %s\n", multiname_ips[i]);
            fails++;
        }
        X509_STORE_CTX_cleanup(ctx);
        for (size_t j = 0; multiname_ips[j] != NULL; j++) {
            if (j != i) {
                if (!TEST_true(X509_VERIFY_PARAM_add1_ip_asc(vpm, multiname_ips[j])))
                    goto err;
                if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
                    goto err;
                if (!TEST_true(X509_verify_cert(ctx))) {
                    TEST_info("Verify failed with added name %s\n", multiname_ips[j]);
                    fails++;
                }
                X509_STORE_CTX_cleanup(ctx);
            }
        }
        X509_STORE_CTX_cleanup(ctx);
        if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, NULL)))
            goto err;
    }

    /*
     * Test that individual categories work together, and a non-match will still fail validation
     */

    /* A dnsname, email and ip that are all valid in the cert should succeed */
    if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, "www.muppetry.ca", 0)))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, "2001:503:ba3e::2:30")))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, "waldorf@mupptery.ca", 0)))
        goto err;
    if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
        goto err;
    if (!TEST_true(X509_verify_cert(ctx)))
        fails++;
    X509_STORE_CTX_cleanup(ctx);

    /* Setting an non-matching email should fail validation even with valid dnsname and ip */
    if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, "bunsen@mupptery.ca", 0)))
        goto err;
    if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
        goto err;
    if (!TEST_false(X509_verify_cert(ctx)))
        fails++;
    X509_STORE_CTX_cleanup(ctx);
    /* reset */
    if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, "waldorf@mupptery.ca", 0)))
        goto err;

    /* Setting an non-matching ip should fail validation even with valid dnsname and email */
    if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, "199.185.178.80")))
        goto err;
    if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
        goto err;
    if (!TEST_false(X509_verify_cert(ctx)))
        fails++;
    X509_STORE_CTX_cleanup(ctx);
    /* reset */
    if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, "2001:503:ba3e::2:30")))
        goto err;

    /* Setting an non-matching dnsname should fail validation even with valid ip and email */
    if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, "www.libressl.org", 0)))
        goto err;
    if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
        goto err;
    if (!TEST_false(X509_verify_cert(ctx)))
        fails++;
    X509_STORE_CTX_cleanup(ctx);
    /* reset */
    if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, "www.muppetry.ca", 0)))
        goto err;

    /* Adding non-matching values to each category with a match will still succeed */
    if (!TEST_true(X509_VERIFY_PARAM_add1_host(vpm, "www.libressl.org", 0)))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_add1_ip_asc(vpm, "199.185.178.80")))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_add1_rfc822(vpm, "beck@openbsd.org", 0)))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_add1_smtputf8(vpm, "学生@muppetry.ca", 0)))
        goto err;
    if (!TEST_true(X509_STORE_CTX_init(ctx, store, cert, NULL)))
        goto err;
    if (!TEST_true(X509_verify_cert(ctx)))
        fails++;
    X509_STORE_CTX_cleanup(ctx);

    ret = fails == 0;

err:
    X509_STORE_free(store);
    X509_STORE_CTX_free(ctx);
    X509_free(cert);
    return ret;
}

static int yolo_name_validation(const char *name, size_t len)
{
    return 1;
}

static int yolo_ip_validation(const uint8_t *name, size_t len)
{
    return 1;
}

static const char *valid_emails[] = {
    "@bb",
    "b@bb",
    "b@b-b",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@bb",
    "b@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "b@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb."
    "ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc."
    "ddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    NULL,
};

static const char *invalid_emails[] = {
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@bb",
    "b@b",
    "b@bb.",
    "b@bb..bb",
    "b@bb-.bb",
    "b@-bb.bb",
    "b@bb.-bb",
    "@",
    "@b",
    "b@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "b@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb."
    "ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc."
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    NULL,
};

static int test_vpm_input_validation(void)
{
    const char *utf8mail = "学生@muppetry.ca";
    const char *rfc822mail = "beaker@muppetry.ca";
    X509_VERIFY_PARAM *vpm = NULL;
    int ret = 0;

    if (!TEST_ptr(vpm = X509_VERIFY_PARAM_new()))
        goto err;

    if (!TEST_false(X509_VERIFY_PARAM_set1_rfc822(vpm, utf8mail, 0)))
        goto err;
    if (!TEST_false(X509_VERIFY_PARAM_set1_smtputf8(vpm, rfc822mail, 0)))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_set1_rfc822(vpm, rfc822mail, 0)))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_set1_smtputf8(vpm, utf8mail, 0)))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, rfc822mail, 0)))
        goto err;
    if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, utf8mail, 0)))
        goto err;

    for (size_t i = 0; multiname_dnsnames[i] != NULL; i++) {
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, multiname_dnsnames[i], 0)))
            goto err;
        if (!TEST_false(X509_VERIFY_PARAM_set1_email(vpm, multiname_dnsnames[i], 0)))
            goto err;
    }
    for (size_t i = 0; multiname_emails[i] != NULL; i++) {
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, multiname_emails[i], 0)))
            goto err;
        if (!TEST_false(X509_VERIFY_PARAM_set1_host(vpm, multiname_emails[i], 0)))
            goto err;
    }
    for (size_t i = 0; valid_emails[i] != NULL; i++) {
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, valid_emails[i], 0)))
            goto err;
    }
    for (size_t i = 0; invalid_emails[i] != NULL; i++) {
        if (!TEST_false(X509_VERIFY_PARAM_set1_email(vpm, invalid_emails[i], 0)))
            goto err;
    }
    for (size_t i = 0; multiname_ips[i] != NULL; i++) {
        size_t l = strlen(multiname_ips[i]);
        if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, multiname_ips[i])))
            goto err;
        if (l == 4 || l == 16) {
            if (!TEST_true(X509_VERIFY_PARAM_set1_ip(vpm, (const uint8_t *)multiname_ips[i], l)))
                goto err;
        } else {
            if (!TEST_false(X509_VERIFY_PARAM_set1_ip(vpm, (const uint8_t *)multiname_ips[i], l)))
                goto err;
        }
    }

    X509_VERIFY_PARAM_set1_host_input_validation(vpm, yolo_name_validation);
    X509_VERIFY_PARAM_set1_rfc822_input_validation(vpm, yolo_name_validation);
    X509_VERIFY_PARAM_set1_smtputf8_input_validation(vpm, yolo_name_validation);
    X509_VERIFY_PARAM_set1_ip_input_validation(vpm, yolo_ip_validation);
    for (size_t i = 0; multiname_dnsnames[i] != NULL; i++) {
        /* should still work */
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, multiname_dnsnames[i], 0)))
            goto err;
        /* should be accepted now */
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, multiname_dnsnames[i], 0)))
            goto err;
    }
    for (size_t i = 0; multiname_emails[i] != NULL; i++) {
        /* should still work */
        if (!TEST_true(X509_VERIFY_PARAM_set1_email(vpm, multiname_emails[i], 0)))
            goto err;
        /* should be accepted now */
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(vpm, multiname_emails[i], 0)))
            goto err;
    }
    for (size_t i = 0; multiname_ips[i] != NULL; i++) {
        if (!TEST_true(X509_VERIFY_PARAM_set1_ip_asc(vpm, multiname_ips[i])))
            goto err;
        /* should be accepted now */
        if (!TEST_true(X509_VERIFY_PARAM_set1_ip(vpm, (const uint8_t *)multiname_ips[i], strlen(multiname_ips[i]))))
            goto err;
    }

    ret = 1;

err:
    X509_VERIFY_PARAM_free(vpm);
    return ret;
}

static int test_vpm_copy_string_nul_term(void)
{
    X509_VERIFY_PARAM *src = NULL, *dest = NULL;
    const char *test_host = "test.example.com";
    const char *test_email = "user@example.com";
    const char *ret_host, *ret_email;
    int ret = 0;

    if (!TEST_ptr(src = X509_VERIFY_PARAM_new())
        || !TEST_ptr(dest = X509_VERIFY_PARAM_new()))
        goto err;

    if (!TEST_true(X509_VERIFY_PARAM_set1_host(src, test_host, 0))
        || !TEST_true(X509_VERIFY_PARAM_set1_email(src, test_email, 0)))
        goto err;

    if (!TEST_true(X509_VERIFY_PARAM_set1(dest, src)))
        goto err;

    if (!TEST_ptr(ret_host = X509_VERIFY_PARAM_get0_host(dest, 0))
        || !TEST_str_eq(ret_host, test_host))
        goto err;

    if (!TEST_ptr(ret_email = X509_VERIFY_PARAM_get0_email(dest))
        || !TEST_str_eq(ret_email, test_email))
        goto err;

    ret = 1;

err:
    X509_VERIFY_PARAM_free(src);
    X509_VERIFY_PARAM_free(dest);
    return ret;
}

static int test_self_signed_good(void)
{
    return test_self_signed(root_f, 1, 1);
}

static int test_self_signed_bad(void)
{
    return test_self_signed(bad_f, 1, 0);
}

static int test_self_signed_error(void)
{
    return test_self_signed("nonexistent file name", 1, -1);
}

static int test_store_ctx(void)
{
    /* Verifying a cert where we have no trusted certs should fail */
    return test_self_signed(bad_f, 0, 0);
}

static int do_test_purpose(int purpose, int expected)
{
    X509 *eecert = load_cert_from_file(ee_cert); /* may result in NULL */
    X509 *untrcert = load_cert_from_file(ca_cert);
    X509 *trcert = load_cert_from_file(sroot_cert);
    STACK_OF(X509) *trusted = sk_X509_new_null();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int testresult = 0;

    if (!TEST_ptr(eecert)
        || !TEST_ptr(untrcert)
        || !TEST_ptr(trcert)
        || !TEST_ptr(trusted)
        || !TEST_ptr(untrusted)
        || !TEST_ptr(ctx))
        goto err;

    if (!TEST_true(sk_X509_push(trusted, trcert)))
        goto err;
    trcert = NULL;
    if (!TEST_true(sk_X509_push(untrusted, untrcert)))
        goto err;
    untrcert = NULL;

    if (!TEST_true(X509_STORE_CTX_init(ctx, NULL, eecert, untrusted)))
        goto err;

    if (!TEST_true(X509_STORE_CTX_set_purpose(ctx, purpose)))
        goto err;

    /*
     * X509_STORE_CTX_set0_trusted_stack() is bady named. Despite the set0 name
     * we are still responsible for freeing trusted after we have finished with
     * it.
     */
    X509_STORE_CTX_set0_trusted_stack(ctx, trusted);

    if (!TEST_int_eq(X509_verify_cert(ctx), expected))
        goto err;

    testresult = 1;
err:
    OSSL_STACK_OF_X509_free(trusted);
    OSSL_STACK_OF_X509_free(untrusted);
    X509_STORE_CTX_free(ctx);
    X509_free(eecert);
    X509_free(untrcert);
    X509_free(trcert);
    return testresult;
}

/*
 * Verify a chain of certificates decoded in the default library context
 * through a store context created in a library context that has no
 * signature algorithms. The signatures must be checked in the store
 * context's library context, so verification must fail there and succeed
 * with a store context in the default library context.
 */
static int do_test_store_ctx_libctx(int use_empty_libctx, int expected,
    int expected_error)
{
    X509 *eecert = load_cert_from_file(ee_cert); /* may result in NULL */
    X509 *untrcert = load_cert_from_file(ca_cert);
    X509 *trcert = load_cert_from_file(sroot_cert);
    STACK_OF(X509) *trusted = sk_X509_new_null();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *nullprov = NULL;
    X509_STORE_CTX *ctx = NULL;
    int testresult = 0;

    if (!TEST_ptr(eecert)
        || !TEST_ptr(untrcert)
        || !TEST_ptr(trcert)
        || !TEST_ptr(trusted)
        || !TEST_ptr(untrusted))
        goto err;

    if (use_empty_libctx) {
        if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
            || !TEST_ptr(nullprov = OSSL_PROVIDER_load(libctx, "null")))
            goto err;
    }
    if (!TEST_ptr(ctx = X509_STORE_CTX_new_ex(libctx, NULL)))
        goto err;

    if (!TEST_true(sk_X509_push(trusted, trcert)))
        goto err;
    trcert = NULL;
    if (!TEST_true(sk_X509_push(untrusted, untrcert)))
        goto err;
    untrcert = NULL;

    if (!TEST_true(X509_STORE_CTX_init(ctx, NULL, eecert, untrusted)))
        goto err;
    X509_STORE_CTX_set0_trusted_stack(ctx, trusted);

    if (!TEST_int_eq(X509_verify_cert(ctx), expected)
        || !TEST_int_eq(X509_STORE_CTX_get_error(ctx), expected_error))
        goto err;

    testresult = 1;
err:
    OSSL_STACK_OF_X509_free(trusted);
    OSSL_STACK_OF_X509_free(untrusted);
    X509_STORE_CTX_free(ctx);
    X509_free(eecert);
    X509_free(untrcert);
    X509_free(trcert);
    OSSL_PROVIDER_unload(nullprov);
    OSSL_LIB_CTX_free(libctx);
    return testresult;
}

static int test_store_ctx_default_libctx(void)
{
    return do_test_store_ctx_libctx(0, 1, X509_V_OK);
}

static int test_store_ctx_empty_libctx(void)
{
    return do_test_store_ctx_libctx(1, 0, X509_V_ERR_CERT_SIGNATURE_FAILURE);
}

static int test_purpose_ssl_client(void)
{
    return do_test_purpose(X509_PURPOSE_SSL_CLIENT, 0);
}

static int test_purpose_ssl_server(void)
{
    return do_test_purpose(X509_PURPOSE_SSL_SERVER, 1);
}

static int test_purpose_any(void)
{
    return do_test_purpose(X509_PURPOSE_ANY, 1);
}

static const char *ca_cert_pathlen_254[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDADCCAeigAwIBAgIBAjANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdSb290\n"
    "IENBMCAXDTI2MDkwMzE5MjgxM1oYDzIxMjYwOTA0MTkyODEzWjANMQswCQYDVQQD\n"
    "DAJDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJadpD0ASxxfxsvd\n"
    "j9IxsogVzMSGLFziaYuE9KejU9+R479RifvwfBANO62sNWJ19X//9G5UjwWmkiOz\n"
    "n1k50DkYsBBA3mJzik6wjt/c58lBIlSEgAgpvDU8ht8w3t20JP9+YqXAeugqFj/W\n"
    "l9rFQtsvaWSRywjXVlp5fxuEQelNnXcJEKhsKTNExsBUZebo4/J1BWpklWzA9P0l\n"
    "YW5INvDAAwcF1nzlEf0Y6Eot03IMNyg2MTE4hehxjdgCSci8GYnFirE/ojXqqpAc\n"
    "ZGh7r2dqWgZUD1Dh+bT2vjrUzj8eTH3GdzI+oljt29102JIUaqj3yzRYkah8FLF9\n"
    "CLNNsUcCAwEAAaNkMGIwEwYDVR0TAQH/BAkwBwEB/wICAP4wCwYDVR0PBAQDAgEG\n"
    "MB0GA1UdDgQWBBS0ETPx1+Je91OeICIQT4YGvx/JXjAfBgNVHSMEGDAWgBSO9SWv\n"
    "HptrhD18gJrJU5xNcvejUjANBgkqhkiG9w0BAQsFAAOCAQEASsSh8GLBpXEHpobO\n"
    "lCoH3PER3ndBl7LzgEWxc9vcTXewcdPMDX6k4JrdLyM7SvaVBGw87ox0RZEv0AgN\n"
    "aKL4jU0SvenIP5cOzUbhblOd0DCEyf3BWc54cSIB1y9AuXOTGCtTxNd1CPscQncD\n"
    "STSxZAChvdxgWMa2ICBWOgIP6kZMkWI/O424u27NMaMnzuNcPikWFRqAfNAJZTR6\n"
    "0zyX3WKNBRSEz4bsVwy9uYk0rcg2q6NzpdGmYYLbhSWARRHwCD8tBnzpTWCZZO71\n"
    "84LsfV61OvZdPE6JJyoBJ09ZQe3BpIT/q/hj+oE9l+Or4dVUkSg0mkjwEUjYGk3d\n"
    "cRczBQ==\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *ca_cert_pathlen_255[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDADCCAeigAwIBAgIBAjANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdSb290\n"
    "IENBMCAXDTI2MDkwMzE5MjAwMVoYDzIxMjYwOTA0MTkyMDAxWjANMQswCQYDVQQD\n"
    "DAJDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJadpD0ASxxfxsvd\n"
    "j9IxsogVzMSGLFziaYuE9KejU9+R479RifvwfBANO62sNWJ19X//9G5UjwWmkiOz\n"
    "n1k50DkYsBBA3mJzik6wjt/c58lBIlSEgAgpvDU8ht8w3t20JP9+YqXAeugqFj/W\n"
    "l9rFQtsvaWSRywjXVlp5fxuEQelNnXcJEKhsKTNExsBUZebo4/J1BWpklWzA9P0l\n"
    "YW5INvDAAwcF1nzlEf0Y6Eot03IMNyg2MTE4hehxjdgCSci8GYnFirE/ojXqqpAc\n"
    "ZGh7r2dqWgZUD1Dh+bT2vjrUzj8eTH3GdzI+oljt29102JIUaqj3yzRYkah8FLF9\n"
    "CLNNsUcCAwEAAaNkMGIwEwYDVR0TAQH/BAkwBwEB/wICAP8wCwYDVR0PBAQDAgEG\n"
    "MB0GA1UdDgQWBBS0ETPx1+Je91OeICIQT4YGvx/JXjAfBgNVHSMEGDAWgBSO9SWv\n"
    "HptrhD18gJrJU5xNcvejUjANBgkqhkiG9w0BAQsFAAOCAQEAShszCEdORas+xwIR\n"
    "C6cMnP8NgwUl17qyBgTcyNcPWJxFZ5mBBiOg3H3GMFjTp5qeTzxj62GylzCcv28R\n"
    "32WBOWSFSyIKRW76TbIuGtNHAsU2MpO8QNK9vNdRNARvkHd99oBQ/achQ0q6UpjJ\n"
    "7vBJSEkQLTeoFzGSHo2xSllXln2s3dzP9cuyP0gNn540Fu5PTgEDHIgRNBP1axip\n"
    "MCoQBefqNoSMczzSRN75VLO4NcDE9F7vIRqRtp/ij9ktXjNzAMblnzzDqnQGCQrh\n"
    "GqsQvTqO1jNO6DXgTvfb5pfORXytO6okCsVin/gcA2LTQQf072L+2w3AtYakx4gc\n"
    "9wGndg==\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *ca_cert_pathlen_max[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDBjCCAe6gAwIBAgIBAjANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdSb290\n"
    "IENBMCAXDTI2MDkwMzE5MjAwMloYDzIxMjYwOTA0MTkyMDAyWjANMQswCQYDVQQD\n"
    "DAJDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJadpD0ASxxfxsvd\n"
    "j9IxsogVzMSGLFziaYuE9KejU9+R479RifvwfBANO62sNWJ19X//9G5UjwWmkiOz\n"
    "n1k50DkYsBBA3mJzik6wjt/c58lBIlSEgAgpvDU8ht8w3t20JP9+YqXAeugqFj/W\n"
    "l9rFQtsvaWSRywjXVlp5fxuEQelNnXcJEKhsKTNExsBUZebo4/J1BWpklWzA9P0l\n"
    "YW5INvDAAwcF1nzlEf0Y6Eot03IMNyg2MTE4hehxjdgCSci8GYnFirE/ojXqqpAc\n"
    "ZGh7r2dqWgZUD1Dh+bT2vjrUzj8eTH3GdzI+oljt29102JIUaqj3yzRYkah8FLF9\n"
    "CLNNsUcCAwEAAaNqMGgwGQYDVR0TAQH/BA8wDQEB/wIIf/////////8wCwYDVR0P\n"
    "BAQDAgEGMB0GA1UdDgQWBBS0ETPx1+Je91OeICIQT4YGvx/JXjAfBgNVHSMEGDAW\n"
    "gBSO9SWvHptrhD18gJrJU5xNcvejUjANBgkqhkiG9w0BAQsFAAOCAQEA04vW/HVJ\n"
    "7fg54oODO5WGxGyzVu6DTh9vTcFbDWhhGeeMlPIyzGJcCmW7rRGNHqmBjiH9dben\n"
    "LTG/96XO96kOcKXG7Yqb1dKx/TVKLtfDxhrBUE3KdUn5B7uKGcXlh1YfINgdqH/4\n"
    "WNwvJRDa/J9nhbAe+/SQamHkuAEet1go/hbss1YYQxrNxDel9NaJP+KXHrmNKAf3\n"
    "Aib7SwN1r3Fr7g02pcm0gA7ah0uU+vHhRFhfawKbidWpH8iOVkRtHN+aYctyf6OD\n"
    "NMNbV1+8lyIaFqzCauYZ93OP+uhXd/x0htmpSVSvpc75sE92oECO02udD65Bwaix\n"
    "qE35gsZQkofHoQ==\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *bad_pc7_cert[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDUzCCAjugAwIBAgIBAjANBgkqhkiG9w0BAQsFADAZMRcwFQYDVQQDDA5zZXJ2\n"
    "ZXIuZXhhbXBsZTAgFw0yNjA5MDMxOTIwMDJaGA8yMTI2MDkwNDE5MjAwMlowKzEX\n"
    "MBUGA1UEAwwOc2VydmVyLmV4YW1wbGUxEDAOBgNVBAMMB3Byb3h5IDcwggEiMA0G\n"
    "CSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC/cun2FqC9pusaIZIPZFe9rEfEqMgC\n"
    "7dnLm83Uxnr4KPjZ5GlygYCb9Zm3zKzL4XXEkHh//1slh51jgA9XiNpVoQGJ2TAg\n"
    "pQ4ZhFOCIo4FOByinqQpKpPZu8/ODi6Ap9mGtvgqpPzouQZiADQr8kX+jkVeiSoO\n"
    "DJcMLK9Ym+urY30dJWHQAV1jg7V+y4KC0gZPE7FCgZ1lkqnnR/75vq/A1L8WQiLI\n"
    "1gXmzz5JOxZIlcpJeFtWsBpVPYlKbls1kXmLWL1CFUrg+0JrgH1kBeNe8xN+YJzz\n"
    "dmcpzEQ2rT3a59xk3i788pLjvG8zksST4Q7iX9DU8ngg4pF3JlSW5c99AgMBAAGj\n"
    "gZEwgY4wHQYDVR0OBBYEFCRqfkUTT5aj35YYpcN+XRVWS5XpMDUGA1UdIwQuMCyA\n"
    "FOeb4iqtimw6y3ZR5Y4HmCKX4XOioRGkDzANMQswCQYDVQQDDAJDQYIBAjAJBgNV\n"
    "HRMEAjAAMCsGCCsGAQUFBwEOAQH/BBwwGgIIf/////////8wDgYIKwYBBQUHFQAE\n"
    "AkFCMA0GCSqGSIb3DQEBCwUAA4IBAQBR9qfkgHxYhlhf1lRDaKv+HgECFy4Kzlzs\n"
    "cwAgS0vJ+EV/3TCF8SmbnmM8E0YhW+1KiFNnX9D+24swDjC94sNRL2F2Lk+JeNIP\n"
    "7NiJUf67pnjwm4ajnZpCgUatLVg9Y/nUjFfLr1m4XLS34j98Xm3HZ+HPLBZZCzV4\n"
    "Vr0lvc9+avniOkaQTh+lBTK1W26djm26hnssCBqDMbfVnjOzp9QCuQpNm6kxElPk\n"
    "J5TaCMuVlaCgo4O+nfONkkHmA5yoQb6H7cprDR8JI3YNCK7uPKRfR7fkl+bOHW/p\n"
    "aDxj2bUKdXsI0WlHwm+Bta3c0U53QWX4FB9/Ia2jnCWRS4H0GFPJ\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* Verification time for the path length chains, within all cert lifetimes */
#define PATHLEN_CHAIN_TIME 1790000000

/*
 * A certificate for a path length chain: either a file in the certs
 * directory or an inline PEM, exactly one of which is set.
 */
typedef struct pathlen_cert_st {
    const char *file; /* File name in certs_dir */
    const char **pem; /* PEM lines for X509_from_strings() */
} PATHLEN_CERT;

/*
 * Chains anchored at root-cert, exercising path length constraints at the
 * limit of the accepted range and beyond it, through X509_verify_cert().
 * The intermediates were all issued from ca-key, so ee-cert and ee-client
 * chain to each of them.
 */
static const struct {
    PATHLEN_CERT leaf; /* Certificate being verified */
    PATHLEN_CERT untrusted[2]; /* Untrusted chain certs, terminated by {0} */
    int allow_proxy; /* Nonzero to set X509_V_FLAG_ALLOW_PROXY_CERTS */
    int expected_err; /* X509_STORE_CTX error after verification */
} pathlen_chains[] = {
    { { "ee-cert.pem", NULL }, { { NULL, ca_cert_pathlen_254 } }, 0,
        X509_V_OK },
    { { "ee-cert.pem", NULL }, { { NULL, ca_cert_pathlen_255 } }, 0,
        X509_V_OK },
    { { "ee-cert.pem", NULL }, { { NULL, ca_cert_pathlen_max } }, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY },
    { { "pc1-cert.pem", NULL },
        { { "ee-client.pem", NULL }, { NULL, ca_cert_pathlen_max } }, 1,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY },
    { { NULL, bad_pc7_cert },
        { { "ee-client.pem", NULL }, { "ca-cert.pem", NULL } }, 1,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY },
};

static X509 *load_pathlen_cert(const PATHLEN_CERT *pc)
{
    char *path;
    X509 *cert;

    if (pc->pem != NULL)
        return X509_from_strings(pc->pem);
    if ((path = test_mk_file_path(certs_dir, pc->file)) == NULL)
        return NULL;
    cert = load_cert_pem(path, NULL);
    OPENSSL_free(path);
    return cert;
}

static int test_pathlen_chain(int idx)
{
    static const PATHLEN_CERT root = { "root-cert.pem", NULL };
    X509 *leaf = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *trusted = NULL;
    STACK_OF(X509) *untrusted = NULL;
    X509_STORE_CTX *ctx = NULL;
    X509_VERIFY_PARAM *vpm;
    size_t i;
    int ret = 0;

    if (!TEST_ptr(leaf = load_pathlen_cert(&pathlen_chains[idx].leaf))
        || !TEST_ptr(trusted = sk_X509_new_null())
        || !TEST_ptr(untrusted = sk_X509_new_null())
        || !TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_ptr(cert = load_pathlen_cert(&root))
        || !TEST_true(sk_X509_push(trusted, cert)))
        goto err;
    cert = NULL;
    for (i = 0; i < OSSL_NELEM(pathlen_chains[idx].untrusted); i++) {
        const PATHLEN_CERT *pc = &pathlen_chains[idx].untrusted[i];

        if (pc->file == NULL && pc->pem == NULL)
            break;
        if (!TEST_ptr(cert = load_pathlen_cert(pc))
            || !TEST_true(sk_X509_push(untrusted, cert)))
            goto err;
        cert = NULL;
    }

    if (!TEST_true(X509_STORE_CTX_init(ctx, NULL, leaf, untrusted)))
        goto err;
    X509_STORE_CTX_set0_trusted_stack(ctx, trusted);
    vpm = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_time(vpm, PATHLEN_CHAIN_TIME);
    if (pathlen_chains[idx].allow_proxy
        && !TEST_true(X509_VERIFY_PARAM_set_flags(vpm, X509_V_FLAG_ALLOW_PROXY_CERTS)))
        goto err;

    if (!TEST_int_eq(X509_verify_cert(ctx),
            pathlen_chains[idx].expected_err == X509_V_OK)
        || !TEST_int_eq(X509_STORE_CTX_get_error(ctx),
            pathlen_chains[idx].expected_err))
        goto err;

    ret = 1;
err:
    X509_free(cert);
    X509_free(leaf);
    OSSL_STACK_OF_X509_free(trusted);
    OSSL_STACK_OF_X509_free(untrusted);
    X509_STORE_CTX_free(ctx);
    return ret;
}

#if !defined(OPENSSL_NO_EC)
/*
 * RFC 9925 unsigned trust anchors. unsigned_ee is issued by the key of
 * unsigned_root. Each other unsigned_root_* certificate is unsigned_root with
 * one RFC 9925 section 3.1 requirement broken: a different TBSCertificate or
 * outer signature algorithm, NULL parameters in either or both, or a
 * non-empty signature value. Further fixtures, each described where it is
 * defined, vary the authority key identifier and the issuer name.
 * Every fixture key is an EC P-256 key.
 */
static const char *unsigned_root[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBHDCCAQmgAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAxNDkyOFoYDzIxMjYxMTAxMDE0OTI4WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
    "AQYwHQYDVR0OBBYEFLF6pu9guF9b9QOLVwKyrY5F+foIMAoGCCsGAQUFBwYkAwEA\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *unsigned_ee[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBfjCCASWgAwIBAgIBAjAKBggqhkjOPQQDAjAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAxMjk1NVoYDzIxMjYxMTAxMDEyOTU1WjAWMRQwEgYD\n"
    "VQQDDAtVbnNpZ25lZCBFRTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHUApGRh\n"
    "H3gwNL+r83jXtU4xwa1hgNSR4LFb/L8b5rDpfufdC7rrVSDyhHRmLKSXXurjcEnF\n"
    "Y9f/LZ8U7iz25YmjYDBeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMB0G\n"
    "A1UdDgQWBBTQ+S2L30B8El2U6bcgqO/TWiwk3DAfBgNVHSMEGDAWgBSxeqbvYLhf\n"
    "W/UDi1cCsq2ORfn6CDAKBggqhkjOPQQDAgNHADBEAiAqJYQv77UPxfzN9Eg98fYp\n"
    "5aM9e/Um1aE2E4xmjrkllwIgBxbCXvpdtkxVy6Tusj5UxOqKcBUf2gZ9vE3yy89w\n"
    "tEE=\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *unsigned_root_tbs_alg[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBHDCCAQmgAwIBAgIBATAKBggrBgEFBQcGIzAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAxNDkyOFoYDzIxMjYxMTAxMDE0OTI4WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
    "AQYwHQYDVR0OBBYEFLF6pu9guF9b9QOLVwKyrY5F+foIMAoGCCsGAQUFBwYkAwEA\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *unsigned_root_outer_alg[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBHDCCAQmgAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAxNDkyOFoYDzIxMjYxMTAxMDE0OTI4WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
    "AQYwHQYDVR0OBBYEFLF6pu9guF9b9QOLVwKyrY5F+foIMAoGCCsGAQUFBwYjAwEA\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *unsigned_root_tbs_params[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBHjCCAQugAwIBAgIBATAMBggrBgEFBQcGJAUAMBgxFjAUBgNVBAMMDVVuc2ln\n"
    "bmVkIFJvb3QwIBcNMjYxMTI1MDE0OTI4WhgPMjEyNjExMDEwMTQ5MjhaMBgxFjAU\n"
    "BgNVBAMMDVVuc2lnbmVkIFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS/\n"
    "eVO13Tvmf+Xfbjx/KJqZyZANMw7j/iRVpE3CiJ9hYNqrYnCdMbgMCjnuWAxOyCDc\n"
    "lqler/nxXviHrSci3h6yo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQE\n"
    "AwIBBjAdBgNVHQ4EFgQUsXqm72C4X1v1A4tXArKtjkX5+ggwCgYIKwYBBQUHBiQD\n"
    "AQA=\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *unsigned_root_outer_params[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBHjCCAQmgAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAxNDkyOFoYDzIxMjYxMTAxMDE0OTI4WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
    "AQYwHQYDVR0OBBYEFLF6pu9guF9b9QOLVwKyrY5F+foIMAwGCCsGAQUFBwYkBQAD\n"
    "AQA=\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *unsigned_root_both_params[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBIDCCAQugAwIBAgIBATAMBggrBgEFBQcGJAUAMBgxFjAUBgNVBAMMDVVuc2ln\n"
    "bmVkIFJvb3QwIBcNMjYxMTI1MDE0OTI4WhgPMjEyNjExMDEwMTQ5MjhaMBgxFjAU\n"
    "BgNVBAMMDVVuc2lnbmVkIFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS/\n"
    "eVO13Tvmf+Xfbjx/KJqZyZANMw7j/iRVpE3CiJ9hYNqrYnCdMbgMCjnuWAxOyCDc\n"
    "lqler/nxXviHrSci3h6yo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQE\n"
    "AwIBBjAdBgNVHQ4EFgQUsXqm72C4X1v1A4tXArKtjkX5+ggwDAYIKwYBBQUHBiQF\n"
    "AAMBAA==\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const char *unsigned_root_sig[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBHTCCAQmgAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAxNDkyOFoYDzIxMjYxMTAxMDE0OTI4WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
    "AQYwHQYDVR0OBBYEFLF6pu9guF9b9QOLVwKyrY5F+foIMAoGCCsGAQUFBwYkAwIA\n"
    "/w==\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* CRL issued with the key of unsigned_root, covering unsigned_ee */
static const char *unsigned_root_crl[] = {
    "-----BEGIN X509 CRL-----\n"
    "MIGyMFkCAQEwCgYIKoZIzj0EAwIwGDEWMBQGA1UEAwwNVW5zaWduZWQgUm9vdBcN\n"
    "MjYxMTI1MDE0ODM1WhgPMjEyNjExMDEwMTQ4MzVaoA4wDDAKBgNVHRQEAwIBATAK\n"
    "BggqhkjOPQQDAgNJADBGAiEA0TdjksIoOQcU4OhHfsbveENND6ZAw3bdQc9Rq1ya\n"
    "j1QCIQDHg2BGZV6Noy6u8GHTTXGJ8TT4Suo+gnOpxYMiIqqf1A==\n"
    "-----END X509 CRL-----\n",
    NULL,
};

/* unsigned_root with an AKID matching its own SKID */
static const char *unsigned_root_akid[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBPTCCASqgAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAyMTMzOFoYDzIxMjYxMTAxMDIxMzM4WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqNjMGEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
    "AQYwHQYDVR0OBBYEFLF6pu9guF9b9QOLVwKyrY5F+foIMB8GA1UdIwQYMBaAFLF6\n"
    "pu9guF9b9QOLVwKyrY5F+foIMAoGCCsGAQUFBwYkAwEA\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* unsigned_root with an AKID not matching its own SKID */
static const char *unsigned_root_bad_akid[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBPTCCASqgAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAyMTMzOFoYDzIxMjYxMTAxMDIxMzM4WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqNjMGEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
    "AQYwHQYDVR0OBBYEFLF6pu9guF9b9QOLVwKyrY5F+foIMB8GA1UdIwQYMBaAFAAB\n"
    "AgMEBQYHCAkKCwwNDg8QERITMAoGCCsGAQUFBwYkAwEA\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* unsigned_root with an AKID keyid, issuer name and serial matching its own */
static const char *unsigned_root_akid_issuer[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBYDCCAU2gAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAyMTkyOVoYDzIxMjYxMTAxMDIxOTI5WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqOBhTCBgjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQE\n"
    "AwIBBjAdBgNVHQ4EFgQUsXqm72C4X1v1A4tXArKtjkX5+ggwQAYDVR0jBDkwN4AU\n"
    "sXqm72C4X1v1A4tXArKtjkX5+gihHKQaMBgxFjAUBgNVBAMMDVVuc2lnbmVkIFJv\n"
    "b3SCAQEwCgYIKwYBBQUHBiQDAQA=\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* unsigned_root_akid_issuer with a different AKID serial number */
static const char *unsigned_root_akid_bad_serial[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBYDCCAU2gAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAyMTkyOVoYDzIxMjYxMTAxMDIxOTI5WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqOBhTCBgjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQE\n"
    "AwIBBjAdBgNVHQ4EFgQUsXqm72C4X1v1A4tXArKtjkX5+ggwQAYDVR0jBDkwN4AU\n"
    "sXqm72C4X1v1A4tXArKtjkX5+gihHKQaMBgxFjAUBgNVBAMMDVVuc2lnbmVkIFJv\n"
    "b3SCAQIwCgYIKwYBBQUHBiQDAQA=\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* unsigned_root_akid_issuer with a different AKID issuer name */
static const char *unsigned_root_akid_bad_issuer[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBYDCCAU2gAwIBAgIBATAKBggrBgEFBQcGJDAYMRYwFAYDVQQDDA1VbnNpZ25l\n"
    "ZCBSb290MCAXDTI2MTEyNTAyMTkyOVoYDzIxMjYxMTAxMDIxOTI5WjAYMRYwFAYD\n"
    "VQQDDA1VbnNpZ25lZCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv3lT\n"
    "td075n/l3248fyiamcmQDTMO4/4kVaRNwoifYWDaq2JwnTG4DAo57lgMTsgg3Jap\n"
    "Xq/58V74h60nIt4esqOBhTCBgjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQE\n"
    "AwIBBjAdBgNVHQ4EFgQUsXqm72C4X1v1A4tXArKtjkX5+ggwQAYDVR0jBDkwN4AU\n"
    "sXqm72C4X1v1A4tXArKtjkX5+gihHKQaMBgxFjAUBgNVBAMMDVVuc2lnbmVkIFJv\n"
    "b3WCAQEwCgYIKwYBBQUHBiQDAQA=\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* unsigned_root with the id-rdna-unsigned placeholder issuer */
static const char *unsigned_root_placeholder[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBFDCCAQGgAwIBAgIBATAKBggrBgEFBQcGJDAQMQ4wDAYIKwYBBQUHGQEMADAg\n"
    "Fw0yNjExMjUwMTQ5MjhaGA8yMTI2MTEwMTAxNDkyOFowGDEWMBQGA1UEAwwNVW5z\n"
    "aWduZWQgUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABL95U7XdO+Z/5d9u\n"
    "PH8ompnJkA0zDuP+JFWkTcKIn2Fg2qticJ0xuAwKOe5YDE7IINyWqV6v+fFe+Iet\n"
    "JyLeHrKjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1Ud\n"
    "DgQWBBSxeqbvYLhfW/UDi1cCsq2ORfn6CDAKBggrBgEFBQcGJAMBAA==\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* Unsigned, with the key and subject of unsigned_root, issuer signed_root */
static const char *unsigned_other_issuer[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBGjCCAQegAwIBAgIBBDAKBggrBgEFBQcGJDAWMRQwEgYDVQQDDAtTaWduZWQg\n"
    "Um9vdDAgFw0yNjExMjUwMjEzMzhaGA8yMTI2MTEwMTAyMTMzOFowGDEWMBQGA1UE\n"
    "AwwNVW5zaWduZWQgUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABL95U7Xd\n"
    "O+Z/5d9uPH8ompnJkA0zDuP+JFWkTcKIn2Fg2qticJ0xuAwKOe5YDE7IINyWqV6v\n"
    "+fFe+IetJyLeHrKjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEG\n"
    "MB0GA1UdDgQWBBSxeqbvYLhfW/UDi1cCsq2ORfn6CDAKBggrBgEFBQcGJAMBAA==\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

/* Self-signed root named as the issuer of unsigned_other_issuer */
static const char *signed_root[] = {
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBYDCCAQWgAwIBAgIBAzAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtTaWduZWQg\n"
    "Um9vdDAgFw0yNjExMjUwMjEzMzhaGA8yMTI2MTEwMTAyMTMzOFowFjEUMBIGA1UE\n"
    "AwwLU2lnbmVkIFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASUTITlcOPk\n"
    "njZnOFS1lwCol/8IoNaXmd+JRVjrNlySPE3lkuXG7/3EHWyhRC+ovwQE/UFcSW5G\n"
    "1apcnSrOvLg4o0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAd\n"
    "BgNVHQ4EFgQUsmvNm80hd6OJreOVkyot/ZsrNMUwCgYIKoZIzj0EAwIDSQAwRgIh\n"
    "AObglYFMFf6YNyttvWQM2Cal9X47h7x51clEmFQ6AY6cAiEA5kxeh3DQslLuEhws\n"
    "KAp2JPBwjeyPrCMjI1trU8rL2Jo=\n"
    "-----END CERTIFICATE-----\n",
    NULL,
};

static const struct {
    const char **root; /* Trusted certificate */
    const char **untrusted; /* Untrusted certificate, or NULL */
    const char **crl; /* CRL to use, or NULL */
    unsigned long flags; /* Verification flags */
    int expected_err; /* X509_STORE_CTX error after verification */
} unsigned_anchors[] = {
    { unsigned_root, NULL, NULL, 0, X509_V_OK },
    { unsigned_root, NULL, NULL, X509_V_FLAG_CHECK_SS_SIGNATURE,
        X509_V_ERR_CERT_SIGNATURE_FAILURE },
    { unsigned_root, NULL, unsigned_root_crl,
        X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL, X509_V_OK },
    { unsigned_root, NULL, unsigned_root_crl,
        X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL
            | X509_V_FLAG_OCSP_RESP_CHECK | X509_V_FLAG_OCSP_RESP_CHECK_ALL,
        X509_V_OK },
    { unsigned_root_akid, NULL, NULL, 0, X509_V_OK },
    { unsigned_root_bad_akid, NULL, NULL, 0, X509_V_OK },
    { unsigned_root_akid_issuer, NULL, NULL, 0, X509_V_OK },
    { unsigned_root_akid_bad_serial, NULL, NULL, 0, X509_V_OK },
    { unsigned_root_akid_bad_issuer, NULL, NULL, 0, X509_V_OK },
    { unsigned_root_placeholder, NULL, NULL, 0, X509_V_OK },
    { unsigned_other_issuer, NULL, NULL, 0, X509_V_OK },
    { unsigned_other_issuer, NULL, NULL, X509_V_FLAG_PARTIAL_CHAIN, X509_V_OK },
    { unsigned_other_issuer, NULL, NULL, X509_V_FLAG_CHECK_SS_SIGNATURE,
        X509_V_ERR_CERT_SIGNATURE_FAILURE },
    { unsigned_other_issuer, NULL, NULL,
        X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_CHECK_SS_SIGNATURE,
        X509_V_ERR_CERT_SIGNATURE_FAILURE },
    { signed_root, unsigned_other_issuer, NULL, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY },
    { unsigned_root_tbs_alg, NULL, NULL, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT },
    { unsigned_root_outer_alg, NULL, NULL, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT },
    { unsigned_root_tbs_params, NULL, NULL, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT },
    { unsigned_root_outer_params, NULL, NULL, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT },
    { unsigned_root_both_params, NULL, NULL, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT },
    { unsigned_root_sig, NULL, NULL, 0,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT },
};

static int test_unsigned_anchor(int idx)
{
    X509 *ee = NULL;
    X509 *root = NULL;
    X509_CRL *crl = NULL;
    STACK_OF(X509) *trusted = NULL;
    STACK_OF(X509) *untrusted = NULL;
    STACK_OF(X509_CRL) *crls = NULL;
    X509_STORE_CTX *ctx = NULL;
    X509_VERIFY_PARAM *vpm;
    int ret = 0;

    if (!TEST_ptr(ee = X509_from_strings(unsigned_ee))
        || !TEST_ptr(trusted = sk_X509_new_null())
        || !TEST_ptr(untrusted = sk_X509_new_null())
        || !TEST_ptr(crls = sk_X509_CRL_new_null())
        || !TEST_ptr(root = X509_from_strings(unsigned_anchors[idx].root))
        || !TEST_true(sk_X509_push(trusted, root)))
        goto err;
    root = NULL;
    if (unsigned_anchors[idx].untrusted != NULL) {
        if (!TEST_ptr(root = X509_from_strings(unsigned_anchors[idx].untrusted))
            || !TEST_true(sk_X509_push(untrusted, root)))
            goto err;
        root = NULL;
    }
    if (unsigned_anchors[idx].crl != NULL) {
        if (!TEST_ptr(crl = CRL_from_strings(unsigned_anchors[idx].crl))
            || !TEST_true(sk_X509_CRL_push(crls, crl)))
            goto err;
        crl = NULL;
    }

    if (!TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, NULL, ee, untrusted)))
        goto err;
    X509_STORE_CTX_set0_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set0_crls(ctx, crls);
    vpm = X509_STORE_CTX_get0_param(ctx);
    if (!TEST_true(X509_VERIFY_PARAM_set_flags(vpm,
            X509_V_FLAG_NO_CHECK_TIME | unsigned_anchors[idx].flags)))
        goto err;

    if (!TEST_int_eq(X509_verify_cert(ctx),
            unsigned_anchors[idx].expected_err == X509_V_OK)
        || !TEST_int_eq(X509_STORE_CTX_get_error(ctx),
            unsigned_anchors[idx].expected_err))
        goto err;

    ret = 1;
err:
    X509_free(root);
    X509_CRL_free(crl);
    X509_free(ee);
    OSSL_STACK_OF_X509_free(trusted);
    OSSL_STACK_OF_X509_free(untrusted);
    sk_X509_CRL_pop_free(crls, X509_CRL_free);
    X509_STORE_CTX_free(ctx);
    return ret;
}

/* Set by unsigned_untrusted_cb() on X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE */
static int unsigned_leaf_signature_error;

/* Continues past every error, so that all of them are reported */
static int unsigned_untrusted_cb(int ok, X509_STORE_CTX *ctx)
{
    if (!ok
        && X509_STORE_CTX_get_error(ctx)
            == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE)
        unsigned_leaf_signature_error = 1;
    return 1;
}

/*
 * An unsigned certificate that is not in the trust store is not a trust
 * anchor, and its missing signature is reported.
 */
static int test_unsigned_untrusted(void)
{
    X509 *cert = NULL;
    STACK_OF(X509) *trusted = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    unsigned_leaf_signature_error = 0;
    if (!TEST_ptr(cert = X509_from_strings(unsigned_root))
        || !TEST_ptr(trusted = sk_X509_new_null())
        || !TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, NULL, cert, NULL)))
        goto err;
    X509_STORE_CTX_set0_trusted_stack(ctx, trusted);
    X509_STORE_CTX_set_verify_cb(ctx, unsigned_untrusted_cb);
    if (!TEST_true(X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx),
            X509_V_FLAG_NO_CHECK_TIME)))
        goto err;

    (void)X509_verify_cert(ctx);
    if (!TEST_true(unsigned_leaf_signature_error))
        goto err;

    ret = 1;
err:
    X509_free(cert);
    OSSL_STACK_OF_X509_free(trusted);
    X509_STORE_CTX_free(ctx);
    return ret;
}
#endif /* !defined(OPENSSL_NO_EC) */

OPT_TEST_DECLARE_USAGE("certs-dir\n")

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(certs_dir = test_get_argument(0)))
        return 0;

    if (!TEST_ptr(root_f = test_mk_file_path(certs_dir, "rootCA.pem"))
        || !TEST_ptr(roots_f = test_mk_file_path(certs_dir, "roots.pem"))
        || !TEST_ptr(untrusted_f = test_mk_file_path(certs_dir, "untrusted.pem"))
        || !TEST_ptr(bad_f = test_mk_file_path(certs_dir, "bad.pem"))
        || !TEST_ptr(req_f = test_mk_file_path(certs_dir, "sm2-csr.pem"))
        || !TEST_ptr(sroot_cert = test_mk_file_path(certs_dir, "sroot-cert.pem"))
        || !TEST_ptr(ca_cert = test_mk_file_path(certs_dir, "ca-cert.pem"))
        || !TEST_ptr(ee_cert = test_mk_file_path(certs_dir, "ee-cert.pem")))
        goto err;

    ADD_TEST(test_alt_chains_cert_forgery);
    ADD_TEST(test_store_ctx);
    ADD_TEST(test_distinguishing_id);
    ADD_TEST(test_req_distinguishing_id);
    ADD_TEST(test_self_signed_good);
    ADD_TEST(test_self_signed_bad);
    ADD_TEST(test_self_signed_error);
    ADD_TEST(test_store_ctx_default_libctx);
    ADD_TEST(test_store_ctx_empty_libctx);
    ADD_TEST(test_purpose_ssl_client);
    ADD_TEST(test_purpose_ssl_server);
    ADD_TEST(test_purpose_any);
    ADD_TEST(test_multiname_selfsigned);
    ADD_TEST(test_vpm_input_validation);
    ADD_TEST(test_vpm_copy_string_nul_term);
    ADD_ALL_TESTS(test_pathlen_chain, OSSL_NELEM(pathlen_chains));
#if !defined(OPENSSL_NO_EC)
    ADD_ALL_TESTS(test_unsigned_anchor, OSSL_NELEM(unsigned_anchors));
    ADD_TEST(test_unsigned_untrusted);
#endif /* !defined(OPENSSL_NO_EC) */
    return 1;
err:
    cleanup_tests();
    return 0;
}

void cleanup_tests(void)
{
    OPENSSL_free(root_f);
    OPENSSL_free(roots_f);
    OPENSSL_free(untrusted_f);
    OPENSSL_free(bad_f);
    OPENSSL_free(req_f);
    OPENSSL_free(sroot_cert);
    OPENSSL_free(ca_cert);
    OPENSSL_free(ee_cert);
}
