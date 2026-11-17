/*
 * Copyright 2007-2021 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright Nokia 2007-2020
 * Copyright Siemens AG 2015-2020
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "helpers/cmp_testlib.h"
#include <openssl/cms.h>
#include "crypto/crmf/crmf_local.h"

typedef struct test_fixture {
    const char *test_case_name;
    int expected;
    int central_key_test;
    int expect_unprotected_rejection;
    OSSL_CMP_SRV_CTX *srv_ctx;
    OSSL_CMP_MSG *req;
    EVP_PKEY *client_key, *kga_key, *central_key;
    X509 *client_cert, *kga_cert;
} CMP_SRV_TEST_FIXTURE;

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *default_null_provider = NULL, *provider = NULL;
static OSSL_CMP_MSG *request = NULL;

static void tear_down(CMP_SRV_TEST_FIXTURE *fixture)
{
    OSSL_CMP_SRV_CTX_free(fixture->srv_ctx);
    if (fixture->req != request)
        OSSL_CMP_MSG_free(fixture->req);
    EVP_PKEY_free(fixture->client_key);
    EVP_PKEY_free(fixture->kga_key);
    EVP_PKEY_free(fixture->central_key);
    X509_free(fixture->client_cert);
    X509_free(fixture->kga_cert);
    OPENSSL_free(fixture);
}

static CMP_SRV_TEST_FIXTURE *set_up(const char *const test_case_name)
{
    CMP_SRV_TEST_FIXTURE *fixture;

    if (!TEST_ptr(fixture = OPENSSL_zalloc(sizeof(*fixture))))
        return NULL;
    fixture->test_case_name = test_case_name;
    if (!TEST_ptr(fixture->srv_ctx = OSSL_CMP_SRV_CTX_new(libctx, NULL)))
        goto err;
    return fixture;

err:
    tear_down(fixture);
    return NULL;
}

static int dummy_errorCode = CMP_R_MULTIPLE_SAN_SOURCES; /* any reason code */

static OSSL_CMP_PKISI *process_cert_request(OSSL_CMP_SRV_CTX *srv_ctx,
    const OSSL_CMP_MSG *cert_req,
    int certReqId,
    const OSSL_CRMF_MSG *crm,
    const X509_REQ *p10cr,
    X509 **certOut,
    STACK_OF(X509) **chainOut,
    STACK_OF(X509) **caPubs)
{
    CMP_SRV_TEST_FIXTURE *fixture = OSSL_CMP_SRV_CTX_get0_custom_ctx(srv_ctx);

    if (fixture->central_key_test) {
        OSSL_CMP_CTX *ctx = OSSL_CMP_SRV_CTX_get0_cmp_ctx(srv_ctx);

        if (!ossl_cmp_ctx_set1_validatedPeerCert(ctx, fixture->kga_cert)
            || !OSSL_CMP_CTX_set1_cert(ctx, fixture->kga_cert)
            || !OSSL_CMP_CTX_set1_pkey(ctx, fixture->kga_key)
            || !X509_up_ref(fixture->client_cert))
            return NULL;
        *certOut = fixture->client_cert;
        return OSSL_CMP_STATUSINFO_new(OSSL_CMP_PKISTATUS_accepted, 0, NULL);
    }
    ERR_raise(ERR_LIB_CMP, dummy_errorCode);
    return NULL;
}

#ifndef OPENSSL_NO_CMS
static X509 *make_test_cert(EVP_PKEY *pkey, const X509_NAME *subject, long serial, int eku_nid)
{
    X509 *cert = NULL;
    EXTENDED_KEY_USAGE *eku = NULL;
    int ok = 0;

    if (!TEST_ptr(cert = X509_new_ex(libctx, NULL))
        || !TEST_true(X509_set_version(cert, X509_VERSION_3))
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(cert), serial))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(cert), 0))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(cert), 60 * 60 * 24))
        || !TEST_true(X509_set_pubkey(cert, pkey))
        || !TEST_true(X509_set_subject_name(cert, subject))
        || !TEST_true(X509_set_issuer_name(cert, subject)))
        goto end;
    if (eku_nid != NID_undef
        && (!TEST_ptr(eku = sk_ASN1_OBJECT_new_null())
            || !TEST_true(sk_ASN1_OBJECT_push(eku, OBJ_nid2obj(eku_nid)))
            || !TEST_int_eq(X509_add1_ext_i2d(cert, NID_ext_key_usage, eku, 0, 0), 1)))
        goto end;
    ok = TEST_int_gt(X509_sign(cert, pkey, EVP_sha256()), 0);

end:
    sk_ASN1_OBJECT_free(eku);
    if (!ok) {
        X509_free(cert);
        cert = NULL;
    }
    return cert;
}

static int prepare_central_keygen_request(CMP_SRV_TEST_FIXTURE *fixture, int unprotected_send)
{
    OSSL_CMP_CTX *client_ctx = NULL;
    OSSL_CRMF_MSG *crm;
    X509_NAME *subject = NULL;
    int ok = 0;

    if (!TEST_ptr(fixture->req = OSSL_CMP_MSG_dup(request))
        || !TEST_int_eq(OSSL_CMP_MSG_get_bodytype(fixture->req), OSSL_CMP_PKIBODY_CR)
        || !TEST_ptr(fixture->client_key = EVP_PKEY_Q_keygen(libctx, NULL, "RSA", 2048))
        || !TEST_ptr(fixture->kga_key = EVP_PKEY_Q_keygen(libctx, NULL, "RSA", 2048))
        || !TEST_ptr(fixture->central_key = EVP_PKEY_Q_keygen(libctx, NULL, "RSA", 2048))
        || !TEST_ptr(subject = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
            (const unsigned char *)"CMP client", -1, -1, 0))
        || !TEST_ptr(fixture->client_cert = make_test_cert(fixture->client_key, subject, 1, NID_undef))
        || !TEST_ptr(fixture->kga_cert = make_test_cert(fixture->kga_key, subject, 2, NID_cmKGA))
        || !TEST_true(ossl_cmp_hdr_set1_sender(fixture->req->header, subject)))
        goto end;

    crm = sk_OSSL_CRMF_MSG_value(fixture->req->body->value.cr, 0);
    if (!TEST_ptr(crm))
        goto end;
    X509_PUBKEY_free(crm->certReq->certTemplate->publicKey);
    crm->certReq->certTemplate->publicKey = NULL;
    OSSL_CRMF_POPO_free(crm->popo);
    crm->popo = NULL;
    ASN1_OCTET_STRING_free(fixture->req->header->senderKID);
    fixture->req->header->senderKID = NULL;
    OSSL_STACK_OF_X509_free(fixture->req->extraCerts);
    fixture->req->extraCerts = NULL;

    if (!TEST_ptr(client_ctx = OSSL_CMP_CTX_new(libctx, NULL))
        || !TEST_true(OSSL_CMP_CTX_set_option(client_ctx,
            OSSL_CMP_OPT_UNPROTECTED_SEND, unprotected_send))
        || !TEST_true(OSSL_CMP_CTX_set1_cert(client_ctx, fixture->client_cert))
        || !TEST_true(OSSL_CMP_CTX_set1_pkey(client_ctx, fixture->client_key))
        || !TEST_true(OSSL_CMP_CTX_set1_referenceValue(client_ctx,
            (const unsigned char *)"client", 6))
        || !TEST_true(ossl_cmp_msg_protect(client_ctx, fixture->req)))
        goto end;

    ok = 1;
end:
    OSSL_CMP_CTX_free(client_ctx);
    X509_NAME_free(subject);
    return ok;
}
#endif

static int check_error_rsp(const OSSL_CMP_MSG *rsp, int reason)
{
    OSSL_CMP_ERRORMSGCONTENT *errorContent;

    return TEST_int_eq(OSSL_CMP_MSG_get_bodytype(rsp), OSSL_CMP_PKIBODY_ERROR)
        && TEST_ptr(errorContent = rsp->body->value.error)
        && TEST_int_eq(ASN1_INTEGER_get(errorContent->errorCode),
            ERR_PACK(ERR_LIB_CMP, 0, reason));
}

static int execute_test_handle_request(CMP_SRV_TEST_FIXTURE *fixture)
{
    OSSL_CMP_SRV_CTX *ctx = fixture->srv_ctx;
    OSSL_CMP_CTX *client_ctx = NULL, *cmp_ctx;
    void *custom_ctx;
    OSSL_CMP_MSG *rsp = NULL;
    EVP_PKEY *central_key = NULL;
    int res = 0;

    if (!TEST_ptr(client_ctx = OSSL_CMP_CTX_new(libctx, NULL))
        || !TEST_true(OSSL_CMP_CTX_set_transfer_cb_arg(client_ctx, ctx)))
        goto end;
    if (!TEST_true(OSSL_CMP_SRV_CTX_init(ctx, fixture, process_cert_request,
            NULL, NULL, NULL, NULL, NULL))
        || !TEST_true(OSSL_CMP_SRV_CTX_init_trans(ctx, NULL, NULL))
        || !TEST_ptr(custom_ctx = OSSL_CMP_SRV_CTX_get0_custom_ctx(ctx))
        || !TEST_true(custom_ctx == fixture))
        goto end;
    if (!TEST_true(OSSL_CMP_SRV_CTX_set_send_unprotected_errors(ctx, 0))
        || !TEST_true(OSSL_CMP_SRV_CTX_set_accept_unprotected(ctx,
            fixture->expect_unprotected_rejection))
        || !TEST_true(OSSL_CMP_SRV_CTX_set_accept_raverified(ctx, 1))
        || !TEST_true(OSSL_CMP_SRV_CTX_set_grant_implicit_confirm(ctx, 1)))
        goto end;
    if (!TEST_ptr(cmp_ctx = OSSL_CMP_SRV_CTX_get0_cmp_ctx(ctx))
        || !OSSL_CMP_CTX_set1_referenceValue(cmp_ctx,
            (unsigned char *)"server", 6)
        || !OSSL_CMP_CTX_set1_secretValue(cmp_ctx, (unsigned char *)"1234", 4))
        goto end;

    if (fixture->central_key_test) {
        if (!TEST_ptr(central_key = EVP_PKEY_dup(fixture->central_key))
            || !TEST_true(OSSL_CMP_CTX_set0_newPkey(cmp_ctx, 1, central_key)))
            goto end;
        central_key = NULL;
        if (!TEST_true(OSSL_CMP_CTX_set1_srvCert(cmp_ctx, fixture->client_cert)))
            goto end;
    }

    if (!TEST_ptr(rsp = OSSL_CMP_CTX_server_perform(client_ctx, fixture->req)))
        goto end;
    if (fixture->expect_unprotected_rejection) {
        res = check_error_rsp(rsp, CMP_R_MISSING_PROTECTION);
        goto end;
    }
    if (fixture->central_key_test) {
#ifndef OPENSSL_NO_CMS
        OSSL_CMP_CERTRESPONSE *cert_resp;
        OSSL_CRMF_ENCRYPTEDKEY *encrypted_key;
        X509_STORE *kga_trust = NULL;
        EVP_PKEY *decrypted_key = NULL;

        if (!TEST_int_eq(OSSL_CMP_MSG_get_bodytype(rsp), OSSL_CMP_PKIBODY_CP)
            || !TEST_ptr(cert_resp = ossl_cmp_certrepmessage_get0_certresponse(
                             rsp->body->value.cp, OSSL_CMP_CERTREQID))
            || !TEST_ptr(cert_resp->certifiedKeyPair)
            || !TEST_ptr(encrypted_key = cert_resp->certifiedKeyPair->privateKey)
            || !TEST_int_eq(encrypted_key->type,
                OSSL_CRMF_ENCRYPTEDKEY_ENVELOPEDDATA)
            || !TEST_ptr(kga_trust = X509_STORE_new())
            || !TEST_true(X509_STORE_add_cert(kga_trust, fixture->kga_cert)))
            goto central_key_end;
        /* decrypt using the client key, check the KGA signature, and decode the key */
        if (TEST_ptr(decrypted_key = OSSL_CRMF_ENCRYPTEDKEY_get1_pkey(encrypted_key, kga_trust,
                         NULL, fixture->client_key, fixture->client_cert, NULL, libctx, NULL)))
            /* must be the generated key, not, e.g., the KGA signing key */
            res = TEST_int_eq(EVP_PKEY_eq(decrypted_key, fixture->central_key), 1);
    central_key_end:
        EVP_PKEY_free(decrypted_key);
        X509_STORE_free(kga_trust);
        goto end;
#else
        TEST_error("central key encryption requires CMS support");
        goto end;
#endif
    }

    res = check_error_rsp(rsp, dummy_errorCode);

end:
    OSSL_CMP_MSG_free(rsp);
    OSSL_CMP_CTX_free(client_ctx);
    EVP_PKEY_free(central_key);
    return res;
}

static int test_handle_request(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = request;
    fixture->expected = 1;
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

#ifndef OPENSSL_NO_CMS
static int test_central_key_encryption_uses_initial_client_cert(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    if (OSSL_PROVIDER_available(libctx, "fips")) {
        tear_down(fixture);
        return TEST_skip("FIPS does not allow RSA key transport with PKCS#1 v1.5 padding");
    }
    fixture->central_key_test = 1;
    if (!TEST_true(prepare_central_keygen_request(fixture, 0))) {
        tear_down(fixture);
        return 0;
    }
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

static int test_central_keygen_rejects_unprotected_request(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->central_key_test = 1;
    fixture->expect_unprotected_rejection = 1;
    if (!TEST_true(prepare_central_keygen_request(fixture, 1))) {
        tear_down(fixture);
        return 0;
    }
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}
#endif

void cleanup_tests(void)
{
    OSSL_CMP_MSG_free(request);
    OSSL_PROVIDER_unload(default_null_provider);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(libctx);
    return;
}

#define USAGE \
    "CR_protected_PBM_1234.der module_name [module_conf_file]\n"
OPT_TEST_DECLARE_USAGE(USAGE)

int setup_tests(void)
{
    const char *request_f;

    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(request_f = test_get_argument(0))) {
        TEST_error("usage: cmp_server_test %s", USAGE);
        return 0;
    }

    if (!test_arg_libctx(&libctx, &default_null_provider, &provider, 1, USAGE))
        return 0;

    if (!TEST_ptr(request = load_pkimsg(request_f, libctx))) {
        cleanup_tests();
        return 0;
    }

    /*
     * this (indirectly) calls
     * OSSL_CMP_SRV_CTX_new(),
     * OSSL_CMP_SRV_CTX_free(),
     * OSSL_CMP_CTX_server_perform(),
     * OSSL_CMP_SRV_process_request(),
     * OSSL_CMP_SRV_CTX_init(),
     * OSSL_CMP_SRV_CTX_get0_cmp_ctx(),
     * OSSL_CMP_SRV_CTX_get0_custom_ctx(),
     * OSSL_CMP_SRV_CTX_set_send_unprotected_errors(),
     * OSSL_CMP_SRV_CTX_set_accept_unprotected(),
     * OSSL_CMP_SRV_CTX_set_accept_raverified(), and
     * OSSL_CMP_SRV_CTX_set_grant_implicit_confirm()
     */
    ADD_TEST(test_handle_request);
#ifndef OPENSSL_NO_CMS
    ADD_TEST(test_central_key_encryption_uses_initial_client_cert);
    ADD_TEST(test_central_keygen_rejects_unprotected_request);
#endif
    return 1;
}
