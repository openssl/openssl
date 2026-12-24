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

typedef enum {
    PROT_NONE,
    PROT_PBM,
    PROT_SIG
} PROTECTION;

typedef struct test_fixture {
    const char *test_case_name;
    int expected;
    OSSL_CMP_SRV_CTX *srv_ctx;
    OSSL_CMP_MSG *req;
    const char *srv_secret; /* secret for server-side PBM */
    int srv_sig; /* whether the server has cert and key for signing */
    int accept_unprotected;
    int expected_reason; /* of the error response */
    PROTECTION expected_protection; /* of the error response */
} CMP_SRV_TEST_FIXTURE;

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *default_null_provider = NULL, *provider = NULL;
static OSSL_CMP_MSG *request = NULL; /* protected using PBM with secret "1234" */
static OSSL_CMP_MSG *unprotected_request = NULL;
static OSSL_CMP_MSG *signed_request = NULL; /* using server_key and server_cert */
static OSSL_CMP_MSG *non_dn_sender_request = NULL;
static EVP_PKEY *server_key = NULL;
static X509 *server_cert = NULL;

static int dummy_errorCode = CMP_R_MULTIPLE_SAN_SOURCES; /* any reason code */

static void tear_down(CMP_SRV_TEST_FIXTURE *fixture)
{
    OSSL_CMP_SRV_CTX_free(fixture->srv_ctx);
    OPENSSL_free(fixture);
}

static CMP_SRV_TEST_FIXTURE *set_up(const char *const test_case_name)
{
    CMP_SRV_TEST_FIXTURE *fixture;

    if (!TEST_ptr(fixture = OPENSSL_zalloc(sizeof(*fixture))))
        return NULL;
    fixture->test_case_name = test_case_name;
    fixture->srv_secret = "1234";
    fixture->expected_reason = dummy_errorCode;
    fixture->expected_protection = PROT_PBM;
    if (!TEST_ptr(fixture->srv_ctx = OSSL_CMP_SRV_CTX_new(libctx, NULL)))
        goto err;
    return fixture;

err:
    tear_down(fixture);
    return NULL;
}

static OSSL_CMP_PKISI *process_cert_request(OSSL_CMP_SRV_CTX *srv_ctx,
    const OSSL_CMP_MSG *cert_req,
    int certReqId,
    const OSSL_CRMF_MSG *crm,
    const X509_REQ *p10cr,
    X509 **certOut,
    STACK_OF(X509) **chainOut,
    STACK_OF(X509) **caPubs)
{
    ERR_raise(ERR_LIB_CMP, dummy_errorCode);
    return NULL;
}

static int check_protection(const OSSL_CMP_MSG *msg, PROTECTION expected)
{
    const X509_ALGOR *alg = msg->header->protectionAlg;

    switch (expected) {
    case PROT_NONE:
        return TEST_ptr_null(alg) && TEST_ptr_null(msg->protection);
    case PROT_PBM:
        return TEST_ptr(alg) && TEST_ptr(msg->protection)
            && TEST_int_eq(OBJ_obj2nid(alg->algorithm), NID_id_PasswordBasedMAC);
    case PROT_SIG:
        return TEST_ptr(alg) && TEST_ptr(msg->protection)
            && TEST_int_ne(OBJ_obj2nid(alg->algorithm), NID_id_PasswordBasedMAC);
    }
    return 0;
}

static int execute_test_handle_request(CMP_SRV_TEST_FIXTURE *fixture)
{
    OSSL_CMP_SRV_CTX *ctx = fixture->srv_ctx;
    OSSL_CMP_CTX *client_ctx;
    OSSL_CMP_CTX *cmp_ctx;
    char *dummy_custom_ctx = "@test_dummy", *custom_ctx;
    OSSL_CMP_MSG *rsp = NULL;
    OSSL_CMP_ERRORMSGCONTENT *errorContent;
    int res = 0;

    if (!TEST_ptr(client_ctx = OSSL_CMP_CTX_new(libctx, NULL))
        || !TEST_true(OSSL_CMP_CTX_set_transfer_cb_arg(client_ctx, ctx)))
        goto end;

    if (!TEST_true(OSSL_CMP_SRV_CTX_init(ctx, dummy_custom_ctx,
            process_cert_request, NULL, NULL,
            NULL, NULL, NULL))
        || !TEST_true(OSSL_CMP_SRV_CTX_init_trans(ctx, NULL, NULL))
        || !TEST_ptr(custom_ctx = OSSL_CMP_SRV_CTX_get0_custom_ctx(ctx))
        || !TEST_int_eq(strcmp(custom_ctx, dummy_custom_ctx), 0))
        goto end;

    if (!TEST_true(OSSL_CMP_SRV_CTX_set_send_unprotected_errors(ctx, 0))
        || !TEST_true(OSSL_CMP_SRV_CTX_set_accept_unprotected(ctx, fixture->accept_unprotected))
        || !TEST_true(OSSL_CMP_SRV_CTX_set_accept_raverified(ctx, 1))
        || !TEST_true(OSSL_CMP_SRV_CTX_set_grant_implicit_confirm(ctx, 1)))
        goto end;

    if (!TEST_ptr(cmp_ctx = OSSL_CMP_SRV_CTX_get0_cmp_ctx(ctx))
        || !OSSL_CMP_CTX_set1_referenceValue(cmp_ctx,
            (unsigned char *)"server", 6)
        || !OSSL_CMP_CTX_set1_secretValue(cmp_ctx, (unsigned char *)fixture->srv_secret,
            (int)strlen(fixture->srv_secret)))
        goto end;
    if ((fixture->srv_sig
            && (!TEST_true(OSSL_CMP_CTX_set1_cert(cmp_ctx, server_cert))
                || !TEST_true(OSSL_CMP_CTX_set1_pkey(cmp_ctx, server_key))))
        || (fixture->req == signed_request /* the signer cert must be trusted */
            && !TEST_true(OSSL_CMP_CTX_set1_srvCert(cmp_ctx, server_cert))))
        goto end;

    if (!TEST_ptr(rsp = OSSL_CMP_CTX_server_perform(client_ctx, fixture->req))
        || !TEST_int_eq(OSSL_CMP_MSG_get_bodytype(rsp),
            OSSL_CMP_PKIBODY_ERROR)
        || !TEST_ptr(errorContent = rsp->body->value.error)
        || !TEST_int_eq(ASN1_INTEGER_get(errorContent->errorCode),
            ERR_PACK(ERR_LIB_CMP, 0, fixture->expected_reason))
        || !check_protection(rsp, fixture->expected_protection))
        goto end;

    res = 1;

end:
    OSSL_CMP_MSG_free(rsp);
    OSSL_CMP_CTX_free(client_ctx);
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

static int test_handle_request_with_sig_credentials(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = request;
    fixture->srv_sig = 1;
    /* response protection follows the PBM-based request protection */
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

static int test_handle_unprotected_request(int srv_sig)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = unprotected_request;
    fixture->srv_sig = srv_sig;
    fixture->accept_unprotected = 1;
    /* no PBM-based response to unprotected request */
    fixture->expected_protection = srv_sig ? PROT_SIG : PROT_NONE;
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

static int test_handle_signed_request(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = signed_request;
    fixture->srv_sig = 1;
    /* response protection follows the signature-based request protection */
    fixture->expected_protection = PROT_SIG;
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

static int test_handle_unprotected_request_not_accepted(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = unprotected_request;
    fixture->srv_sig = 1;
    fixture->expected_reason = CMP_R_MISSING_PROTECTION;
    fixture->expected_protection = PROT_NONE; /* despite signing credentials */
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

static int test_handle_request_wrong_secret(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = request;
    fixture->srv_secret = "wrong";
    fixture->srv_sig = 1;
    fixture->expected_reason = CMP_R_WRONG_PBM_VALUE;
    fixture->expected_protection = PROT_NONE; /* despite signing credentials */
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

static int test_handle_request_wrong_secret_accepted(int srv_sig)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = request;
    fixture->srv_secret = "wrong";
    fixture->srv_sig = srv_sig;
    fixture->accept_unprotected = 1;
    /* the error queue still contains the error from validating the protection */
    fixture->expected_reason = CMP_R_WRONG_PBM_VALUE;
    /* no PBM-based response to request with invalid protection */
    fixture->expected_protection = srv_sig ? PROT_SIG : PROT_NONE;
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

/* rejected before its protection is checked */
static int test_handle_request_non_dn_sender(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = non_dn_sender_request;
    fixture->expected_reason = CMP_R_SENDER_GENERALNAME_TYPE_NOT_SUPPORTED;
    fixture->expected_protection = PROT_NONE; /* despite available secret */
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

/* rejected by ossl_cmp_msg_check_update() before checking protection */
static int test_handle_request_unexpected_sender(void)
{
    SETUP_TEST_FIXTURE(CMP_SRV_TEST_FIXTURE, set_up);
    fixture->req = request;
    fixture->expected_reason = CMP_R_UNEXPECTED_SENDER;
    fixture->expected_protection = PROT_NONE; /* despite available secret */
    if (!TEST_true(OSSL_CMP_CTX_set1_expected_sender(OSSL_CMP_SRV_CTX_get0_cmp_ctx(fixture->srv_ctx),
            X509_get_subject_name(server_cert)))) {
        tear_down(fixture);
        fixture = NULL;
    }
    EXECUTE_TEST(execute_test_handle_request, tear_down);
    return result;
}

void cleanup_tests(void)
{
    OSSL_CMP_MSG_free(request);
    OSSL_CMP_MSG_free(unprotected_request);
    OSSL_CMP_MSG_free(signed_request);
    OSSL_CMP_MSG_free(non_dn_sender_request);
    EVP_PKEY_free(server_key);
    X509_free(server_cert);
    OSSL_PROVIDER_unload(default_null_provider);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(libctx);
    return;
}

#define USAGE \
    "CR_protected_PBM_1234.der server.key server.crt module_name [module_conf_file]\n"
OPT_TEST_DECLARE_USAGE(USAGE)

static OSSL_CMP_MSG *create_signed_request(void)
{
    OSSL_CMP_CTX *ctx;
    OSSL_CMP_MSG *msg = NULL;

    if (!TEST_ptr(ctx = OSSL_CMP_CTX_new(libctx, NULL))
        || !TEST_true(OSSL_CMP_CTX_set1_cert(ctx, server_cert))
        || !TEST_true(OSSL_CMP_CTX_set1_pkey(ctx, server_key))
        || !TEST_ptr(msg = OSSL_CMP_MSG_dup(request))
        || !TEST_true(X509_NAME_set(&msg->header->sender->d.directoryName,
            X509_get_subject_name(server_cert)))
        /* re-protects msg using server_key and server_cert */
        || !TEST_true(OSSL_CMP_MSG_update_transactionID(ctx, msg))) {
        OSSL_CMP_MSG_free(msg);
        msg = NULL;
    }
    OSSL_CMP_CTX_free(ctx);
    return msg;
}

static OSSL_CMP_MSG *create_non_dn_sender_request(void)
{
    OSSL_CMP_MSG *msg;
    ASN1_IA5STRING *dns = NULL;

    if (!TEST_ptr(msg = OSSL_CMP_MSG_dup(request))
        || !TEST_ptr(dns = ASN1_IA5STRING_new())
        || !TEST_true(ASN1_STRING_set1_string(dns, "example.com"))) {
        ASN1_IA5STRING_free(dns);
        OSSL_CMP_MSG_free(msg);
        return NULL;
    }
    X509_NAME_free(msg->header->sender->d.directoryName);
    GENERAL_NAME_set0_value(msg->header->sender, GEN_DNS, dns);
    return msg;
}

int setup_tests(void)
{
    const char *request_f, *server_key_f, *server_cert_f;

    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(request_f = test_get_argument(0))
        || !TEST_ptr(server_key_f = test_get_argument(1))
        || !TEST_ptr(server_cert_f = test_get_argument(2))) {
        TEST_error("usage: cmp_server_test %s", USAGE);
        return 0;
    }

    if (!test_arg_libctx(&libctx, &default_null_provider, &provider, 3, USAGE))
        return 0;

    if (!TEST_ptr(request = load_pkimsg(request_f, libctx))
        || !TEST_ptr(server_key = load_pkey_pem(server_key_f, libctx))
        || !TEST_ptr(server_cert = load_cert_pem(server_cert_f, libctx))
        || !TEST_ptr(unprotected_request = OSSL_CMP_MSG_dup(request))
        || !TEST_ptr(signed_request = create_signed_request())
        || !TEST_ptr(non_dn_sender_request = create_non_dn_sender_request())) {
        cleanup_tests();
        return 0;
    }
    X509_ALGOR_free(unprotected_request->header->protectionAlg);
    unprotected_request->header->protectionAlg = NULL;
    ASN1_BIT_STRING_free(unprotected_request->protection);
    unprotected_request->protection = NULL;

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
    ADD_TEST(test_handle_request_with_sig_credentials);
    ADD_ALL_TESTS(test_handle_unprotected_request, 2);
    ADD_TEST(test_handle_signed_request);
    ADD_TEST(test_handle_unprotected_request_not_accepted);
    ADD_TEST(test_handle_request_wrong_secret);
    ADD_ALL_TESTS(test_handle_request_wrong_secret_accepted, 2);
    ADD_TEST(test_handle_request_non_dn_sender);
    ADD_TEST(test_handle_request_unexpected_sender);
    return 1;
}
