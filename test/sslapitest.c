/*
 * Copyright 2016-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * We need access to the deprecated low level HMAC APIs for legacy purposes
 * when the deprecated calls are not hidden
 */
#ifndef OPENSSL_NO_DEPRECATED_3_0
#define OPENSSL_SUPPRESS_DEPRECATED
#endif

#include <stdio.h>
#include <string.h>

#include <openssl/opensslconf.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/ocsp.h>
#include <openssl/srp.h>
#include <openssl/txt_db.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/core_dispatch.h>
#include <openssl/provider.h>
#include <openssl/param_build.h>
#include <openssl/x509v3.h>
#include <openssl/dh.h>

#include "helpers/ssltestlib.h"
#include "testutil.h"
#include "testutil/output.h"
#include "internal/nelem.h"
#include "internal/tlsgroups.h"
#include "internal/ktls.h"
#include "internal/ssl_unwrap.h"
#include "../ssl/ssl_local.h"
#include "../ssl/statem/statem_local.h"
#include "../ssl/record/methods/recmethod_local.h"
#include "filterprov.h"

/*
 * PSK pre binder overhead =
 *  2 bytes for TLSEXT_TYPE_psk
 *  2 bytes for extension length
 *  2 bytes for identities list length
 *  2 bytes for identity length
 *  4 bytes for obfuscated_ticket_age
 *  2 bytes for binder list length
 *  1 byte for binder length
 * The above excludes the number of bytes for the identity itself and the
 * subsequent binder bytes
 */
#define PSK_PRE_BINDER_OVERHEAD (2 + 2 + 2 + 2 + 4 + 2 + 1)
/* Each further identity adds its identity length and obfuscated_ticket_age */
#define PSK_IDENTITY_OVERHEAD (2 + 4)
#define PSK_BINDERS_LIST_LEN_BYTES 2
#define PSK_BINDER_LEN_BYTES 1
/*
 * Initial packet buffer length in test_psk_binder_growth(): the first binder
 * ends exactly here, so allocating the second one must grow the buffer.
 */
#define PSK_GROWTH_BUFLEN 256

#undef OSSL_NO_USABLE_TLS1_3
#if defined(OPENSSL_NO_TLS1_3) \
    || (defined(OPENSSL_NO_EC) && defined(OPENSSL_NO_DH))
/*
 * If we don't have ec or dh then there are no built-in groups that are usable
 * with TLSv1.3
 */
#define OSSL_NO_USABLE_TLS1_3
#endif

#undef OSSL_NO_USABLE_DTLS1_3
#if defined(OPENSSL_NO_DTLS1_3) \
    || (defined(OPENSSL_NO_EC) && defined(OPENSSL_NO_DH))
/*
 * If we don't have ec or dh then there are no built-in groups that are usable
 * with DTLSv1.3
 */
#define OSSL_NO_USABLE_DTLS1_3
#endif

/* Defined in tls-provider.c */
int tls_provider_init(const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH *in,
    const OSSL_DISPATCH **out,
    void **provctx);

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *defctxnull = NULL;

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)

static SSL_SESSION *clientpsk = NULL;
static SSL_SESSION *serverpsk = NULL;
static const char *pskid = "Identity";
static const char *srvid;

static int use_session_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
    size_t *idlen, SSL_SESSION **sess);
static int find_session_cb(SSL *ssl, const unsigned char *identity,
    size_t identity_len, SSL_SESSION **sess);

static int use_session_cb_cnt = 0;
static int find_session_cb_cnt = 0;
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3)
static int end_of_early_data = 0;
#endif

#ifndef OPENSSL_NO_OCSP
static int test_tlsext_status_type(void);
#ifndef OSSL_NO_USABLE_TLS1_3
static int test_tlsext_status_type_multi(void);
#endif
#endif

static char *certsdir = NULL;
static char *cert = NULL;
static char *privkey = NULL;
static char *cert2 = NULL;
static char *privkey2 = NULL;
static char *cert1024 = NULL;
static char *privkey1024 = NULL;
static char *cert3072 = NULL;
static char *privkey3072 = NULL;
static char *cert4096 = NULL;
static char *privkey4096 = NULL;
static char *cert8192 = NULL;
static char *privkey8192 = NULL;
static char *srpvfile = NULL;
static char *tmpfilename = NULL;
static char *dhfile = NULL;
static char *datadir = NULL;

static int is_fips = 0;
static int fips_ems_check = 0;

#define LOG_BUFFER_SIZE 2048
static char server_log_buffer[LOG_BUFFER_SIZE + 1] = { 0 };
static size_t server_log_buffer_index = 0;
static char client_log_buffer[LOG_BUFFER_SIZE + 1] = { 0 };
static size_t client_log_buffer_index = 0;
static int error_writing_log = 0;

#ifndef OPENSSL_NO_OCSP
static int ocsp_server_called = 0;
static int ocsp_client_called = 0;
static int ocsp_verify_error = X509_V_OK;
#ifndef OSSL_NO_USABLE_TLS1_3
static int ocsp_verify_cb_called = 0;
#endif
static int cdummyarg = 1;
static X509 *ocspcert = NULL;
static const char *ocsp_signer_key = "subinterCA.key";
static const char *ocsp_signer_cert = "subinterCA.pem";
#endif

#define CLIENT_VERSION_LEN 2

/* The ssltrace test assumes some options are switched on/off */
#if !defined(OPENSSL_NO_SSL_TRACE)                                \
    && defined(OPENSSL_NO_BROTLI) && defined(OPENSSL_NO_ZSTD)     \
    && !defined(OPENSSL_NO_ECX) && !defined(OPENSSL_NO_DH)        \
    && !defined(OPENSSL_NO_ML_DSA) && !defined(OPENSSL_NO_ML_KEM) \
    && !defined(OPENSSL_NO_SLH_DSA)                               \
    && !defined(OPENSSL_NO_TLS1_3) && !defined(OPENSSL_NO_SM2)
#define DO_SSL_TRACE_TEST
#endif

/*
 * This structure is used to validate that the correct number of log messages
 * of various types are emitted when emitting secret logs.
 */
struct sslapitest_log_counts {
    unsigned int rsa_key_exchange_count;
    unsigned int master_secret_count;
    unsigned int client_early_secret_count;
    unsigned int client_handshake_secret_count;
    unsigned int server_handshake_secret_count;
    unsigned int client_application_secret_count;
    unsigned int server_application_secret_count;
    unsigned int early_exporter_secret_count;
    unsigned int exporter_secret_count;
};

static int hostname_cb(SSL *s, int *al, void *arg)
{
    const char *hostname = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);

    if (hostname != NULL && (strcmp(hostname, "goodhost") == 0 || strcmp(hostname, "altgoodhost") == 0))
        return SSL_TLSEXT_ERR_OK;

    return SSL_TLSEXT_ERR_NOACK;
}

static void client_keylog_callback(const SSL *ssl, const char *line)
{
    int line_length = (int)strlen(line);

    /* If the log doesn't fit, error out. */
    if (client_log_buffer_index + line_length > sizeof(client_log_buffer) - 1) {
        TEST_info("Client log too full");
        error_writing_log = 1;
        return;
    }

    strcat(client_log_buffer, line);
    client_log_buffer_index += line_length;
    client_log_buffer[client_log_buffer_index++] = '\n';
}

static void server_keylog_callback(const SSL *ssl, const char *line)
{
    int line_length = (int)strlen(line);

    /* If the log doesn't fit, error out. */
    if (server_log_buffer_index + line_length > sizeof(server_log_buffer) - 1) {
        TEST_info("Server log too full");
        error_writing_log = 1;
        return;
    }

    strcat(server_log_buffer, line);
    server_log_buffer_index += line_length;
    server_log_buffer[server_log_buffer_index++] = '\n';
}

static int compare_hex_encoded_buffer(const char *hex_encoded,
    size_t hex_length,
    const uint8_t *raw,
    size_t raw_length)
{
    size_t i, j;
    char hexed[3];

    if (!TEST_size_t_eq(raw_length * 2, hex_length))
        return 1;

    for (i = j = 0; i < raw_length && j + 1 < hex_length; i++, j += 2) {
        snprintf(hexed, sizeof(hexed), "%02x", raw[i]);
        if (!TEST_int_eq(hexed[0], hex_encoded[j])
            || !TEST_int_eq(hexed[1], hex_encoded[j + 1]))
            return 1;
    }

    return 0;
}

static int test_keylog_output(char *buffer, const SSL *ssl,
    const SSL_SESSION *session,
    struct sslapitest_log_counts *expected)
{
    char *token = NULL;
    unsigned char actual_client_random[SSL3_RANDOM_SIZE] = { 0 };
    size_t client_random_size = SSL3_RANDOM_SIZE;
    unsigned char actual_master_key[SSL_MAX_MASTER_KEY_LENGTH] = { 0 };
    size_t master_key_size = SSL_MAX_MASTER_KEY_LENGTH;
    unsigned int rsa_key_exchange_count = 0;
    unsigned int master_secret_count = 0;
    unsigned int client_early_secret_count = 0;
    unsigned int client_handshake_secret_count = 0;
    unsigned int server_handshake_secret_count = 0;
    unsigned int client_application_secret_count = 0;
    unsigned int server_application_secret_count = 0;
    unsigned int early_exporter_secret_count = 0;
    unsigned int exporter_secret_count = 0;

    for (token = strtok(buffer, " \n"); token != NULL;
        token = strtok(NULL, " \n")) {
        if (strcmp(token, "RSA") == 0) {
            /*
             * Premaster secret. Tokens should be: 16 ASCII bytes of
             * hex-encoded encrypted secret, then the hex-encoded pre-master
             * secret.
             */
            if (!TEST_ptr(token = strtok(NULL, " \n")))
                return 0;
            if (!TEST_size_t_eq(strlen(token), 16))
                return 0;
            if (!TEST_ptr(token = strtok(NULL, " \n")))
                return 0;
            /*
             * We can't sensibly check the log because the premaster secret is
             * transient, and OpenSSL doesn't keep hold of it once the master
             * secret is generated.
             */
            rsa_key_exchange_count++;
        } else if (strcmp(token, "CLIENT_RANDOM") == 0) {
            /*
             * Master secret. Tokens should be: 64 ASCII bytes of hex-encoded
             * client random, then the hex-encoded master secret.
             */
            client_random_size = SSL_get_client_random(ssl,
                actual_client_random,
                SSL3_RANDOM_SIZE);
            if (!TEST_size_t_eq(client_random_size, SSL3_RANDOM_SIZE))
                return 0;

            if (!TEST_ptr(token = strtok(NULL, " \n")))
                return 0;
            if (!TEST_size_t_eq(strlen(token), 64))
                return 0;
            if (!TEST_false(compare_hex_encoded_buffer(token, 64,
                    actual_client_random,
                    client_random_size)))
                return 0;

            if (!TEST_ptr(token = strtok(NULL, " \n")))
                return 0;
            master_key_size = SSL_SESSION_get_master_key(session,
                actual_master_key,
                master_key_size);
            if (!TEST_size_t_ne(master_key_size, 0))
                return 0;
            if (!TEST_false(compare_hex_encoded_buffer(token, strlen(token),
                    actual_master_key,
                    master_key_size)))
                return 0;
            master_secret_count++;
        } else if (strcmp(token, "CLIENT_EARLY_TRAFFIC_SECRET") == 0
            || strcmp(token, "CLIENT_HANDSHAKE_TRAFFIC_SECRET") == 0
            || strcmp(token, "SERVER_HANDSHAKE_TRAFFIC_SECRET") == 0
            || strcmp(token, "CLIENT_TRAFFIC_SECRET_0") == 0
            || strcmp(token, "SERVER_TRAFFIC_SECRET_0") == 0
            || strcmp(token, "EARLY_EXPORTER_SECRET") == 0
            || strcmp(token, "EXPORTER_SECRET") == 0) {
            /*
             * TLSv1.3 secret. Tokens should be: 64 ASCII bytes of hex-encoded
             * client random, and then the hex-encoded secret. In this case,
             * we treat all of these secrets identically and then just
             * distinguish between them when counting what we saw.
             */
            if (strcmp(token, "CLIENT_EARLY_TRAFFIC_SECRET") == 0)
                client_early_secret_count++;
            else if (strcmp(token, "CLIENT_HANDSHAKE_TRAFFIC_SECRET") == 0)
                client_handshake_secret_count++;
            else if (strcmp(token, "SERVER_HANDSHAKE_TRAFFIC_SECRET") == 0)
                server_handshake_secret_count++;
            else if (strcmp(token, "CLIENT_TRAFFIC_SECRET_0") == 0)
                client_application_secret_count++;
            else if (strcmp(token, "SERVER_TRAFFIC_SECRET_0") == 0)
                server_application_secret_count++;
            else if (strcmp(token, "EARLY_EXPORTER_SECRET") == 0)
                early_exporter_secret_count++;
            else if (strcmp(token, "EXPORTER_SECRET") == 0)
                exporter_secret_count++;

            client_random_size = SSL_get_client_random(ssl,
                actual_client_random,
                SSL3_RANDOM_SIZE);
            if (!TEST_size_t_eq(client_random_size, SSL3_RANDOM_SIZE))
                return 0;

            if (!TEST_ptr(token = strtok(NULL, " \n")))
                return 0;
            if (!TEST_size_t_eq(strlen(token), 64))
                return 0;
            if (!TEST_false(compare_hex_encoded_buffer(token, 64,
                    actual_client_random,
                    client_random_size)))
                return 0;

            if (!TEST_ptr(token = strtok(NULL, " \n")))
                return 0;
        } else {
            TEST_info("Unexpected token %s\n", token);
            return 0;
        }
    }

    /* Got what we expected? */
    if (!TEST_size_t_eq(rsa_key_exchange_count,
            expected->rsa_key_exchange_count)
        || !TEST_size_t_eq(master_secret_count,
            expected->master_secret_count)
        || !TEST_size_t_eq(client_early_secret_count,
            expected->client_early_secret_count)
        || !TEST_size_t_eq(client_handshake_secret_count,
            expected->client_handshake_secret_count)
        || !TEST_size_t_eq(server_handshake_secret_count,
            expected->server_handshake_secret_count)
        || !TEST_size_t_eq(client_application_secret_count,
            expected->client_application_secret_count)
        || !TEST_size_t_eq(server_application_secret_count,
            expected->server_application_secret_count)
        || !TEST_size_t_eq(early_exporter_secret_count,
            expected->early_exporter_secret_count)
        || !TEST_size_t_eq(exporter_secret_count,
            expected->exporter_secret_count))
        return 0;
    return 1;
}

#if !defined(OPENSSL_NO_TLS1_2) || defined(OSSL_NO_USABLE_TLS1_3)
static int test_keylog(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    struct sslapitest_log_counts expected;

    /* Clean up logging space */
    memset(&expected, 0, sizeof(expected));
    memset(client_log_buffer, 0, sizeof(client_log_buffer));
    memset(server_log_buffer, 0, sizeof(server_log_buffer));
    client_log_buffer_index = 0;
    server_log_buffer_index = 0;
    error_writing_log = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        return 0;

    /* We cannot log the master secret for TLSv1.3, so we should forbid it. */
    SSL_CTX_set_options(cctx, SSL_OP_NO_TLSv1_3);
    SSL_CTX_set_options(sctx, SSL_OP_NO_TLSv1_3);

    /* We also want to ensure that we use RSA-based key exchange. */
    if (!TEST_true(SSL_CTX_set_cipher_list(cctx, "RSA")))
        goto end;

    if (!TEST_true(SSL_CTX_get_keylog_callback(cctx) == NULL)
        || !TEST_true(SSL_CTX_get_keylog_callback(sctx) == NULL))
        goto end;
    SSL_CTX_set_keylog_callback(cctx, client_keylog_callback);
    if (!TEST_true(SSL_CTX_get_keylog_callback(cctx)
            == client_keylog_callback))
        goto end;
    SSL_CTX_set_keylog_callback(sctx, server_keylog_callback);
    if (!TEST_true(SSL_CTX_get_keylog_callback(sctx)
            == server_keylog_callback))
        goto end;

    /* Now do a handshake and check that the logs have been written to. */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_false(error_writing_log)
        || !TEST_size_t_gt(client_log_buffer_index, 0)
        || !TEST_size_t_gt(server_log_buffer_index, 0))
        goto end;

    /*
     * Now we want to test that our output data was vaguely sensible. We
     * do that by using strtok and confirming that we have more or less the
     * data we expect. For both client and server, we expect to see one master
     * secret. The client should also see an RSA key exchange.
     */
    expected.rsa_key_exchange_count = 1;
    expected.master_secret_count = 1;
    if (!TEST_true(test_keylog_output(client_log_buffer, clientssl,
            SSL_get_session(clientssl), &expected)))
        goto end;

    expected.rsa_key_exchange_count = 0;
    if (!TEST_true(test_keylog_output(server_log_buffer, serverssl,
            SSL_get_session(serverssl), &expected)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
static int test_keylog_no_master_key(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *sess = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int vermin;
    int testresult = 0;
    struct sslapitest_log_counts expected;
    unsigned char buf[1];
    size_t readbytes, written;

    /* Clean up logging space */
    memset(&expected, 0, sizeof(expected));
    memset(client_log_buffer, 0, sizeof(client_log_buffer));
    memset(server_log_buffer, 0, sizeof(server_log_buffer));
    client_log_buffer_index = 0;
    server_log_buffer_index = 0;
    error_writing_log = 0;

    if (idx == 0) {
        /* Testing TLS */
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    } else {
        /* Testing DTLS */
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, 0,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_max_early_data(sctx,
            SSL3_RT_MAX_PLAIN_LENGTH)))
        return 0;

    if (!TEST_true(SSL_CTX_get_keylog_callback(cctx) == NULL)
        || !TEST_true(SSL_CTX_get_keylog_callback(sctx) == NULL))
        goto end;

    SSL_CTX_set_keylog_callback(cctx, client_keylog_callback);
    if (!TEST_true(SSL_CTX_get_keylog_callback(cctx)
            == client_keylog_callback))
        goto end;

    SSL_CTX_set_keylog_callback(sctx, server_keylog_callback);
    if (!TEST_true(SSL_CTX_get_keylog_callback(sctx)
            == server_keylog_callback))
        goto end;

    /* Now do a handshake and check that the logs have been written to. */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_false(error_writing_log))
        goto end;

    /*
     * Now we want to test that our output data was vaguely sensible. For this
     * test, we expect no CLIENT_RANDOM entry because it doesn't make sense for
     * TLSv1.3, but we do expect both client and server to emit keys.
     */
    expected.client_handshake_secret_count = 1;
    expected.server_handshake_secret_count = 1;
    expected.client_application_secret_count = 1;
    expected.server_application_secret_count = 1;
    expected.exporter_secret_count = 1;
    if (!TEST_true(test_keylog_output(client_log_buffer, clientssl,
            SSL_get_session(clientssl), &expected))
        || !TEST_true(test_keylog_output(server_log_buffer, serverssl,
            SSL_get_session(serverssl),
            &expected)))
        goto end;

    /* Terminate old session and resume with early data. */
    sess = SSL_get1_session(clientssl);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* Reset key log */
    memset(client_log_buffer, 0, sizeof(client_log_buffer));
    memset(server_log_buffer, 0, sizeof(server_log_buffer));
    client_log_buffer_index = 0;
    server_log_buffer_index = 0;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        /* Here writing 0 length early data is enough. */
        || !TEST_true(SSL_write_early_data(clientssl, NULL, 0, &written))
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_ERROR)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_ACCEPTED)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl)))
        goto end;

    /* In addition to the previous entries, expect early secrets. */
    expected.client_early_secret_count = 1;
    expected.early_exporter_secret_count = 1;
    if (!TEST_true(test_keylog_output(client_log_buffer, clientssl,
            SSL_get_session(clientssl), &expected))
        || !TEST_true(test_keylog_output(server_log_buffer, serverssl,
            SSL_get_session(serverssl),
            &expected)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif

static int verify_retry_cb(X509_STORE_CTX *ctx, void *arg)
{
    int res = X509_verify_cert(ctx);
    int idx = SSL_get_ex_data_X509_STORE_CTX_idx();
    SSL *ssl;

    /* this should not happen but check anyway */
    if (idx < 0
        || (ssl = X509_STORE_CTX_get_ex_data(ctx, idx)) == NULL)
        return 0;

    if (res == 0 && X509_STORE_CTX_get_error(ctx) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY)
        /* indicate SSL_ERROR_WANT_RETRY_VERIFY */
        return SSL_set_retry_verify(ssl);

    return res;
}

static int test_client_cert_verify_cb(void)
{
    /* server key, cert, chain, and root */
    char *skey = test_mk_file_path(certsdir, "leaf.key");
    char *leaf = test_mk_file_path(certsdir, "leaf.pem");
    char *int2 = test_mk_file_path(certsdir, "subinterCA.pem");
    char *int1 = test_mk_file_path(certsdir, "interCA.pem");
    char *root = test_mk_file_path(certsdir, "rootCA.pem");
    X509 *crt1 = NULL, *crt2 = NULL;
    STACK_OF(X509) *server_chain;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, NULL, NULL)))
        goto end;
    if (!TEST_int_eq(SSL_CTX_use_certificate_chain_file(sctx, leaf), 1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx, skey,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_check_private_key(sctx), 1))
        goto end;
    if (!TEST_true(SSL_CTX_load_verify_locations(cctx, root, NULL)))
        goto end;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_verify_callback(cctx, verify_retry_cb, NULL);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    /* attempt SSL_connect() with incomplete server chain */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_RETRY_VERIFY)))
        goto end;

    /* application provides intermediate certs needed to verify server cert */
    if (!TEST_ptr((crt1 = load_cert_pem(int1, libctx)))
        || !TEST_ptr((crt2 = load_cert_pem(int2, libctx)))
        || !TEST_ptr((server_chain = SSL_get_peer_cert_chain(clientssl))))
        goto end;
    /* add certs in reverse order to demonstrate real chain building */
    if (!TEST_true(sk_X509_push(server_chain, crt1)))
        goto end;
    crt1 = NULL;
    if (!TEST_true(sk_X509_push(server_chain, crt2)))
        goto end;
    crt2 = NULL;

    /* continue SSL_connect(), must now succeed with completed server chain */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    testresult = 1;

end:
    X509_free(crt1);
    X509_free(crt2);
    if (clientssl != NULL) {
        SSL_shutdown(clientssl);
        SSL_free(clientssl);
    }
    if (serverssl != NULL) {
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    OPENSSL_free(skey);
    OPENSSL_free(leaf);
    OPENSSL_free(int2);
    OPENSSL_free(int1);
    OPENSSL_free(root);

    return testresult;
}

static int server_retry_state;

static int server_verify_retry_cb(X509_STORE_CTX *ctx, void *arg)
{
    int idx = SSL_get_ex_data_X509_STORE_CTX_idx();
    SSL *ssl;

    (void)arg;

    if (idx < 0 || (ssl = X509_STORE_CTX_get_ex_data(ctx, idx)) == NULL)
        return 0;

    if (server_retry_state == 0) {
        /* First call: ask the state machine to pause and retry. */
        server_retry_state = 1;
        return SSL_set_retry_verify(ssl);
    }

    /* Second call (after the app supplied a verdict): accept. */
    server_retry_state = 2;
    return 1;
}

static int test_server_cert_verify_cb(void)
{
    char *skey = test_mk_file_path(certsdir, "leaf.key");
    char *leaf = test_mk_file_path(certsdir, "leaf.pem");
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");
    char *root = test_mk_file_path(certsdir, "rootCA.pem");
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

    server_retry_state = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, NULL, NULL)))
        goto end;

    /* Server needs its own cert/key for the TLS handshake. */
    if (!TEST_int_eq(SSL_CTX_use_certificate_chain_file(sctx, leaf_chain), 1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx, skey,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_check_private_key(sctx), 1))
        goto end;

    /* Server requests and verifies a client certificate via the retry cb. */
    SSL_CTX_set_verify(sctx,
        SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        NULL);
    SSL_CTX_set_cert_verify_callback(sctx, server_verify_retry_cb, NULL);

    /* Client presents its cert (leaf signed by interCA/rootCA). */
    if (!TEST_int_eq(SSL_CTX_use_certificate_file(cctx, leaf,
                         SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(cctx, skey,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_check_private_key(cctx), 1))
        goto end;
    /* Client trusts the server's root so it accepts the server cert. */
    if (!TEST_true(SSL_CTX_load_verify_locations(cctx, root, NULL)))
        goto end;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    /*
     * Driving the handshake the first time must surface
     * SSL_ERROR_WANT_RETRY_VERIFY (proving the server state machine actually
     * honored the callback's pause request rather than silently accepting -1).
     */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_RETRY_VERIFY)))
        goto end;
    if (!TEST_int_eq(server_retry_state, 1))
        goto end;

    /* Resuming the handshake must now complete cleanly. */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    if (!TEST_int_eq(server_retry_state, 2))
        goto end;

    testresult = 1;

end:
    if (clientssl != NULL) {
        SSL_shutdown(clientssl);
        SSL_free(clientssl);
    }
    if (serverssl != NULL) {
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(skey);
    OPENSSL_free(leaf);
    OPENSSL_free(leaf_chain);
    OPENSSL_free(root);
    return testresult;
}

/*
 * Same as test_server_cert_verify_cb() but with the client sending its
 * credentials as an RPK. Exercises tls_post_process_client_rpk() and the
 * SSL_set_retry_verify() pause on the server-side RPK code path.
 */
static int test_server_rpk_verify_cb(void)
{
    static const unsigned char cert_type_rpk[] = { TLSEXT_cert_type_rpk };
    char *skey = test_mk_file_path(certsdir, "leaf.key");
    char *leaf = test_mk_file_path(certsdir, "leaf.pem");
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

    server_retry_state = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, NULL, NULL)))
        goto end;

    /* Server needs its own cert/key for the TLS handshake. */
    if (!TEST_int_eq(SSL_CTX_use_certificate_chain_file(sctx, leaf_chain), 1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx, skey,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_check_private_key(sctx), 1))
        goto end;

    /* Server: require client auth as RPK, verify via retry callback. */
    if (!TEST_true(SSL_CTX_set1_client_cert_type(sctx, cert_type_rpk,
            sizeof(cert_type_rpk))))
        goto end;
    SSL_CTX_set_verify(sctx,
        SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        NULL);
    SSL_CTX_set_cert_verify_callback(sctx, server_verify_retry_cb, NULL);

    /* Client presents its cert as RPK. */
    if (!TEST_true(SSL_CTX_set1_client_cert_type(cctx, cert_type_rpk,
            sizeof(cert_type_rpk))))
        goto end;
    if (!TEST_int_eq(SSL_CTX_use_certificate_file(cctx, leaf,
                         SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(cctx, skey,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_check_private_key(cctx), 1))
        goto end;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    /* First drive: callback returns retry, handshake must surface it. */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_RETRY_VERIFY)))
        goto end;
    if (!TEST_int_eq(server_retry_state, 1))
        goto end;

    /* Resume: callback accepts, handshake completes. */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    if (!TEST_int_eq(server_retry_state, 2))
        goto end;

    /* Confirm the connection actually used raw public keys. */
    if (!TEST_ptr(SSL_get0_peer_rpk(serverssl)))
        goto end;

    testresult = 1;

end:
    if (clientssl != NULL) {
        SSL_shutdown(clientssl);
        SSL_free(clientssl);
    }
    if (serverssl != NULL) {
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(skey);
    OPENSSL_free(leaf);
    OPENSSL_free(leaf_chain);
    return testresult;
}

#ifndef OPENSSL_NO_TLS1_2
static void cert_request_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    const unsigned char *msg = buf;
    int *seen = arg;

    (void)version;
    (void)ssl;

    if (seen != NULL && write_p == 1 && content_type == SSL3_RT_HANDSHAKE
        && len >= SSL3_HM_HEADER_LENGTH
        && msg[0] == SSL3_MT_CERTIFICATE_REQUEST)
        *seen = 1;
}

/*
 * TLS 1.2 server that requests a client cert: after CertificateRequest,
 * inject a Certificate whose certificate_list is one valid entry plus
 * trailing garbage (tst 0: stray byte; tst 1: truncated entry header).
 * The server must reject with decode_error / SSL_R_CERT_LENGTH_MISMATCH.
 * That is the double-free path from 95dcb1b719 dropping "x = NULL;" after
 * sk_X509_push().  The protocol checks do not distinguish a configuration in
 * which the UAF remains silent; memory-safety tooling and enabled refcount
 * assertions catch it.
 */
static int test_malformed_client_cert_tail(int tst)
{
    char *skey = test_mk_file_path(certsdir, "leaf.key");
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");
    char *leaf = test_mk_file_path(certsdir, "leaf.pem");
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    X509 *crt = NULL;
    unsigned char *der = NULL, *body, *cp;
    unsigned char flight[16384];
    unsigned char rec[4096];
    static const unsigned char expected_alert[] = {
        SSL3_RT_ALERT, TLS1_2_VERSION_MAJOR, TLS1_2_VERSION_MINOR,
        0, 2, SSL3_AL_FATAL, TLS1_AD_DECODE_ERROR
    };
    size_t taillen = tst == 0 ? 1 : 3;
    size_t listlen, msglen, reclen, written = 0;
    int cert_request_seen = 0, derlen, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_2_VERSION, TLS1_2_VERSION,
            &sctx, &cctx, NULL, NULL)))
        goto end;

    /* The server needs its own credentials and must request a client cert */
    if (!TEST_int_eq(SSL_CTX_use_certificate_chain_file(sctx, leaf_chain), 1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx, skey,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_check_private_key(sctx), 1))
        goto end;
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    SSL_set_msg_callback(serverssl, cert_request_msg_cb);
    SSL_set_msg_callback_arg(serverssl, &cert_request_seen);

    /* The client emits ClientHello; the server consumes it and replies */
    ret = SSL_connect(clientssl);
    if (!TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_accept(serverssl);
    if (!TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Discard the server flight.  The message callback must have observed a
     * CertificateRequest, i.e. the server is now waiting for the client
     * Certificate that we are going to forge.  The client is never advanced
     * again.
     */
    while ((ret = BIO_read(SSL_get_rbio(clientssl), flight,
                (int)sizeof(flight)))
        > 0)
        continue;
    if (!TEST_true(cert_request_seen))
        goto end;

    /* Use a real, parseable certificate as the first (valid) list entry */
    if (!TEST_ptr(crt = load_cert_pem(leaf, libctx)))
        goto end;
    if (!TEST_int_gt(derlen = i2d_X509(crt, NULL), 0)
        || !TEST_ptr(der = OPENSSL_malloc(derlen)))
        goto end;
    cp = der;
    if (!TEST_int_eq(i2d_X509(crt, &cp), derlen))
        goto end;

    listlen = 3 + (size_t)derlen + taillen;
    if (!TEST_size_t_le(SSL3_RT_HEADER_LENGTH + SSL3_HM_HEADER_LENGTH
                + 3 + listlen,
            sizeof(rec)))
        goto end;

    /*
     * Craft the Certificate body:
     *   certificate_list<3> = [ len<3> DER(cert) ] [ trailing garbage ]
     * The garbage is inside the declared list length, so the parse loop
     * starts a second iteration and fails its loop-top length checks.
     */
    /* handshake message body starts after record and handshake headers */
    body = rec + SSL3_RT_HEADER_LENGTH + SSL3_HM_HEADER_LENGTH;
    cp = body;
    *cp++ = (unsigned char)(listlen >> 16);
    *cp++ = (unsigned char)(listlen >> 8);
    *cp++ = (unsigned char)listlen;
    *cp++ = (unsigned char)(derlen >> 16);
    *cp++ = (unsigned char)(derlen >> 8);
    *cp++ = (unsigned char)derlen;
    memcpy(cp, der, derlen);
    cp += derlen;
    if (tst == 0) {
        *cp++ = 0; /* one stray byte: PACKET_get_net_3() fails */
    } else {
        /* truncated entry header: declares 42 bytes, provides none */
        *cp++ = 0;
        *cp++ = 0;
        *cp++ = 42; /* PACKET_get_bytes() fails */
    }
    msglen = (size_t)(cp - body);

    /* handshake header: type 11 (certificate) + uint24 length */
    rec[SSL3_RT_HEADER_LENGTH] = SSL3_MT_CERTIFICATE;
    rec[SSL3_RT_HEADER_LENGTH + 1] = (unsigned char)(msglen >> 16);
    rec[SSL3_RT_HEADER_LENGTH + 2] = (unsigned char)(msglen >> 8);
    rec[SSL3_RT_HEADER_LENGTH + 3] = (unsigned char)msglen;

    /* TLSPlaintext header */
    reclen = msglen + SSL3_HM_HEADER_LENGTH;
    rec[0] = SSL3_RT_HANDSHAKE;
    rec[1] = TLS1_2_VERSION_MAJOR;
    rec[2] = TLS1_2_VERSION_MINOR;
    rec[3] = (unsigned char)(reclen >> 8);
    rec[4] = (unsigned char)reclen;
    reclen += SSL3_RT_HEADER_LENGTH;

    if (!TEST_true(BIO_write_ex(SSL_get_rbio(serverssl), rec, reclen,
            &written))
        || !TEST_size_t_eq(written, reclen))
        goto end;

    /* The protocol rejection is the same if the memory error remains silent. */
    ERR_clear_error();
    ret = SSL_accept(serverssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_CERT_LENGTH_MISMATCH))
        goto end;
    ERR_clear_error();

    /* The server must have sent us a fatal decode_error alert */
    ret = BIO_read(SSL_get_rbio(clientssl), flight, (int)sizeof(flight));
    if (!TEST_int_eq(ret, (int)sizeof(expected_alert))
        || !TEST_mem_eq(flight, ret, expected_alert,
            sizeof(expected_alert)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(crt);
    OPENSSL_free(der);
    OPENSSL_free(skey);
    OPENSSL_free(leaf_chain);
    OPENSSL_free(leaf);
    return testresult;
}
#endif /* OPENSSL_NO_TLS1_2 */

static int test_ssl_build_cert_chain(void)
{
    int ret = 0;
    SSL_CTX *ssl_ctx = NULL;
    SSL *ssl = NULL;
    char *skey = test_mk_file_path(certsdir, "leaf.key");
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");

    if (!TEST_ptr(ssl_ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method())))
        goto end;
    if (!TEST_ptr(ssl = SSL_new(ssl_ctx)))
        goto end;
    /* leaf_chain contains leaf + subinterCA + interCA + rootCA */
    if (!TEST_int_eq(SSL_use_certificate_chain_file(ssl, leaf_chain), 1)
        || !TEST_int_eq(SSL_use_PrivateKey_file(ssl, skey, SSL_FILETYPE_PEM), 1)
        || !TEST_int_eq(SSL_check_private_key(ssl), 1))
        goto end;
    if (!TEST_true(SSL_build_cert_chain(ssl, SSL_BUILD_CHAIN_FLAG_NO_ROOT | SSL_BUILD_CHAIN_FLAG_CHECK)))
        goto end;
    ret = 1;
end:
    SSL_free(ssl);
    SSL_CTX_free(ssl_ctx);
    OPENSSL_free(leaf_chain);
    OPENSSL_free(skey);
    return ret;
}

static int get_password_cb(char *buf, int size, int rw_flag, void *userdata)
{
    static const char pass[] = "testpass";

    if (!TEST_int_eq(size, PEM_BUFSIZE))
        return -1;

    memcpy(buf, pass, sizeof(pass) - 1);
    return sizeof(pass) - 1;
}

static int test_ssl_ctx_build_cert_chain(void)
{
    int ret = 0;
    SSL_CTX *ctx = NULL;
    char *skey = test_mk_file_path(certsdir, "leaf-encrypted.key");
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method())))
        goto end;
    SSL_CTX_set_default_passwd_cb(ctx, get_password_cb);
    /* leaf_chain contains leaf + subinterCA + interCA + rootCA */
    if (!TEST_int_eq(SSL_CTX_use_certificate_chain_file(ctx, leaf_chain), 1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(ctx, skey,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_check_private_key(ctx), 1))
        goto end;
    if (!TEST_true(SSL_CTX_build_cert_chain(ctx, SSL_BUILD_CHAIN_FLAG_NO_ROOT | SSL_BUILD_CHAIN_FLAG_CHECK)))
        goto end;
    ret = 1;
end:
    SSL_CTX_free(ctx);
    OPENSSL_free(leaf_chain);
    OPENSSL_free(skey);
    return ret;
}

#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
/* An absent credential must not invoke the verification callback. */
static int empty_client_cert_verify_cb(X509_STORE_CTX *ctx, void *arg)
{
    int *calls = arg;

    (*calls)++;
    return 0;
}

/* Optional X.509/RPK authentication, plus a no-request control per version. */
static const struct {
    int version, use_rpk, request_cert;
} empty_client_cert_tests[] = {
    { TLS1_2_VERSION, 0, 1 },
    { TLS1_2_VERSION, 1, 1 },
    { TLS1_3_VERSION, 0, 1 },
    { TLS1_3_VERSION, 1, 1 },
    { TLS1_2_VERSION, 0, 0 },
    { TLS1_3_VERSION, 0, 0 }
};

static int test_empty_client_certificate(int idx)
{
    static const unsigned char cert_type_rpk[] = { TLSEXT_cert_type_rpk };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int version = empty_client_cert_tests[idx].version;
    int request_cert = empty_client_cert_tests[idx].request_cert;
    long expected = X509_V_OK;
    int calls = 0, testresult = 0;

#ifdef OPENSSL_NO_TLS1_2
    if (version == TLS1_2_VERSION)
        return TEST_skip("TLS 1.2 is disabled");
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (version == TLS1_3_VERSION)
        return TEST_skip("TLS 1.3 is disabled");
#endif
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), version, version,
            &sctx, &cctx, cert, privkey)))
        goto end;
    if (request_cert)
        SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_verify_callback(sctx, empty_client_cert_verify_cb, &calls);
    if (empty_client_cert_tests[idx].use_rpk
        && (!TEST_true(SSL_CTX_set1_client_cert_type(sctx, cert_type_rpk,
                sizeof(cert_type_rpk)))
            || !TEST_true(SSL_CTX_set1_client_cert_type(cctx, cert_type_rpk,
                sizeof(cert_type_rpk)))))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_ptr_null(SSL_get0_peer_certificate(serverssl))
        || !TEST_ptr_null(SSL_get0_peer_rpk(serverssl))
        || !TEST_long_eq(SSL_get_verify_result(serverssl), expected)
        || !TEST_long_eq(SSL_get_session(serverssl)->verify_result, expected)
        || !TEST_int_eq(calls, 0))
        goto end;
    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
typedef struct {
    int pha;
    int calls;
    int accept;
    int candidate_ok;
    int initial_error;
    int accepted_error; /* Result retained when the PHA callback accepts. */
    X509 *expected_cert;
    EVP_PKEY *expected_rpk;
} PHA_VERIFY_DATA;

static int pha_verify_retry_cb(X509_STORE_CTX *ctx, void *arg)
{
    PHA_VERIFY_DATA *data = arg;
    SSL *ssl;
    int idx = SSL_get_ex_data_X509_STORE_CTX_idx();

    if (!data->pha) {
        if (X509_STORE_CTX_get0_cert(ctx) != NULL
            && !TEST_int_eq(X509_verify_cert(ctx), 1))
            return 0;
        X509_STORE_CTX_set_error(ctx, data->initial_error);
        return 1;
    }
    if (idx < 0 || (ssl = X509_STORE_CTX_get_ex_data(ctx, idx)) == NULL)
        return 0;

    data->calls++;
    if (data->expected_cert != NULL) {
        X509 *candidate = X509_STORE_CTX_get0_cert(ctx);

        data->candidate_ok = candidate != NULL
            && X509_cmp(candidate, data->expected_cert) == 0;
    } else if (data->expected_rpk != NULL) {
        EVP_PKEY *candidate = X509_STORE_CTX_get0_rpk(ctx);

        data->candidate_ok = candidate != NULL
            && EVP_PKEY_eq(candidate, data->expected_rpk) == 1;
    }

    if (data->calls == 1)
        return SSL_set_retry_verify(ssl);
    if (!data->accept)
        X509_STORE_CTX_set_error(ctx,
            X509_V_ERR_APPLICATION_VERIFICATION);
    else
        X509_STORE_CTX_set_error(ctx, data->accepted_error);
    return data->accept;
}

/* Outputs belong to the caller, including on failure. */
static int setup_pha(PHA_VERIFY_DATA *verify_data, int initial_client_cert,
    int use_rpk, int testdtls, SSL_CTX **sctx, SSL_CTX **cctx,
    SSL **serverssl, SSL **clientssl)
{
    static const unsigned char cert_type_rpk[] = { TLSEXT_cert_type_rpk };
    static const unsigned char sid_ctx[] = { 1 };
    int version = testdtls ? DTLS1_3_VERSION : TLS1_3_VERSION;

    /* One stateful ticket makes the active server session cache-owned. */
    if (!TEST_true(create_ssl_ctx_pair(libctx,
            testdtls ? DTLS_server_method() : TLS_server_method(),
            testdtls ? DTLS_client_method() : TLS_client_method(), version, version,
            sctx, cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(*sctx, 1))
        || !TEST_true(SSL_CTX_set_options(*sctx, SSL_OP_NO_TICKET))
        || !TEST_true(SSL_CTX_set_session_id_context(*sctx, sid_ctx,
            sizeof(sid_ctx))))
        return 0;
    if (use_rpk
        && (!TEST_true(SSL_CTX_set1_client_cert_type(*sctx, cert_type_rpk,
                sizeof(cert_type_rpk)))
            || !TEST_true(SSL_CTX_set1_client_cert_type(*cctx, cert_type_rpk,
                sizeof(cert_type_rpk)))))
        return 0;
    SSL_CTX_set_cert_verify_callback(*sctx, pha_verify_retry_cb, verify_data);
    if (initial_client_cert)
        SSL_CTX_set_verify(*sctx,
            SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    if (!TEST_true(create_ssl_objects(*sctx, *cctx, serverssl, clientssl,
            NULL, NULL)))
        return 0;
    if (initial_client_cert
        && (!TEST_int_eq(SSL_use_certificate_file(*clientssl, cert,
                             SSL_FILETYPE_PEM),
                1)
            || !TEST_int_eq(SSL_use_PrivateKey_file(*clientssl, privkey,
                                SSL_FILETYPE_PEM),
                1)))
        return 0;
    /* Populate chain and peername through verification of the initial X.509 peer. */
    if (initial_client_cert && !use_rpk
        && (!TEST_true(X509_STORE_add_cert(SSL_CTX_get_cert_store(*sctx),
                SSL_get_certificate(*clientssl)))
            || !TEST_true(SSL_set_purpose(*serverssl, X509_PURPOSE_ANY))
            || !TEST_true(SSL_set1_dnsname(*serverssl, "server.example"))
            || !TEST_true(X509_VERIFY_PARAM_set_flags(SSL_get0_param(*serverssl),
                X509_V_FLAG_PARTIAL_CHAIN))))
        return 0;
    SSL_set_post_handshake_auth(*clientssl, 1);
    return TEST_true(create_ssl_connection(*serverssl, *clientssl, SSL_ERROR_NONE));
}

static int start_pha_and_pause(SSL *serverssl, SSL *clientssl)
{
    int ret;

    if (!TEST_true(SSL_verify_client_post_handshake(serverssl))
        || !TEST_int_eq(SSL_do_handshake(serverssl), 1)
        || !TEST_int_le(SSL_read(clientssl, NULL, 0), 0))
        return 0;

    ret = SSL_read(serverssl, NULL, 0);
    return TEST_int_le(ret, 0)
        && TEST_int_eq(SSL_get_error(serverssl, ret),
            SSL_ERROR_WANT_RETRY_VERIFY);
}

static int resume_pha_ticket(SSL_CTX *sctx, SSL_CTX *cctx,
    SSL_SESSION *ticket, SSL **serverssl, SSL **clientssl)
{
    return TEST_true(create_ssl_objects(sctx, cctx, serverssl, clientssl, NULL, NULL))
        && TEST_true(SSL_set_session(*clientssl, ticket))
        && TEST_true(create_ssl_connection(*serverssl, *clientssl, SSL_ERROR_NONE))
        && TEST_true(SSL_session_reused(*clientssl));
}

static int check_pha_peer_identity(SSL *ssl, const PHA_VERIFY_DATA *data)
{
    if (data->expected_rpk != NULL)
        return TEST_ptr_null(SSL_get0_peer_certificate(ssl))
            && TEST_ptr(SSL_get0_peer_rpk(ssl))
            && TEST_int_eq(EVP_PKEY_eq(SSL_get0_peer_rpk(ssl),
                               data->expected_rpk),
                1);

    return TEST_ptr_null(SSL_get0_peer_rpk(ssl))
        && TEST_ptr(SSL_get0_peer_certificate(ssl))
        && TEST_int_eq(X509_cmp(SSL_get0_peer_certificate(ssl),
                           data->expected_cert),
            0);
}

/*
 * Cases 0..3 accept X.509/RPK with a retained error and stateful/stateless
 * refreshed tickets. Cases 4..5 reject X.509/RPK while another connection
 * resumes the old session. Case 6 repeats stateful X.509 acceptance with DTLS.
 */
static int test_pha_pending_identity(int idx)
{
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");
    char *leaf_key = test_mk_file_path(certsdir, "leaf.key");
    PHA_VERIFY_DATA verify_data = { 0 };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL *resume_serverssl = NULL, *resume_clientssl = NULL;
    SSL_CONNECTION *servercon;
    SSL_SESSION *ticket = NULL, *old_session = NULL, *fresh_ticket = NULL;
    STACK_OF(X509) *old_chain;
    X509 *old_peer;
    EVP_PKEY *old_rpk;
    int testdtls = idx == 6;
    int reject = idx == 4 || idx == 5;
    int use_rpk = idx & 1;
    int stateless = idx == 2 || idx == 3;
    int ret, testresult = 0;

#ifdef OSSL_NO_USABLE_TLS1_3
    if (!testdtls) {
        testresult = TEST_skip("TLS 1.3 is disabled");
        goto end;
    }
#endif
#ifdef OSSL_NO_USABLE_DTLS1_3
    if (testdtls) {
        testresult = TEST_skip("DTLS 1.3 is disabled");
        goto end;
    }
#endif
    verify_data.initial_error = reject ? X509_V_OK
                                       : X509_V_ERR_APPLICATION_VERIFICATION;
    verify_data.accepted_error = X509_V_ERR_CERT_REVOKED;
    if (!TEST_ptr(leaf_chain) || !TEST_ptr(leaf_key)
        || !setup_pha(&verify_data, !reject, use_rpk, testdtls, &sctx, &cctx,
            &serverssl, &clientssl)
        || !TEST_ptr(ticket = SSL_get1_session(clientssl))
        || !TEST_ptr(old_session = SSL_get1_session(serverssl))
        || !TEST_ptr(old_session->owner)
        || !TEST_long_eq(old_session->verify_result, verify_data.initial_error)
        || !TEST_long_eq(SSL_get_verify_result(serverssl),
            verify_data.initial_error))
        goto end;
    old_peer = old_session->peer;
    old_rpk = old_session->peer_rpk;
    old_chain = old_session->peer_chain;
    if (reject) {
        if (!TEST_ptr_null(old_peer) || !TEST_ptr_null(old_rpk))
            goto end;
    } else if (use_rpk) {
        if (!TEST_ptr(old_rpk) || !TEST_ptr_null(old_peer))
            goto end;
    } else if (!TEST_ptr(old_peer) || !TEST_ptr_null(old_rpk)) {
        goto end;
    }

    if (!TEST_int_eq(SSL_use_certificate_chain_file(clientssl,
                         leaf_chain),
            1)
        || !TEST_int_eq(SSL_use_PrivateKey_file(clientssl, leaf_key,
                            SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_check_private_key(clientssl), 1))
        goto end;

    verify_data.pha = 1;
    verify_data.accept = !reject;
    if (use_rpk) {
        verify_data.expected_rpk = X509_get0_pubkey(SSL_get_certificate(clientssl));
        if (!TEST_ptr(verify_data.expected_rpk))
            goto end;
    } else {
        verify_data.expected_cert = SSL_get_certificate(clientssl);
    }
    if (stateless) {
        /* Keep the old cached session, but issue stateless tickets after PHA. */
        SSL_CTX_clear_options(sctx, SSL_OP_NO_TICKET);
        SSL_clear_options(serverssl, SSL_OP_NO_TICKET);
    }
    SSL_set_verify(serverssl, SSL_VERIFY_PEER, NULL);
    if (!start_pha_and_pause(serverssl, clientssl))
        goto end;

    servercon = SSL_CONNECTION_FROM_SSL(serverssl);
    if (!TEST_int_eq(verify_data.calls, 1)
        || !TEST_true(verify_data.candidate_ok)
        || !TEST_ptr_eq(SSL_get_session(serverssl), old_session)
        || !TEST_long_eq(old_session->verify_result, verify_data.initial_error)
        || !TEST_ptr_eq(SSL_get0_peer_certificate(serverssl), old_peer)
        || !TEST_ptr_eq(SSL_get0_peer_rpk(serverssl), old_rpk)
        || !TEST_ptr_eq(SSL_get_peer_cert_chain(serverssl), old_chain))
        goto end;

    if (reject) {
        /* A second connection must not see the pending credential. */
        if (!resume_pha_ticket(sctx, cctx, ticket, &resume_serverssl,
                &resume_clientssl)
            || !TEST_int_eq(verify_data.calls, 1)
            || !TEST_ptr_null(SSL_get0_peer_certificate(resume_serverssl))
            || !TEST_ptr_null(SSL_get0_peer_rpk(resume_serverssl))
            || !TEST_ptr_null(SSL_get_peer_cert_chain(resume_serverssl)))
            goto end;
        ret = SSL_read(serverssl, NULL, 0);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_SSL)
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
                SSL_R_CERTIFICATE_VERIFY_FAILED)
            || !TEST_ptr_eq(SSL_get_session(serverssl), old_session)
            || !TEST_ptr_null(SSL_get0_peer_certificate(serverssl))
            || !TEST_ptr_null(SSL_get0_peer_rpk(serverssl))
            || !TEST_ptr_null(SSL_get_peer_cert_chain(serverssl))
            || !TEST_ptr_null(SSL_get0_peer_certificate(resume_serverssl))
            || !TEST_ptr_null(SSL_get0_peer_rpk(resume_serverssl))
            || !TEST_ptr_null(SSL_get_peer_cert_chain(resume_serverssl)))
            goto end;
    } else if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                   SSL_ERROR_NONE))
        || !TEST_ptr_ne(SSL_get_session(serverssl), old_session)
        || !check_pha_peer_identity(serverssl, &verify_data)
        || !TEST_long_eq(SSL_get_verify_result(serverssl),
            verify_data.accepted_error)
        || !TEST_long_eq(servercon->session->verify_result,
            verify_data.accepted_error)
        || !TEST_ptr(fresh_ticket = SSL_get1_session(clientssl))
        || !resume_pha_ticket(sctx, cctx, fresh_ticket, &resume_serverssl,
            &resume_clientssl)
        || !check_pha_peer_identity(resume_serverssl, &verify_data)
        || !TEST_long_eq(SSL_get_verify_result(resume_serverssl),
            verify_data.accepted_error)) {
        goto end;
    }

    if (!TEST_int_eq(verify_data.calls, 2)
        || !TEST_ptr_null(servercon->s3.tmp.pending_peer_chain)
        || !TEST_ptr_null(servercon->s3.tmp.pending_peer_rpk)
        || !TEST_ptr_eq(old_session->peer, old_peer)
        || !TEST_ptr_eq(old_session->peer_rpk, old_rpk)
        || !TEST_ptr_eq(old_session->peer_chain, old_chain)
        || !TEST_long_eq(old_session->verify_result, verify_data.initial_error))
        goto end;
    testresult = 1;

end:
    SSL_SESSION_free(ticket);
    SSL_SESSION_free(old_session);
    SSL_SESSION_free(fresh_ticket);
    SSL_free(resume_serverssl);
    SSL_free(resume_clientssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(leaf_chain);
    OPENSSL_free(leaf_key);
    return testresult;
}

/* Seed a prior DANE match to check preservation and fresh-credential cleanup. */
static int seed_pha_dane(SSL *ssl)
{
    static const unsigned char digest[SHA256_DIGEST_LENGTH] = { 0 };
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL(ssl);
    X509 *peer = SSL_get0_peer_certificate(ssl);

    if (!TEST_int_gt(SSL_CTX_dane_enable(SSL_get_SSL_CTX(ssl)), 0)
        || !TEST_int_gt(SSL_dane_enable(ssl, "server.example"), 0)
        || !TEST_int_gt(SSL_dane_tlsa_add(ssl, DANETLS_USAGE_DANE_EE,
                            DANETLS_SELECTOR_SPKI, DANETLS_MATCHING_2256,
                            digest, sizeof(digest)),
            0)
        || !TEST_true(X509_up_ref(peer)))
        return 0;
    sc->dane.mdpth = sc->dane.pdpth = 0;
    sc->dane.mcert = peer;
    sc->dane.mtlsa = sk_danetls_record_value(sc->dane.trecs, 0);
    return 1;
}

static int check_pha_verification_state(SSL *ssl, int populated)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL(ssl);

    return TEST_int_eq(SSL_get0_verified_chain(ssl) != NULL, populated)
        && TEST_str_eq(SSL_get0_peername(ssl), populated ? "server.example" : NULL)
        && TEST_int_eq(sc->dane.mdpth, populated ? 0 : -1)
        && TEST_int_eq(sc->dane.pdpth, populated ? 0 : -1)
        && TEST_int_eq(sc->dane.mcert != NULL, populated)
        && TEST_int_eq(sc->dane.mtlsa != NULL, populated)
        && (populated || TEST_int_eq(SSL_get0_dane_authority(ssl, NULL, NULL), -1));
}

/*
 * Cases 0..3 accept empty X.509/RPK with stateful/stateless refreshed tickets;
 * 4..5 require a credential; 6..7 repeat optional stateful PHA with DTLS.
 */
static int test_pha_empty_client_certificate(int idx)
{
    PHA_VERIFY_DATA verify_data = { 0 };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL *resume_serverssl = NULL, *resume_clientssl = NULL;
    SSL_CONNECTION *servercon;
    SSL_SESSION *old_session = NULL, *fresh_ticket = NULL;
    SSL_SESSION *previous_session = NULL, *previous_snapshot = NULL;
    STACK_OF(X509) *old_chain;
    X509 *old_peer;
    EVP_PKEY *old_rpk;
    int use_rpk = idx & 1;
    int required = idx == 4 || idx == 5;
    int testdtls = idx >= 6;
    int attempt, i, ret, testresult = 0;

#ifdef OSSL_NO_USABLE_TLS1_3
    if (!testdtls)
        return TEST_skip("TLS 1.3 is disabled");
#endif
#ifdef OSSL_NO_USABLE_DTLS1_3
    if (testdtls)
        return TEST_skip("DTLS 1.3 is disabled");
#endif
    verify_data.initial_error = idx < 2 ? X509_V_OK
                                        : X509_V_ERR_APPLICATION_VERIFICATION;
    if (!setup_pha(&verify_data, 1, use_rpk, testdtls, &sctx, &cctx,
            &serverssl, &clientssl)
        || !TEST_ptr(old_session = SSL_get1_session(serverssl))
        || !TEST_ptr(old_session->owner))
        goto end;
    old_peer = old_session->peer;
    old_rpk = old_session->peer_rpk;
    old_chain = old_session->peer_chain;
    verify_data.expected_cert = old_peer;
    verify_data.expected_rpk = old_rpk;
    servercon = SSL_CONNECTION_FROM_SSL(serverssl);
    if (use_rpk) {
        if (!TEST_ptr(old_rpk) || !TEST_ptr_null(old_peer))
            goto end;
    } else if (!TEST_ptr(old_peer) || !TEST_ptr_null(old_rpk)
        || !seed_pha_dane(serverssl)
        || !check_pha_verification_state(serverssl, 1)) {
        goto end;
    }
    SSL_certs_clear(clientssl);
    if (idx == 2 || idx == 3) {
        SSL_CTX_clear_options(sctx, SSL_OP_NO_TICKET);
        SSL_clear_options(serverssl, SSL_OP_NO_TICKET);
    }
    verify_data.pha = 1;
    SSL_set_verify(serverssl,
        SSL_VERIFY_PEER | (required ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0),
        NULL);

    /* Repeated empty PHA preserves the previous identity and verification state. */
    for (attempt = 0; attempt < (required ? 1 : 2); attempt++) {
        SSL_SESSION_free(previous_session);
        SSL_SESSION_free(previous_snapshot);
        previous_snapshot = NULL;
        previous_session = SSL_get1_session(serverssl);
        if (!TEST_ptr(previous_session)
            || !TEST_ptr(previous_snapshot = SSL_SESSION_dup(previous_session))
            || !TEST_long_eq(previous_session->verify_result, verify_data.initial_error)
            || !TEST_long_eq(SSL_get_verify_result(serverssl), verify_data.initial_error)
            || !TEST_true(SSL_verify_client_post_handshake(serverssl))
            || !TEST_int_eq(SSL_do_handshake(serverssl), 1)
            || !TEST_int_le(SSL_read(clientssl, NULL, 0), 0))
            goto end;
        ret = SSL_read(serverssl, NULL, 0);
        if (!TEST_int_le(ret, 0))
            goto end;

        if (required) {
            if (!TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_SSL)
                || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
                    SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE)
                || !TEST_ptr_eq(SSL_get_session(serverssl), old_session)
                || !TEST_ptr_eq(SSL_get0_peer_certificate(serverssl), old_peer)
                || !TEST_ptr_eq(SSL_get0_peer_rpk(serverssl), old_rpk)
                || !TEST_ptr_eq(SSL_get_peer_cert_chain(serverssl), old_chain)
                || !TEST_long_eq(SSL_get_verify_result(serverssl), verify_data.initial_error))
                goto end;
        } else if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                       SSL_ERROR_NONE))
            || !TEST_ptr_ne(SSL_get_session(serverssl), previous_session)
            || !check_pha_peer_identity(serverssl, &verify_data)
            || !TEST_long_eq(SSL_get_verify_result(serverssl), verify_data.initial_error)
            || !TEST_long_eq(servercon->session->verify_result, verify_data.initial_error)) {
            goto end;
        }
        if ((!use_rpk && !check_pha_verification_state(serverssl, 1))
            || !TEST_int_eq(sk_X509_num(SSL_get_peer_cert_chain(serverssl)),
                sk_X509_num(old_chain)))
            goto end;
        for (i = 0; i < sk_X509_num(old_chain); i++) {
            if (!TEST_ptr_eq(sk_X509_value(SSL_get_peer_cert_chain(serverssl), i),
                    sk_X509_value(old_chain, i)))
                goto end;
        }
        if (!TEST_int_eq(verify_data.calls, 0)
            || !TEST_ptr_null(servercon->s3.tmp.pending_peer_chain)
            || !TEST_ptr_null(servercon->s3.tmp.pending_peer_rpk)
            || !TEST_ptr_eq(old_session->peer, old_peer)
            || !TEST_ptr_eq(old_session->peer_rpk, old_rpk)
            || !TEST_ptr_eq(old_session->peer_chain, old_chain)
            || !TEST_long_eq(old_session->verify_result, verify_data.initial_error)
            || !TEST_ptr_eq(previous_session->peer, old_peer)
            || !TEST_ptr_eq(previous_session->peer_rpk, old_rpk)
            || !TEST_long_eq(previous_session->verify_result, verify_data.initial_error)
            || !TEST_mem_eq(previous_session->master_key,
                previous_session->master_key_length,
                previous_snapshot->master_key, previous_snapshot->master_key_length)
            || !TEST_mem_eq(previous_session->session_id,
                previous_session->session_id_length,
                previous_snapshot->session_id, previous_snapshot->session_id_length))
            goto end;
    }

    if (!required
        && (!TEST_ptr(fresh_ticket = SSL_get1_session(clientssl))
            || !resume_pha_ticket(sctx, cctx, fresh_ticket,
                &resume_serverssl, &resume_clientssl)
            || !check_pha_peer_identity(resume_serverssl, &verify_data)
            || !TEST_long_eq(SSL_get_verify_result(resume_serverssl),
                verify_data.initial_error)
            || !TEST_ptr_null(SSL_get0_peername(resume_serverssl))
            || !TEST_int_eq(verify_data.calls, 0)))
        goto end;

    if (idx < 2) {
        /*
         * Check the read transition directly: the retained credential must not
         * allow CertificateVerify after an empty Certificate response.
         */
        servercon->statem.hand_state = TLS_ST_SR_CERT;
        if (!TEST_false(ossl_statem_server_read_transition(servercon,
                SSL3_MT_CERTIFICATE_VERIFY))
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
                SSL_R_UNEXPECTED_MESSAGE))
            goto end;
    } else if (!required) {
        /* A later nonempty response must verify afresh and require CertificateVerify. */
        if (!TEST_int_eq(SSL_use_certificate_file(clientssl, cert, SSL_FILETYPE_PEM), 1)
            || !TEST_int_eq(SSL_use_PrivateKey_file(clientssl, privkey,
                                SSL_FILETYPE_PEM),
                1))
            goto end;
        verify_data.accept = 1;
        verify_data.accepted_error = X509_V_ERR_CERT_REVOKED;
        if (!start_pha_and_pause(serverssl, clientssl)
            || !check_pha_verification_state(serverssl, 0)
            || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
            || !TEST_int_eq(verify_data.calls, 2)
            || !TEST_true(verify_data.candidate_ok)
            || !check_pha_peer_identity(serverssl, &verify_data)
            || !TEST_long_eq(SSL_get_verify_result(serverssl), verify_data.accepted_error)
            || !TEST_long_eq(servercon->session->verify_result, verify_data.accepted_error))
            goto end;
    }

    testresult = 1;
end:
    SSL_SESSION_free(old_session);
    SSL_SESSION_free(fresh_ticket);
    SSL_SESSION_free(previous_session);
    SSL_SESSION_free(previous_snapshot);
    SSL_free(resume_serverssl);
    SSL_free(resume_clientssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Empty PHA must also retain results supplied through an external PSK session.
 * Cover TLS/DTLS with X.509/RPK responses, then supply a fresh credential.
 */
static int test_pha_psk(int idx)
{
    static const unsigned char cert_type_rpk[] = { TLSEXT_cert_type_rpk };
    static const unsigned char sid_ctx[] = { 1 };
    static const long results[] = {
        X509_V_OK, X509_V_ERR_UNSPECIFIED,
        X509_V_ERR_APPLICATION_VERIFICATION, X509_V_OK
    };
    PHA_VERIFY_DATA verify_data = { 0 };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *old_session = NULL;
    int use_rpk = idx & 1;
    int testdtls = idx >= 2;
    int version = testdtls ? DTLS1_3_VERSION : TLS1_3_VERSION;
    int attempt, testresult = 0;

#ifdef OSSL_NO_USABLE_TLS1_3
    if (!testdtls)
        return TEST_skip("TLS 1.3 is disabled");
#endif
#ifdef OSSL_NO_USABLE_DTLS1_3
    if (testdtls)
        return TEST_skip("DTLS 1.3 is disabled");
#endif
    if (!TEST_true(create_ssl_ctx_pair(libctx,
            testdtls ? DTLS_server_method() : TLS_server_method(),
            testdtls ? DTLS_client_method() : TLS_client_method(), version, version,
            &sctx, &cctx, NULL, NULL))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 1))
        || !TEST_true(SSL_CTX_set_session_id_context(sctx, sid_ctx, sizeof(sid_ctx)))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256")))
        goto end;
    if (use_rpk
        && (!TEST_true(SSL_CTX_set1_client_cert_type(sctx, cert_type_rpk,
                sizeof(cert_type_rpk)))
            || !TEST_true(SSL_CTX_set1_client_cert_type(cctx, cert_type_rpk,
                sizeof(cert_type_rpk)))))
        goto end;
    SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
    SSL_CTX_set_psk_find_session_callback(sctx, find_session_cb);
    use_session_cb_cnt = find_session_cb_cnt = 0;
    srvid = pskid;
    verify_data.pha = verify_data.accept = 1;
    verify_data.accepted_error = X509_V_ERR_CERT_REVOKED;
    SSL_CTX_set_cert_verify_callback(sctx, pha_verify_retry_cb, &verify_data);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL, NULL))
        || !TEST_ptr(clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH))
        || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;
    if (!TEST_true(SSL_SESSION_set_protocol_version(clientpsk, version)))
        goto end;
    /* Explicit fixture values: PSK sessions need not all start with X509_V_OK. */
    serverpsk->verify_result = results[idx];
    SSL_set_post_handshake_auth(clientssl, 1);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_ptr(old_session = SSL_get1_session(serverssl))
        || !TEST_long_eq(SSL_get_verify_result(serverssl), results[idx]))
        goto end;
    SSL_set_verify(serverssl, SSL_VERIFY_PEER, NULL);
    for (attempt = 0; attempt < 2; attempt++) {
        if (!TEST_true(SSL_verify_client_post_handshake(serverssl))
            || !TEST_int_eq(SSL_do_handshake(serverssl), 1)
            || !TEST_int_le(SSL_read(clientssl, NULL, 0), 0)
            || !TEST_int_le(SSL_read(serverssl, NULL, 0), 0)
            || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
            || !TEST_ptr_null(SSL_get0_peer_certificate(serverssl))
            || !TEST_ptr_null(SSL_get0_peer_rpk(serverssl))
            || !TEST_long_eq(SSL_get_verify_result(serverssl), results[idx])
            || !TEST_long_eq(SSL_get_session(serverssl)->verify_result, results[idx])
            || !TEST_int_eq(verify_data.calls, 0))
            goto end;
    }
    if (!TEST_int_eq(SSL_use_certificate_file(clientssl, cert, SSL_FILETYPE_PEM), 1)
        || !TEST_int_eq(SSL_use_PrivateKey_file(clientssl, privkey, SSL_FILETYPE_PEM), 1))
        goto end;
    if (use_rpk)
        verify_data.expected_rpk = X509_get0_pubkey(SSL_get_certificate(clientssl));
    else
        verify_data.expected_cert = SSL_get_certificate(clientssl);
    if (!start_pha_and_pause(serverssl, clientssl)
        || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(verify_data.calls, 2)
        || !TEST_true(verify_data.candidate_ok)
        || !check_pha_peer_identity(serverssl, &verify_data)
        || !TEST_long_eq(SSL_get_verify_result(serverssl), verify_data.accepted_error)
        || !TEST_long_eq(SSL_get_session(serverssl)->verify_result,
            verify_data.accepted_error)
        || !TEST_ptr_null(old_session->peer)
        || !TEST_ptr_null(old_session->peer_rpk)
        || !TEST_long_eq(old_session->verify_result, results[idx]))
        goto end;
    testresult = 1;
end:
    SSL_SESSION_free(old_session);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    return testresult;
}
#endif

#ifndef OPENSSL_NO_TLS1_2
static int full_client_hello_callback(SSL *s, int *al, void *arg)
{
    int *ctr = arg;
    const unsigned char *p;
    int *exts;
#ifdef OPENSSL_NO_EC
    const unsigned char expected_ciphers[] = { 0x00, 0x9d };
#else
    const unsigned char expected_ciphers[] = { 0x00, 0x9d, 0xc0,
        0x2c };
#endif
    const int expected_extensions[] = {
        65281,
#ifndef OPENSSL_NO_EC
        11, 10,
#endif
        35, 22, 23, 13
    };
    size_t len;

    /* Make sure we can defer processing and get called back. */
    if ((*ctr)++ == 0)
        return SSL_CLIENT_HELLO_RETRY;

    len = SSL_client_hello_get0_ciphers(s, &p);
    if (!TEST_mem_eq(p, len, expected_ciphers, sizeof(expected_ciphers))
        || !TEST_size_t_eq(
            SSL_client_hello_get0_compression_methods(s, &p), 1)
        || !TEST_int_eq(*p, 0))
        return SSL_CLIENT_HELLO_ERROR;
    if (!SSL_client_hello_get1_extensions_present(s, &exts, &len))
        return SSL_CLIENT_HELLO_ERROR;
    if (len != OSSL_NELEM(expected_extensions) || memcmp(exts, expected_extensions, len * sizeof(*exts)) != 0) {
        printf("ClientHello callback expected extensions mismatch\n");
        OPENSSL_free(exts);
        return SSL_CLIENT_HELLO_ERROR;
    }
    OPENSSL_free(exts);
    return SSL_CLIENT_HELLO_SUCCESS;
}

static int test_client_hello_cb(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testctr = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_client_hello_cb(sctx, full_client_hello_callback, &testctr);

    /* The gimpy cipher list we configure can't do TLS 1.3. */
    SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION);
    /* Avoid problems where the default seclevel has been changed */
    SSL_CTX_set_security_level(cctx, 2);
    if (!TEST_true(SSL_CTX_set_cipher_list(cctx,
            "aes256-gcm-sha384:ecdhe-ecdsa-aes256-gcm-sha384"))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_CLIENT_HELLO_CB))
        /*
         * Passing a -1 literal is a hack since
         * the real value was lost.
         * */
        || !TEST_int_eq(SSL_get_error(serverssl, -1),
            SSL_ERROR_WANT_CLIENT_HELLO_CB)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int test_no_ems(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, status;

    if (!create_ssl_ctx_pair(libctx, TLS_server_method(), TLS_client_method(),
            TLS1_VERSION, TLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)) {
        printf("Unable to create SSL_CTX pair\n");
        goto end;
    }

    SSL_CTX_set_options(sctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);

    if (!create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL, NULL)) {
        printf("Unable to create SSL objects\n");
        goto end;
    }

    status = create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE);
    if (fips_ems_check) {
        if (status == 1) {
            printf("When FIPS uses the EMS check a connection that doesn't use EMS should fail\n");
            goto end;
        }
    } else {
        if (!status) {
            printf("Creating SSL connection failed\n");
            goto end;
        }
        if (SSL_get_extms_support(serverssl)) {
            printf("Server reports Extended Master Secret support\n");
            goto end;
        }
        if (SSL_get_extms_support(clientssl)) {
            printf("Client reports Extended Master Secret support\n");
            goto end;
        }
    }
    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Very focused test to exercise a single case in the server-side state
 * machine, when the ChangeCipherState message needs to actually change
 * from one cipher to a different cipher (i.e., not changing from null
 * encryption to real encryption).
 */
static int test_ccs_change_cipher(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *sess = NULL, *sesspre, *sesspost;
    int testresult = 0;
    int i;
    unsigned char buf;
    size_t readbytes;

    /*
     * Create a connection so we can resume and potentially (but not) use
     * a different cipher in the second connection.
     */
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION, TLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_cipher_list(clientssl, "aes128-gcm-sha256"))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(sesspre = SSL_get0_session(serverssl))
        || !TEST_ptr(sess = SSL_get1_session(clientssl)))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /* Resume, preferring a different cipher. Our server will force the
     * same cipher to be used as the initial handshake. */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(SSL_set_cipher_list(clientssl, "aes256-gcm-sha384:aes128-gcm-sha256"))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl))
        || !TEST_ptr(sesspost = SSL_get0_session(serverssl))
        || !TEST_ptr_eq(sesspre, sesspost)
        || !TEST_int_eq(TLS1_CK_RSA_WITH_AES_128_GCM_SHA256,
            SSL_CIPHER_get_id(SSL_get_current_cipher(clientssl))))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /*
     * Now create a fresh connection and try to renegotiate a different
     * cipher on it.
     */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_cipher_list(clientssl, "aes128-gcm-sha256"))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(sesspre = SSL_get0_session(serverssl))
        || !TEST_true(SSL_set_cipher_list(clientssl, "aes256-gcm-sha384"))
        || !TEST_true(SSL_renegotiate(clientssl))
        || !TEST_true(SSL_renegotiate_pending(clientssl)))
        goto end;
    /* Actually drive the renegotiation. */
    for (i = 0; i < 3; i++) {
        if (SSL_read_ex(clientssl, &buf, sizeof(buf), &readbytes) > 0) {
            if (!TEST_size_t_eq(readbytes, 0))
                goto end;
        } else if (!TEST_int_eq(SSL_get_error(clientssl, 0),
                       SSL_ERROR_WANT_READ)) {
            goto end;
        }
        if (SSL_read_ex(serverssl, &buf, sizeof(buf), &readbytes) > 0) {
            if (!TEST_size_t_eq(readbytes, 0))
                goto end;
        } else if (!TEST_int_eq(SSL_get_error(serverssl, 0),
                       SSL_ERROR_WANT_READ)) {
            goto end;
        }
    }
    /* sesspre and sesspost should be different since the cipher changed. */
    if (!TEST_false(SSL_renegotiate_pending(clientssl))
        || !TEST_false(SSL_session_reused(clientssl))
        || !TEST_false(SSL_session_reused(serverssl))
        || !TEST_ptr(sesspost = SSL_get0_session(serverssl))
        || !TEST_ptr_ne(sesspre, sesspost)
        || !TEST_int_eq(TLS1_CK_RSA_WITH_AES_256_GCM_SHA384,
            SSL_CIPHER_get_id(SSL_get_current_cipher(clientssl))))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_SESSION_free(sess);

    return testresult;
}
#endif

static int execute_test_large_message(const SSL_METHOD *smeth,
    const SSL_METHOD *cmeth,
    int min_version, int max_version,
    int read_ahead)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

#ifdef OSSL_NO_USABLE_DTLS1_3
    if (smeth == DTLS_server_method()
        && (max_version == 0 || max_version == DTLS1_3_VERSION))
        max_version = DTLS1_2_VERSION;
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, min_version,
            max_version, &sctx, &cctx, cert,
            privkey)))
        goto end;

#if defined(OPENSSL_NO_DTLS1_2) && defined(OPENSSL_NO_DTLS1_3)
    if (smeth == DTLS_server_method()) {
        /*
         * Default sigalgs are SHA1 based in <DTLS1.2 which is in security
         * level 0
         */
        if (!TEST_true(SSL_CTX_set_cipher_list(sctx, "DEFAULT:@SECLEVEL=0"))
            || !TEST_true(SSL_CTX_set_cipher_list(cctx,
                "DEFAULT:@SECLEVEL=0")))
            goto end;
    }
#endif

    if (read_ahead) {
        /*
         * Test that read_ahead works correctly when dealing with large
         * records
         */
        SSL_CTX_set_read_ahead(cctx, 1);
    }

    if (!ssl_ctx_add_large_cert_chain(libctx, sctx, cert))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /*
     * Calling SSL_clear() first is not required but this tests that SSL_clear()
     * doesn't leak.
     */
    if (!TEST_true(SSL_clear(serverssl)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#if !defined(OPENSSL_NO_SOCK) && !defined(OPENSSL_NO_KTLS) && !(defined(OSSL_NO_USABLE_TLS1_3) && defined(OPENSSL_NO_TLS1_2))
/* sock must be connected */
static int ktls_chk_platform(int sock)
{
    if (!ktls_enable(sock))
        return 0;
    return 1;
}

static int ping_pong_query(SSL *clientssl, SSL *serverssl)
{
    static char count = 1;
    unsigned char cbuf[16000] = { 0 };
    unsigned char sbuf[16000];
    size_t err = 0;
    uint64_t crec_wseq_before, crec_wseq_after;
    uint64_t crec_rseq_before, crec_rseq_after;
    uint64_t srec_wseq_before, srec_wseq_after;
    uint64_t srec_rseq_before, srec_rseq_after;
    SSL_CONNECTION *clientsc, *serversc;

    if (!TEST_ptr(clientsc = SSL_CONNECTION_FROM_SSL_ONLY(clientssl))
        || !TEST_ptr(serversc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl)))
        goto end;

    cbuf[0] = count++;
    crec_wseq_before = clientsc->rlayer.wrl->sequence;
    srec_wseq_before = serversc->rlayer.wrl->sequence;
    crec_rseq_before = clientsc->rlayer.rrl->sequence;
    srec_rseq_before = serversc->rlayer.rrl->sequence;

    if (!TEST_true(SSL_write(clientssl, cbuf, sizeof(cbuf)) == sizeof(cbuf)))
        goto end;

    while ((err = SSL_read(serverssl, &sbuf, sizeof(sbuf))) != sizeof(sbuf)) {
        if (SSL_get_error(serverssl, err) != SSL_ERROR_WANT_READ) {
            goto end;
        }
    }

    if (!TEST_true(SSL_write(serverssl, sbuf, sizeof(sbuf)) == sizeof(sbuf)))
        goto end;

    while ((err = SSL_read(clientssl, &cbuf, sizeof(cbuf))) != sizeof(cbuf)) {
        if (SSL_get_error(clientssl, err) != SSL_ERROR_WANT_READ) {
            goto end;
        }
    }

    crec_wseq_after = clientsc->rlayer.wrl->sequence;
    srec_wseq_after = serversc->rlayer.wrl->sequence;
    crec_rseq_after = clientsc->rlayer.rrl->sequence;
    srec_rseq_after = serversc->rlayer.rrl->sequence;

    /* verify the payload */
    if (!TEST_mem_eq(cbuf, sizeof(cbuf), sbuf, sizeof(sbuf)))
        goto end;

    /*
     * If ktls is used then kernel sequences are used instead of
     * OpenSSL sequences
     */
    if (!BIO_get_ktls_send(clientsc->wbio)) {
        if (!TEST_uint64_t_ne(crec_wseq_before, crec_wseq_after))
            goto end;
    } else {
        if (!TEST_uint64_t_eq(crec_wseq_before, crec_wseq_after))
            goto end;
    }

    if (!BIO_get_ktls_send(serversc->wbio)) {
        if (!TEST_uint64_t_ne(srec_wseq_before, srec_wseq_after))
            goto end;
    } else {
        if (!TEST_uint64_t_eq(srec_wseq_before, srec_wseq_after))
            goto end;
    }

    if (!BIO_get_ktls_recv(clientsc->wbio)) {
        if (!TEST_uint64_t_ne(crec_rseq_before, crec_rseq_after))
            goto end;
    } else {
        if (!TEST_uint64_t_eq(crec_rseq_before, crec_rseq_after))
            goto end;
    }

    if (!BIO_get_ktls_recv(serversc->wbio)) {
        if (!TEST_uint64_t_ne(srec_rseq_before, srec_rseq_after))
            goto end;
    } else {
        if (!TEST_uint64_t_eq(srec_rseq_before, srec_rseq_after))
            goto end;
    }

    return 1;
end:
    return 0;
}

static int execute_test_ktls(int cis_ktls, int sis_ktls,
    int tls_version, const char *cipher)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int ktls_used = 0, testresult = 0;
    int cfd = -1, sfd = -1;
    int rx_supported;
    SSL_CONNECTION *clientsc, *serversc;
    unsigned char *buf = NULL;
    const size_t bufsz = SSL3_RT_MAX_PLAIN_LENGTH + 16;
    int ret;
    size_t offset = 0, i;

    if (!TEST_true(create_test_sockets(&cfd, &sfd, SOCK_STREAM, NULL)))
        goto end;

    /* Skip this test if the platform does not support ktls */
    if (!ktls_chk_platform(cfd)) {
        testresult = TEST_skip("Kernel does not support KTLS");
        goto end;
    }

    if (is_fips && strstr(cipher, "CHACHA") != NULL) {
        testresult = TEST_skip("CHACHA is not supported in FIPS");
        goto end;
    }

    /* Create a session based on SHA-256 */
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            tls_version, tls_version,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (tls_version == TLS1_3_VERSION) {
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, cipher))
            || !TEST_true(SSL_CTX_set_ciphersuites(sctx, cipher)))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_set_cipher_list(cctx, cipher))
            || !TEST_true(SSL_CTX_set_cipher_list(sctx, cipher)))
            goto end;
    }

    if (!TEST_true(create_ssl_objects2(sctx, cctx, &serverssl,
            &clientssl, sfd, cfd)))
        goto end;

    if (!TEST_ptr(clientsc = SSL_CONNECTION_FROM_SSL_ONLY(clientssl))
        || !TEST_ptr(serversc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl)))
        goto end;

    if (cis_ktls) {
        if (!TEST_true(SSL_set_options(clientssl, SSL_OP_ENABLE_KTLS)))
            goto end;
    }

    if (sis_ktls) {
        if (!TEST_true(SSL_set_options(serverssl, SSL_OP_ENABLE_KTLS)))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * The running kernel may not support a given cipher suite
     * or direction, so just check that KTLS isn't used when it
     * isn't enabled.
     */
    if (!cis_ktls) {
        if (!TEST_false(BIO_get_ktls_send(clientsc->wbio)))
            goto end;
    } else {
        if (BIO_get_ktls_send(clientsc->wbio))
            ktls_used = 1;
    }

    if (!sis_ktls) {
        if (!TEST_false(BIO_get_ktls_send(serversc->wbio)))
            goto end;
    } else {
        if (BIO_get_ktls_send(serversc->wbio))
            ktls_used = 1;
    }

#if defined(OPENSSL_NO_KTLS_RX)
    rx_supported = 0;
#else
    rx_supported = 1;
#endif
    if (!cis_ktls || !rx_supported) {
        if (!TEST_false(BIO_get_ktls_recv(clientsc->rbio)))
            goto end;
    } else {
        if (BIO_get_ktls_send(clientsc->rbio))
            ktls_used = 1;
    }

    if (!sis_ktls || !rx_supported) {
        if (!TEST_false(BIO_get_ktls_recv(serversc->rbio)))
            goto end;
    } else {
        if (BIO_get_ktls_send(serversc->rbio))
            ktls_used = 1;
    }

    if ((cis_ktls || sis_ktls) && !ktls_used) {
        testresult = TEST_skip("KTLS not supported for %s cipher %s",
            tls_version == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2", cipher);
        goto end;
    }

    if (!TEST_true(ping_pong_query(clientssl, serverssl)))
        goto end;

    buf = OPENSSL_zalloc(bufsz);
    if (!TEST_ptr(buf))
        goto end;

    /*
     * Write some data that exceeds the maximum record length. KTLS may choose
     * to coalesce this data into a single buffer when we read it again.
     */
    while ((ret = SSL_write(clientssl, buf, bufsz)) != (int)bufsz) {
        if (!TEST_true(SSL_get_error(clientssl, ret) == SSL_ERROR_WANT_WRITE))
            goto end;
    }

    /* Now check that we can read all the data we wrote */
    do {
        ret = SSL_read(serverssl, buf + offset, bufsz - offset);
        if (ret <= 0) {
            if (!TEST_true(SSL_get_error(serverssl, ret) == SSL_ERROR_WANT_READ))
                goto end;
        } else {
            offset += ret;
        }
    } while (offset < bufsz);

    if (!TEST_true(offset == bufsz))
        goto end;
    for (i = 0; i < bufsz; i++)
        if (!TEST_true(buf[i] == 0))
            goto end;

    testresult = 1;
end:
    OPENSSL_free(buf);
    if (clientssl) {
        SSL_shutdown(clientssl);
        SSL_free(clientssl);
    }
    if (serverssl) {
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    serverssl = clientssl = NULL;
    if (cfd != -1)
        close(cfd);
    if (sfd != -1)
        close(sfd);
    return testresult;
}

#define SENDFILE_SZ (16 * 4096)
#define SENDFILE_CHUNK (4 * 4096)
#define min(a, b) ((a) > (b) ? (b) : (a))

static int execute_test_ktls_sendfile(int tls_version, const char *cipher,
    int zerocopy)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    unsigned char *buf, *buf_dst;
    BIO *out = NULL, *in = NULL;
    int cfd = -1, sfd = -1, ffd, err;
    ssize_t chunk_size = 0;
    off_t chunk_off = 0;
    int testresult = 0;
    FILE *ffdp;
    SSL_CONNECTION *serversc;

    buf = OPENSSL_zalloc(SENDFILE_SZ);
    buf_dst = OPENSSL_zalloc(SENDFILE_SZ);
    if (!TEST_ptr(buf) || !TEST_ptr(buf_dst)
        || !TEST_true(create_test_sockets(&cfd, &sfd, SOCK_STREAM, NULL)))
        goto end;

    /* Skip this test if the platform does not support ktls */
    if (!ktls_chk_platform(sfd)) {
        testresult = TEST_skip("Kernel does not support KTLS");
        goto end;
    }

    if (is_fips && strstr(cipher, "CHACHA") != NULL) {
        testresult = TEST_skip("CHACHA is not supported in FIPS");
        goto end;
    }

    /* Create a session based on SHA-256 */
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            tls_version, tls_version,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (tls_version == TLS1_3_VERSION) {
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, cipher))
            || !TEST_true(SSL_CTX_set_ciphersuites(sctx, cipher)))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_set_cipher_list(cctx, cipher))
            || !TEST_true(SSL_CTX_set_cipher_list(sctx, cipher)))
            goto end;
    }

    if (!TEST_true(create_ssl_objects2(sctx, cctx, &serverssl,
            &clientssl, sfd, cfd)))
        goto end;

    if (!TEST_ptr(serversc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl)))
        goto end;

    if (!TEST_true(SSL_set_options(serverssl, SSL_OP_ENABLE_KTLS)))
        goto end;

    if (zerocopy) {
        if (!TEST_true(SSL_set_options(serverssl,
                SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE)))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (!BIO_get_ktls_send(serversc->wbio)) {
        testresult = TEST_skip("Failed to enable KTLS for %s cipher %s",
            tls_version == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2", cipher);
        goto end;
    }

    if (!TEST_int_gt(RAND_bytes_ex(libctx, buf, SENDFILE_SZ, 0), 0))
        goto end;

    out = BIO_new_file(tmpfilename, "wb");
    if (!TEST_ptr(out))
        goto end;

    if (BIO_write(out, buf, SENDFILE_SZ) != SENDFILE_SZ)
        goto end;

    BIO_free(out);
    out = NULL;
    in = BIO_new_file(tmpfilename, "rb");
    BIO_get_fp(in, &ffdp);
    ffd = fileno(ffdp);

    while (chunk_off < SENDFILE_SZ) {
        chunk_size = min(SENDFILE_CHUNK, SENDFILE_SZ - chunk_off);
        while ((err = SSL_sendfile(serverssl,
                    ffd,
                    chunk_off,
                    chunk_size,
                    0))
            != chunk_size) {
            if (SSL_get_error(serverssl, err) != SSL_ERROR_WANT_WRITE)
                goto end;
        }
        while ((err = SSL_read(clientssl,
                    buf_dst + chunk_off,
                    chunk_size))
            != chunk_size) {
            if (SSL_get_error(clientssl, err) != SSL_ERROR_WANT_READ)
                goto end;
        }

        /* verify the payload */
        if (!TEST_mem_eq(buf_dst + chunk_off,
                chunk_size,
                buf + chunk_off,
                chunk_size))
            goto end;

        chunk_off += chunk_size;
    }

    testresult = 1;
end:
    if (clientssl) {
        SSL_shutdown(clientssl);
        SSL_free(clientssl);
    }
    if (serverssl) {
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    serverssl = clientssl = NULL;
    BIO_free(out);
    BIO_free(in);
    if (cfd != -1)
        close(cfd);
    if (sfd != -1)
        close(sfd);
    OPENSSL_free(buf);
    OPENSSL_free(buf_dst);
    return testresult;
}

#ifndef OSSL_NO_USABLE_TLS1_3
/*
 * Test kTLS with SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: retry SSL_write() after
 * SSL_ERROR_WANT_WRITE using a different buffer pointer (same content) and
 * verify that the data arrives intact.
 */
static int test_ktls_moving_write_buffer(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    BIO *bio_retry = NULL, *bio_orig = NULL;
    int testresult = 0, cfd = -1, sfd = -1;
    unsigned char *buf_orig = NULL, *buf_retry = NULL;
    unsigned char outbuf[1024];
    const size_t bufsz = sizeof(outbuf);
    size_t written, readbytes, totread = 0, i;

    /* kTLS requires real sockets */
    if (!TEST_true(create_test_sockets(&cfd, &sfd, SOCK_STREAM, NULL)))
        goto end;

    /* Skip if the kernel does not support kTLS */
    if (!ktls_chk_platform(cfd)) {
        testresult = TEST_skip("Kernel does not support KTLS");
        goto end;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx,
            TLS_server_method(), TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx, "TLS_AES_128_GCM_SHA256")))
        goto end;

    if (!TEST_true(create_ssl_objects2(sctx, cctx, &serverssl,
            &clientssl, sfd, cfd)))
        goto end;

    /* Enable kTLS on the writing side (client) */
    if (!TEST_true(SSL_set_options(clientssl, SSL_OP_ENABLE_KTLS)))
        goto end;

    SSL_set_mode(clientssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_set_mode(clientssl, SSL_MODE_ENABLE_PARTIAL_WRITE);

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Get a reference to the original BIO to replace it later. */
    bio_orig = SSL_get_wbio(clientssl);
    if (!TEST_ptr(bio_orig) || !TEST_true(BIO_up_ref(bio_orig))) {
        bio_orig = NULL;
        goto end;
    }

    /* Skip if kTLS TX was not activated for this cipher */
    if (!BIO_get_ktls_send(bio_orig)) {
        testresult = TEST_skip("kTLS send not supported");
        goto end;
    }

    /* Swap write BIO to force WANT_WRITE */
    bio_retry = BIO_new(bio_s_always_retry());
    if (!TEST_ptr(bio_retry))
        goto end;

    SSL_set0_wbio(clientssl, bio_retry);
    bio_retry = NULL; /* ownership transferred to clientssl */

    /* Allocate two buffers with identical content but different addresses */
    buf_orig = OPENSSL_malloc(bufsz);
    buf_retry = OPENSSL_malloc(bufsz);
    if (!TEST_ptr(buf_orig) || !TEST_ptr(buf_retry))
        goto end;

    for (i = 0; i < bufsz; i++)
        buf_orig[i] = buf_retry[i] = (unsigned char)(i & 0xff);

    /* First write attempt - will fail with WANT_WRITE */
    if (!TEST_false(SSL_write_ex(clientssl, buf_orig, bufsz, &written))
        || !TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_WRITE))
        goto end;

    /* Restore the real socket BIO so the retry can actually send data */
    SSL_set0_wbio(clientssl, bio_orig);
    bio_orig = NULL;

    /* Poison and free the original buffer */
    memset(buf_orig, 0xDE, bufsz);
    OPENSSL_free(buf_orig);
    buf_orig = NULL;

    /* Retry with a different buffer pointer */
    if (!TEST_true(SSL_write_ex(clientssl, buf_retry, bufsz, &written)))
        goto end;

    /* Read the data on the server side */
    totread = 0;
    while (totread < bufsz) {
        if (!SSL_read_ex(serverssl, outbuf + totread, bufsz - totread,
                &readbytes)) {
            if (!TEST_int_eq(SSL_get_error(serverssl, 0), SSL_ERROR_WANT_READ))
                goto end;
        } else {
            totread += readbytes;
        }
    }

    /* Verify data integrity */
    if (!TEST_mem_eq(buf_retry, bufsz, outbuf, totread))
        goto end;

    testresult = 1;
end:
    OPENSSL_free(buf_orig);
    OPENSSL_free(buf_retry);
    if (clientssl != NULL) {
        SSL_shutdown(clientssl);
        SSL_free(clientssl);
    }
    if (serverssl != NULL) {
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free_all(bio_orig);
    if (cfd != -1)
        close(cfd);
    if (sfd != -1)
        close(sfd);
    return testresult;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) */

static struct ktls_test_cipher {
    int tls_version;
    const char *cipher;
} ktls_test_ciphers[] = {
#if !defined(OPENSSL_NO_TLS1_2)
#ifdef OPENSSL_KTLS_AES_GCM_128
    { TLS1_2_VERSION, "AES128-GCM-SHA256" },
#endif
#ifdef OPENSSL_KTLS_AES_CCM_128
    { TLS1_2_VERSION, "AES128-CCM" },
#endif
#ifdef OPENSSL_KTLS_AES_GCM_256
    { TLS1_2_VERSION, "AES256-GCM-SHA384" },
#endif
#ifdef OPENSSL_KTLS_CHACHA20_POLY1305
#ifndef OPENSSL_NO_EC
    { TLS1_2_VERSION, "ECDHE-RSA-CHACHA20-POLY1305" },
#endif
#endif
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3)
#ifdef OPENSSL_KTLS_AES_GCM_128
    { TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256" },
#endif
#ifdef OPENSSL_KTLS_AES_CCM_128
    { TLS1_3_VERSION, "TLS_AES_128_CCM_SHA256" },
#endif
#ifdef OPENSSL_KTLS_AES_GCM_256
    { TLS1_3_VERSION, "TLS_AES_256_GCM_SHA384" },
#endif
#ifdef OPENSSL_KTLS_CHACHA20_POLY1305
    { TLS1_3_VERSION, "TLS_CHACHA20_POLY1305_SHA256" },
#endif
#endif
};

#define NUM_KTLS_TEST_CIPHERS OSSL_NELEM(ktls_test_ciphers)

static int test_ktls(int test)
{
    struct ktls_test_cipher *cipher;
    int cis_ktls, sis_ktls;

    OPENSSL_assert(test / 4 < (int)NUM_KTLS_TEST_CIPHERS);
    cipher = &ktls_test_ciphers[test / 4];

    cis_ktls = (test & 1) != 0;
    sis_ktls = (test & 2) != 0;

    return execute_test_ktls(cis_ktls, sis_ktls, cipher->tls_version,
        cipher->cipher);
}

static int test_ktls_sendfile(int test)
{
    struct ktls_test_cipher *cipher;
    int tst = test >> 1;

    OPENSSL_assert(tst < (int)NUM_KTLS_TEST_CIPHERS);
    cipher = &ktls_test_ciphers[tst];

    return execute_test_ktls_sendfile(cipher->tls_version, cipher->cipher,
        test & 1);
}
#endif

static int test_large_message_tls(void)
{
    return execute_test_large_message(TLS_server_method(), TLS_client_method(),
        TLS1_VERSION, 0, 0);
}

static int test_large_message_tls_read_ahead(void)
{
    return execute_test_large_message(TLS_server_method(), TLS_client_method(),
        TLS1_VERSION, 0, 1);
}

#ifndef OPENSSL_NO_DTLS
static int test_large_message_dtls(void)
{
#ifdef OPENSSL_NO_DTLS1_2
    /* Not supported in the FIPS provider */
    if (is_fips)
        return 1;
#endif
    /*
     * read_ahead is not relevant to DTLS because DTLS always acts as if
     * read_ahead is set.
     */
    return execute_test_large_message(DTLS_server_method(),
        DTLS_client_method(),
        DTLS1_VERSION, 0, 0);
}
#endif

/*
 * Test we can successfully send the maximum amount of application data. We
 * test each protocol version individually, each with and without EtM enabled.
 * TLSv1.3 doesn't use EtM so technically it is redundant to test both but it is
 * simpler this way. We also test all combinations with and without the
 * SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS option which affects the size of the
 * underlying buffer.
 */
static int test_large_app_data(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, prot;
    unsigned char *msg, *buf = NULL;
    size_t written, readbytes;
    const SSL_METHOD *smeth = TLS_server_method();
    const SSL_METHOD *cmeth = TLS_client_method();

    switch (tst >> 2) {
    case 0:
#ifndef OSSL_NO_USABLE_TLS1_3
        prot = TLS1_3_VERSION;
        break;
#else
        return TEST_skip("TLS 1.3 not supported");
#endif

    case 1:
#ifndef OPENSSL_NO_TLS1_2
        prot = TLS1_2_VERSION;
        break;
#else
        return TEST_skip("TLS 1.2 not supported");
#endif

    case 2:
#ifndef OPENSSL_NO_TLS1_1
        prot = TLS1_1_VERSION;
        break;
#else
        return TEST_skip("TLS 1.1 not supported");
#endif

    case 3:
#ifndef OPENSSL_NO_TLS1
        prot = TLS1_VERSION;
        break;
#else
        return TEST_skip("TLS 1 not supported");
#endif

    case 4:
        return TEST_skip("SSL 3 not supported");

    case 5:
#ifndef OPENSSL_NO_DTLS1_2
        prot = DTLS1_2_VERSION;
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        break;
#else
        return TEST_skip("DTLS 1.2 not supported");
#endif

    case 6:
#ifndef OPENSSL_NO_DTLS1
        if (is_fips)
            return TEST_skip("DTLS 1 not supported by FIPS provider");
        prot = DTLS1_VERSION;
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        break;
#else
        return TEST_skip("DTLS 1 not supported");
#endif

    default:
        /* Shouldn't happen */
        return 0;
    }

    if (is_fips && prot < TLS1_2_VERSION)
        return TEST_skip("TLS versions < 1.2 not supported by FIPS provider");

    /* Maximal sized message of zeros */
    msg = OPENSSL_zalloc(SSL3_RT_MAX_PLAIN_LENGTH);
    if (!TEST_ptr(msg))
        goto end;

    buf = OPENSSL_malloc(SSL3_RT_MAX_PLAIN_LENGTH + 1);
    if (!TEST_ptr(buf))
        goto end;
    /* Set whole buffer to all bits set */
    memset(buf, 0xff, SSL3_RT_MAX_PLAIN_LENGTH + 1);

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, prot, prot,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (prot < TLS1_2_VERSION || prot == DTLS1_VERSION) {
        /* Older protocol versions need SECLEVEL=0 due to SHA1 usage */
        if (!TEST_true(SSL_CTX_set_cipher_list(cctx, "DEFAULT:@SECLEVEL=0"))
            || !TEST_true(SSL_CTX_set_cipher_list(sctx,
                "DEFAULT:@SECLEVEL=0")))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if ((tst & 1) != 0) {
        /* Setting this option gives us a minimally sized underlying buffer */
        if (!TEST_true(SSL_set_options(serverssl,
                SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS))
            || !TEST_true(SSL_set_options(clientssl,
                SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS)))
            goto end;
    }

    if ((tst & 2) != 0) {
        /*
         * Setting this option means the MAC is added before encryption
         * giving us a larger record for the encryption process
         */
        if (!TEST_true(SSL_set_options(serverssl, SSL_OP_NO_ENCRYPT_THEN_MAC))
            || !TEST_true(SSL_set_options(clientssl,
                SSL_OP_NO_ENCRYPT_THEN_MAC)))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_true(SSL_write_ex(clientssl, msg, SSL3_RT_MAX_PLAIN_LENGTH,
            &written))
        || !TEST_size_t_eq(written, SSL3_RT_MAX_PLAIN_LENGTH))
        goto end;

    /* We provide a buffer slightly larger than what we are actually expecting */
    if (!TEST_true(SSL_read_ex(serverssl, buf, SSL3_RT_MAX_PLAIN_LENGTH + 1,
            &readbytes)))
        goto end;

    if (!TEST_mem_eq(msg, written, buf, readbytes))
        goto end;

    testresult = 1;
end:
    OPENSSL_free(msg);
    OPENSSL_free(buf);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3) \
    || !defined(OPENSSL_NO_DTLS)
static CRYPTO_free_fn rbuf_watch_free_save;
static const unsigned char *rbuf_watch_buf;
static size_t rbuf_watch_len;
static int rbuf_watch_seen;
static int rbuf_watch_dirty;

/*
 * Free hook used by free_and_check_rbuf_cleansed(): when the watched read
 * buffer is released, record whether any byte of it was left uncleansed.
 */
static void rbuf_watch_free(void *ptr, const char *file, int line)
{
    size_t i;

    if (ptr != NULL && ptr == rbuf_watch_buf) {
        rbuf_watch_seen = 1;
        for (i = 0; i < rbuf_watch_len; i++) {
            if (rbuf_watch_buf[i] != 0) {
                rbuf_watch_dirty = 1;
                break;
            }
        }
    }
    rbuf_watch_free_save(ptr, file, line);
}

/*
 * Free |s| and check that the read buffer of its record layer is cleansed
 * before it is released. |s| is freed in all cases.
 */
static int free_and_check_rbuf_cleansed(SSL *s)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(s);
    TLS_BUFFER *rbuf;

    if (!TEST_ptr(sc) || !TEST_ptr(sc->rlayer.rrl)
        || !TEST_ptr(sc->rlayer.rrl->rbuf.buf)) {
        SSL_free(s);
        return 0;
    }
    rbuf = &sc->rlayer.rrl->rbuf;
    rbuf_watch_buf = rbuf->buf;
    rbuf_watch_len = rbuf->len;
    rbuf_watch_seen = 0;
    rbuf_watch_dirty = 0;

    CRYPTO_get_mem_functions(NULL, NULL, &rbuf_watch_free_save);
    if (!TEST_true(CRYPTO_set_mem_functions(NULL, NULL, rbuf_watch_free))) {
        SSL_free(s);
        return 0;
    }
    SSL_free(s);
    CRYPTO_set_mem_functions(NULL, NULL, rbuf_watch_free_save);
    rbuf_watch_buf = NULL;

    return TEST_true(rbuf_watch_seen) && TEST_false(rbuf_watch_dirty);
}

static int execute_cleanse_plaintext(const SSL_METHOD *smeth,
    const SSL_METHOD *cmeth,
    int min_version, int max_version,
    int free_unread)
{
    size_t i;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    const unsigned char *zbuf;
    SSL_CONNECTION *serversc;
    TLS_RECORD *rr;

    static unsigned char cbuf[16000];
    static unsigned char sbuf[16000];

    if (!TEST_true(create_ssl_ctx_pair(libctx,
            smeth, cmeth,
            min_version, max_version,
            &sctx, &cctx, cert,
            privkey)))
        goto end;

#ifdef OPENSSL_NO_DTLS1_2
    if (smeth == DTLS_server_method()) {
        /* Not supported in the FIPS provider */
        if (is_fips) {
            testresult = 1;
            goto end;
        }
        /*
         * Default sigalgs are SHA1 based in <DTLS1.2 which is in security
         * level 0
         */
        if (!TEST_true(SSL_CTX_set_cipher_list(sctx, "DEFAULT:@SECLEVEL=0"))
            || !TEST_true(SSL_CTX_set_cipher_list(cctx,
                "DEFAULT:@SECLEVEL=0")))
            goto end;
    }
#endif

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_options(serverssl, SSL_OP_CLEANSE_PLAINTEXT)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    for (i = 0; i < sizeof(cbuf); i++) {
        cbuf[i] = i & 0xff;
    }

    if (!TEST_int_eq(SSL_write(clientssl, cbuf, sizeof(cbuf)), sizeof(cbuf)))
        goto end;

    if (!TEST_int_eq(SSL_peek(serverssl, &sbuf, sizeof(sbuf)), sizeof(sbuf)))
        goto end;

    if (!TEST_mem_eq(cbuf, sizeof(cbuf), sbuf, sizeof(sbuf)))
        goto end;

    /*
     * Since we called SSL_peek(), we know the data in the record
     * layer is a plaintext record. We can gather the pointer to check
     * for zeroization after SSL_read().
     */
    if (!TEST_ptr(serversc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl)))
        goto end;
    rr = serversc->rlayer.tlsrecs;

    zbuf = &rr->data[rr->off];
    if (!TEST_size_t_eq(rr->length, sizeof(cbuf)))
        goto end;

    /*
     * After SSL_peek() the plaintext must still be stored in the
     * record.
     */
    if (!TEST_mem_eq(cbuf, sizeof(cbuf), zbuf, sizeof(cbuf)))
        goto end;

    if (free_unread) {
        /*
         * Free the connection with the plaintext still unread: the record
         * layer must cleanse its read buffer when it is released.
         */
        testresult = free_and_check_rbuf_cleansed(serverssl);
        serverssl = NULL;
        goto end;
    }

    memset(sbuf, 0, sizeof(sbuf));
    if (!TEST_int_eq(SSL_read(serverssl, &sbuf, sizeof(sbuf)), sizeof(sbuf)))
        goto end;

    if (!TEST_mem_eq(cbuf, sizeof(cbuf), sbuf, sizeof(cbuf)))
        goto end;

    /* Check if rbuf is cleansed */
    memset(cbuf, 0, sizeof(cbuf));
    if (!TEST_mem_eq(cbuf, sizeof(cbuf), zbuf, sizeof(cbuf)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /*                                                                \
        * !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3) \
        * || !defined(OPENSSL_NO_DTLS)                                   \
        */

/*
 * Test SSL_OP_CLEANSE_PLAINTEXT
 * Test 0: the plaintext is cleansed once it has been read
 * Test 1: the plaintext is cleansed when the connection is freed with the
 *         data still unread
 */
static int test_cleanse_plaintext(int idx)
{
#if !defined(OPENSSL_NO_TLS1_2)
    if (!TEST_true(execute_cleanse_plaintext(TLS_server_method(),
            TLS_client_method(),
            TLS1_2_VERSION,
            TLS1_2_VERSION,
            idx)))
        return 0;

#endif

#if !defined(OSSL_NO_USABLE_TLS1_3)
    if (!TEST_true(execute_cleanse_plaintext(TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION,
            TLS1_3_VERSION,
            idx)))
        return 0;
#endif

#if !defined(OPENSSL_NO_DTLS1_2)
    if (!TEST_true(execute_cleanse_plaintext(DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_2_VERSION,
            DTLS1_2_VERSION,
            idx)))
        return 0;
#endif

#if !defined(OSSL_NO_USABLE_DTLS1_3)
    if (!TEST_true(execute_cleanse_plaintext(DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_3_VERSION,
            DTLS1_3_VERSION,
            idx)))
        return 0;
#endif
    return 1;
}

#if !defined(OSSL_NO_USABLE_DTLS1_3)
/*
 * Test that a DTLS 1.3 read epoch bump does not crash when
 * SSL_MODE_RELEASE_BUFFERS and SSL_OP_CLEANSE_PLAINTEXT are both set: the old
 * epoch's read buffer may already have been released by
 * tls_release_record(), and dtls_set_prev_epoch_rl() must not release it
 * again.
 */
static int test_dtls13_release_buffers_cleanse(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx,
            DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_3_VERSION,
            DTLS1_3_VERSION,
            &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_mode(serverssl, SSL_MODE_RELEASE_BUFFERS))
        || !TEST_true(SSL_set_options(serverssl, SSL_OP_CLEANSE_PLAINTEXT))
        || !TEST_true(SSL_set_mode(clientssl, SSL_MODE_RELEASE_BUFFERS))
        || !TEST_true(SSL_set_options(clientssl, SSL_OP_CLEANSE_PLAINTEXT)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif

#ifndef OPENSSL_NO_OCSP
static OCSP_RESPONSE *create_ocsp_resp(X509 *ssl_cert, X509 *issuer, int status,
    const char *signer_key_files, const char *signer_cert_files)
{
    ASN1_TIME *thisupd = X509_gmtime_adj(NULL, 0);
    ASN1_TIME *nextupd = X509_time_adj_ex(NULL, 1, 0, NULL);
    OCSP_CERTID *cert_id = NULL;
    char *signer_key_file = NULL;
    char *signer_cert_file = NULL;
    EVP_PKEY *signer_key = NULL;
    X509 *signer_cert = NULL;
    OCSP_RESPONSE *ocsp_resp = NULL;
    EVP_MD *md = EVP_MD_fetch(libctx, "SHA-256", NULL);
    OCSP_BASICRESP *bs = OCSP_BASICRESP_new();

    if (signer_key_files != NULL && signer_cert_files != NULL) {
        cert_id = OCSP_cert_to_id(md, ssl_cert, issuer);
        OCSP_basic_add1_status(bs, cert_id, status, 0, thisupd, thisupd, nextupd);

        signer_key_file = test_mk_file_path(certsdir, signer_key_files);
        if (!TEST_ptr(signer_key = load_pkey_pem(signer_key_file, libctx)))
            goto end;
        signer_cert_file = test_mk_file_path(certsdir, signer_cert_files);
        if (!TEST_ptr(signer_cert = load_cert_pem(signer_cert_file, libctx))
            || !TEST_true(OCSP_basic_sign(bs, signer_cert, signer_key, EVP_sha256(),
                NULL, OCSP_NOCERTS)))
            goto end;
        ocsp_resp = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, bs);
    } else {
        ocsp_resp = OCSP_response_create(status, NULL);
    }

end:
    OPENSSL_free(signer_key_file);
    OPENSSL_free(signer_cert_file);
    X509_free(signer_cert);
    EVP_PKEY_free(signer_key);
    ASN1_UTCTIME_free(thisupd);
    ASN1_TIME_free(nextupd);
    OCSP_BASICRESP_free(bs);
    OCSP_CERTID_free(cert_id);
    EVP_MD_free(md);

    return ocsp_resp;
}

static int ocsp_server_cb_single(SSL *s, void *arg)
{
    int *argi = (int *)arg;
    STACK_OF(X509) *server_certs = NULL;
    X509 *ssl_cert = NULL;
    X509 *issuer = NULL;
    OCSP_RESPONSE *ocsp_resp;
    STACK_OF(OCSP_RESPID) *ids = NULL;
    OCSP_RESPID *id = NULL;
    unsigned char *ocsp_resp_der = NULL;
    int resplen = 0;

    if (*argi == 2) {
        /* In this test we are expecting exactly 1 OCSP_RESPID */
        SSL_get_tlsext_status_ids(s, &ids);
        if (ids == NULL || sk_OCSP_RESPID_num(ids) != 1)
            return SSL_TLSEXT_ERR_ALERT_FATAL;

        id = sk_OCSP_RESPID_value(ids, 0);
        if (id == NULL || !OCSP_RESPID_match_ex(id, ocspcert, libctx, NULL))
            return SSL_TLSEXT_ERR_ALERT_FATAL;
    } else if (*argi != 1) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    ssl_cert = SSL_get_certificate(s);
    SSL_get0_chain_certs(s, &server_certs);
    issuer = sk_X509_value(server_certs, 0);

    ocsp_resp = create_ocsp_resp(ssl_cert, issuer, V_OCSP_CERTSTATUS_GOOD,
        ocsp_signer_key, ocsp_signer_cert);
    if (!TEST_ptr(ocsp_resp))
        return SSL_TLSEXT_ERR_ALERT_FATAL;

    resplen = i2d_OCSP_RESPONSE(ocsp_resp, &ocsp_resp_der);
    OCSP_RESPONSE_free(ocsp_resp);

    /* This is a set0 kind of function. The ownership is transferred. */
    if (!TEST_true(SSL_set_tlsext_status_ocsp_resp(s, ocsp_resp_der, resplen))) {
        OPENSSL_free(ocsp_resp_der);
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    ocsp_server_called = 1;
    return SSL_TLSEXT_ERR_OK;
}

static int ocsp_client_cb_single(SSL *s, void *arg)
{
    int *argi = (int *)arg;
    const unsigned char *resp, *p;
    OCSP_RESPONSE *rsp;
    int len, resp_status;

    if (*argi != 1 && *argi != 2)
        return 0;

    len = SSL_get_tlsext_status_ocsp_resp(s, &resp);
    p = resp;
    rsp = d2i_OCSP_RESPONSE(NULL, &p, len);
    if (!TEST_ptr(rsp))
        return 0;
    resp_status = OCSP_response_status(rsp);
    OCSP_RESPONSE_free(rsp);
    if (resp_status != OCSP_RESPONSE_STATUS_SUCCESSFUL)
        return 0;

    ocsp_client_called = 1;
    return 1;
}

static int verify_cb_capture_error(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    if (!preverify_ok && ocsp_verify_error == X509_V_OK)
        ocsp_verify_error = X509_STORE_CTX_get_error(x509_ctx);
    return preverify_ok;
}

static int test_tlsext_status_type(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");
    char *skey = test_mk_file_path(certsdir, "leaf.key");
    char *leaf = test_mk_file_path(certsdir, "leaf.pem");
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    STACK_OF(OCSP_RESPID) *ids = NULL;
    OCSP_RESPID *id = NULL;
    BIO *certbio = NULL;
    OSSL_LIB_CTX *tmpctx = OSSL_LIB_CTX_set0_default(libctx);

    if (!create_ssl_ctx_pair(libctx, TLS_server_method(), TLS_client_method(),
            TLS1_VERSION, 0,
            &sctx, &cctx, leaf, skey))
        goto end;
    if (SSL_CTX_use_certificate_chain_file(sctx, leaf_chain) <= 0)
        goto end;
    if (SSL_CTX_get_tlsext_status_type(cctx) != -1)
        goto end;

    /* First just do various checks getting and setting tlsext_status_type */

    clientssl = SSL_new(cctx);
    if (!TEST_ptr(clientssl))
        goto end;
    if (!TEST_int_eq(SSL_get_tlsext_status_type(clientssl), -1)
        || !TEST_true(SSL_set_tlsext_status_type(clientssl,
            TLSEXT_STATUSTYPE_ocsp))
        || !TEST_int_eq(SSL_get_tlsext_status_type(clientssl),
            TLSEXT_STATUSTYPE_ocsp))
        goto end;

    SSL_free(clientssl);
    clientssl = NULL;

    if (!SSL_CTX_set_tlsext_status_type(cctx, TLSEXT_STATUSTYPE_ocsp)
        || SSL_CTX_get_tlsext_status_type(cctx) != TLSEXT_STATUSTYPE_ocsp)
        goto end;

    clientssl = SSL_new(cctx);
    if (!TEST_ptr(clientssl))
        goto end;
    if (SSL_get_tlsext_status_type(clientssl) != TLSEXT_STATUSTYPE_ocsp)
        goto end;
    SSL_free(clientssl);
    clientssl = NULL;

    /*
     * Now actually do a handshake and check OCSP information is exchanged and
     * the callbacks get called
     */
    SSL_CTX_set_tlsext_status_cb(cctx, ocsp_client_cb_single);
    SSL_CTX_set_tlsext_status_arg(cctx, &cdummyarg);
    SSL_CTX_set_tlsext_status_cb(sctx, ocsp_server_cb_single);
    SSL_CTX_set_tlsext_status_arg(sctx, &cdummyarg);
    ocsp_client_called = 0;
    ocsp_server_called = 0;
    cdummyarg = 1;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(ocsp_client_called)
        || !TEST_true(ocsp_server_called))
        goto end;
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = NULL;
    clientssl = NULL;

    /* Try again but this time force the server side callback to fail */
    ocsp_client_called = 0;
    ocsp_server_called = 0;
    cdummyarg = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        /* This should fail because the callback will fail */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_false(ocsp_client_called)
        || !TEST_false(ocsp_server_called))
        goto end;
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = NULL;
    clientssl = NULL;

    /*
     * This time we'll get the client to send an OCSP_RESPID that it will
     * accept.
     */
    ocsp_client_called = 0;
    ocsp_server_called = 0;
    cdummyarg = 2;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    /*
     * We'll just use any old cert for this test - it doesn't have to be an OCSP
     * specific one. We'll use the server cert.
     */
    if (!TEST_ptr(certbio = BIO_new_file(cert, "r"))
        || !TEST_ptr(id = OCSP_RESPID_new())
        || !TEST_ptr(ids = sk_OCSP_RESPID_new_null())
        || !TEST_ptr(ocspcert = X509_new_ex(libctx, NULL))
        || !TEST_ptr(PEM_read_bio_X509(certbio, &ocspcert, NULL, NULL))
        || !TEST_true(OCSP_RESPID_set_by_key_ex(id, ocspcert, libctx, NULL))
        || !TEST_true(sk_OCSP_RESPID_push(ids, id)))
        goto end;
    id = NULL;
    SSL_set_tlsext_status_ids(clientssl, ids);
    /* Control has been transferred */
    ids = NULL;

    BIO_free(certbio);
    certbio = NULL;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(ocsp_client_called)
        || !TEST_true(ocsp_server_called))
        goto end;

    /*
     * Test that a stapled OCSP response signed by the leaf certificate
     * (unauthorized signer) is rejected when X509_V_FLAG_OCSP_RESP_CHECK
     * is enabled.  Reuse the existing sctx/cctx, adding only the trust
     * anchor, verify callback, and OCSP response check flag.
     */
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    ocsp_signer_key = "leaf.key";
    ocsp_signer_cert = "leaf.pem";
    ocsp_server_called = 0;
    ocsp_verify_error = X509_V_OK;
    cdummyarg = 1;

    {
        char *root = test_mk_file_path(certsdir, "rootCA.pem");

        if (!TEST_ptr(root)
            || !TEST_true(SSL_CTX_load_verify_locations(cctx, root, NULL))) {
            OPENSSL_free(root);
            goto end;
        }
        OPENSSL_free(root);
    }
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, verify_cb_capture_error);
    {
        X509_VERIFY_PARAM *vpm = X509_VERIFY_PARAM_new();

        if (!TEST_ptr(vpm))
            goto end;
        X509_VERIFY_PARAM_set_flags(vpm, X509_V_FLAG_OCSP_RESP_CHECK);
        if (!TEST_true(SSL_CTX_set1_param(cctx, vpm))) {
            X509_VERIFY_PARAM_free(vpm);
            goto end;
        }
        X509_VERIFY_PARAM_free(vpm);
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_int_eq(ocsp_server_called, 1)
        || !TEST_int_eq(ocsp_verify_error, X509_V_ERR_OCSP_VERIFY_FAILED))
        goto end;

    testresult = 1;

end:
    ocsp_signer_key = "subinterCA.key";
    ocsp_signer_cert = "subinterCA.pem";
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(leaf_chain);
    OPENSSL_free(skey);
    OPENSSL_free(leaf);
    sk_OCSP_RESPID_pop_free(ids, OCSP_RESPID_free);
    OCSP_RESPID_free(id);
    BIO_free(certbio);
    X509_free(ocspcert);
    OSSL_LIB_CTX_set0_default(tmpctx);
    ocspcert = NULL;

    return testresult;
}

#ifndef OSSL_NO_USABLE_TLS1_3
static int ocsp_server_cb_multi(SSL *s, void *arg)
{
    int *argi = (int *)arg;
    const SSL_CONNECTION *sc = SSL_CONNECTION_FROM_CONST_SSL(s);
    X509 *ssl_cert = NULL;
    X509 *issuer = NULL;
    int i, num = 0;
    STACK_OF(X509) *server_certs = NULL;
    OCSP_RESPONSE *ocsp_resp;
    STACK_OF(OCSP_RESPONSE) *sk_resp = NULL;
    char *signer_key_files[] = { "subinterCA.key", "interCA.key", "rootCA.key" };
    char *signer_cert_files[] = { "subinterCA.pem", "interCA.pem", "rootCA.pem" };
    int ret = SSL_TLSEXT_ERR_ALERT_FATAL;

    if (*argi != 1 && *argi != 3)
        goto end;

    ocsp_server_called += 1;

    SSL_get0_chain_certs(s, &server_certs);

    if (server_certs != NULL && sc != NULL) {
        /* certificate chain is available */
        num = sk_X509_num(server_certs);
    } else if (sc != NULL) {
        /*
         * certificate chain is not available,
         * set num to 1 for server certificate
         */
        num = 1;
    }

    /* in the test case with arg = 1 we only send the EE certificate response */
    if (*argi == 1)
        num = *argi;

    sk_resp = sk_OCSP_RESPONSE_new_reserve(NULL, num);
    if (sk_resp == NULL)
        goto end;

    for (i = 0; i < num; i++) {
        if (i == 0) {
            /* get OCSP response for server certificate first */
            ssl_cert = SSL_get_certificate(s);
        } else {
            /*
             * for each certificate in chain (except root) get
             * the OCSP response
             */
            ssl_cert = sk_X509_value(server_certs, i - 1);
        }

        issuer = sk_X509_value(server_certs, i);

        if (ocsp_server_called == 3 && i == 0)
            ocsp_resp = create_ocsp_resp(ssl_cert, issuer, OCSP_RESPONSE_STATUS_MALFORMEDREQUEST,
                NULL, NULL);
        else if (ocsp_server_called == 4 && i == 0)
            ocsp_resp = create_ocsp_resp(ssl_cert, issuer, V_OCSP_CERTSTATUS_REVOKED,
                signer_key_files[i], signer_cert_files[i]);
        else
            ocsp_resp = create_ocsp_resp(ssl_cert, issuer, V_OCSP_CERTSTATUS_GOOD,
                signer_key_files[i], signer_cert_files[i]);

        sk_OCSP_RESPONSE_push(sk_resp, ocsp_resp);
    }

    ret = SSL_TLSEXT_ERR_OK;

    (void)SSL_set0_tlsext_status_ocsp_resp_ex(s, sk_resp);

end:
    return ret;
}

static int ocsp_client_cb_multi(SSL *s, void *arg)
{
    int *argi = (int *)arg;
    STACK_OF(OCSP_RESPONSE) *sk_resp = NULL;
    OCSP_RESPONSE *resp = NULL;
    STACK_OF(X509) *server_certs = NULL;
    X509 *ssl_cert = NULL, *issuer_cert = NULL;
    OCSP_BASICRESP *bs = NULL;
    OCSP_CERTID *cert_id = NULL;
    OCSP_SINGLERESP *sr = NULL;
    OCSP_CERTID *cid = NULL;
    ASN1_OBJECT *cert_id_md_oid;
    const EVP_MD *cert_id_md;
    int i, num = 0;
    int testresult = 0;

    SSL_get0_tlsext_status_ocsp_resp_ex(s, &sk_resp);
    num = sk_OCSP_RESPONSE_num(sk_resp);

    /* check if we get as many OCSP responses as expected */
    if (*argi < 1 || *argi > 3 || num != *argi)
        return 0;

    ocsp_client_called += 1;

    server_certs = SSL_get_peer_cert_chain(s);

    /*
     * check if OCSP responses for all certificates in the chain are received
     * and they are in the correct order
     */
    for (i = 0; i < num; i++) {
        if ((ssl_cert = sk_X509_value(server_certs, i)) == NULL)
            return 0;

        /* for a selfsigned certificate we expect no OCSP response */
        if (X509_self_signed(ssl_cert, 0))
            continue;

        if ((resp = sk_OCSP_RESPONSE_value(sk_resp, i)) == NULL)
            break;

        if (ocsp_client_called != 3) {
            if (OCSP_response_status(resp) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
                resp = NULL;
                break;
            }
            if ((bs = OCSP_response_get1_basic(resp)) == NULL)
                break;
            /* we send a OCSP response with one single response so we check only the first */
            if ((sr = OCSP_resp_get0(bs, 0)) == NULL) {
                resp = NULL;
                break;
            }

            /* determine the md algorithm which was used to create cert id */
            cid = (OCSP_CERTID *)OCSP_SINGLERESP_get0_id(sr);
            OCSP_id_get0_info(NULL, &cert_id_md_oid, NULL, NULL, cid);
            if (cert_id_md_oid != NULL)
                cert_id_md = EVP_get_digestbyobj(cert_id_md_oid);
            else
                cert_id_md = NULL;

            issuer_cert = sk_X509_value(server_certs, i + 1);
            if (issuer_cert == NULL) {
                resp = NULL;
                break;
            }
            /* search the stack for the requested OCSP response */
            cert_id = OCSP_cert_to_id(cert_id_md, ssl_cert, issuer_cert);
            if (cert_id == NULL) {
                resp = NULL;
                break;
            }
            if (OCSP_resp_find(bs, cert_id, -1) < 0)
                resp = NULL;

            OCSP_BASICRESP_free(bs);
            bs = NULL;
            OCSP_CERTID_free(cert_id);
            cert_id = NULL;
        } else {
            /* in that test case we expect a OCSP response with an error status */
            if (OCSP_response_status(resp) != OCSP_RESPONSE_STATUS_MALFORMEDREQUEST) {
                resp = NULL;
                break;
            }
        }

        if (resp == NULL)
            break;
    }

    testresult = resp != NULL;

    OCSP_BASICRESP_free(bs);
    OCSP_CERTID_free(cert_id);

    return testresult;
}

static int verify_cb_multi_stapling(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    int res = preverify_ok;

    /* in that test cases the verify of the first response should be not ok */
    if (ocsp_server_called == 3 || ocsp_server_called == 4)
        if (ocsp_verify_cb_called == 0 && preverify_ok == 0)
            res = 1;

    ocsp_verify_cb_called += 1;

    return res;
}

static int test_tlsext_status_type_multi(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char *leaf_chain = test_mk_file_path(certsdir, "leaf-chain.pem");
    char *skey = test_mk_file_path(certsdir, "leaf.key");
    char *leaf = test_mk_file_path(certsdir, "leaf.pem");
    char *root = test_mk_file_path(certsdir, "rootCA.pem");
    OSSL_LIB_CTX *tmpctx = OSSL_LIB_CTX_set0_default(libctx);
    X509_VERIFY_PARAM *vpm = X509_VERIFY_PARAM_new(), *out_vpm = NULL;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), TLS_client_method(),
            TLS1_VERSION, 0, &sctx, &cctx, leaf, skey)))
        goto end;
    if (!TEST_int_ge(SSL_CTX_use_certificate_chain_file(sctx, leaf_chain), 0))
        goto end;
    if (!TEST_true(SSL_CTX_load_verify_locations(cctx, root, NULL)))
        goto end;
    if (!TEST_int_eq(SSL_CTX_get_tlsext_status_type(cctx), -1))
        goto end;

    /* set verify callback function */
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, verify_cb_multi_stapling);

    /* First just do various checks getting and setting tlsext_status_type */
    clientssl = SSL_new(cctx);
    if (!TEST_ptr(clientssl))
        goto end;
    if (!TEST_int_eq(SSL_get_tlsext_status_type(clientssl), -1)
        || !TEST_true(SSL_set_tlsext_status_type(clientssl,
            TLSEXT_STATUSTYPE_ocsp))
        || !TEST_int_eq(SSL_get_tlsext_status_type(clientssl),
            TLSEXT_STATUSTYPE_ocsp))
        goto end;

    SSL_free(clientssl);
    clientssl = NULL;

    if (!TEST_true(SSL_CTX_set_tlsext_status_type(cctx, TLSEXT_STATUSTYPE_ocsp))
        || TEST_int_ne(SSL_CTX_get_tlsext_status_type(cctx), TLSEXT_STATUSTYPE_ocsp))
        goto end;

    /*
     * Now actually do a handshake and check OCSP information is exchanged and
     * the callbacks get called
     */
    SSL_CTX_set_tlsext_status_cb(cctx, ocsp_client_cb_multi);
    SSL_CTX_set_tlsext_status_arg(cctx, &cdummyarg);
    SSL_CTX_set_tlsext_status_cb(sctx, ocsp_server_cb_multi);
    SSL_CTX_set_tlsext_status_arg(sctx, &cdummyarg);
    ocsp_client_called = 0;
    ocsp_server_called = 0;
    ocsp_verify_cb_called = 0;
    cdummyarg = 3; /* expect three OCSP responses */
    X509_VERIFY_PARAM_set_flags(vpm, X509_V_FLAG_OCSP_RESP_CHECK | X509_V_FLAG_OCSP_RESP_CHECK_ALL);
    if (!TEST_true(SSL_CTX_set1_param(cctx, vpm)))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(ocsp_client_called, 1) || !TEST_int_eq(ocsp_server_called, 1)
        || !TEST_true(ocsp_verify_cb_called))
        goto end;

    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = NULL;
    clientssl = NULL;

    /*
     * This time we only transfer the OCSP information for the server certificate
     */
    ocsp_verify_cb_called = 0;
    cdummyarg = 1; /* expect one OCSP response */
    out_vpm = SSL_CTX_get0_param(cctx);
    X509_VERIFY_PARAM_clear_flags(out_vpm, X509_V_FLAG_OCSP_RESP_CHECK_ALL);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(ocsp_client_called, 2) || !TEST_int_eq(ocsp_server_called, 2)
        || !TEST_true(ocsp_verify_cb_called))
        goto end;

    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = NULL;
    clientssl = NULL;

    /*
     * tbd
     */
    ocsp_verify_cb_called = 0;
    cdummyarg = 1; /* expect one OCSP response */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(ocsp_client_called, 3) || !TEST_int_eq(ocsp_server_called, 3)
        || !TEST_true(ocsp_verify_cb_called))
        goto end;

    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = NULL;
    clientssl = NULL;

    /*
     * In the third test case we set the status of the server certificate to REVOKED.
     * The SSL connection should fail and the ocsp_client_cb_multi should not be called.
     */
    ocsp_verify_cb_called = 0;
    cdummyarg = 3; /* expect three OCSP responses */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(ocsp_client_called, 4) || !TEST_int_eq(ocsp_server_called, 4)
        || !TEST_true(ocsp_verify_cb_called))
        goto end;

    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = NULL;
    clientssl = NULL;

    testresult = 1;

end:
    OPENSSL_free(leaf_chain);
    OPENSSL_free(skey);
    OPENSSL_free(leaf);
    OPENSSL_free(root);
    X509_VERIFY_PARAM_free(vpm);
    OSSL_LIB_CTX_set0_default(tmpctx);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif
#endif

#if !defined(OPENSSL_NO_OCSP) && !defined(OPENSSL_NO_CT)
static X509 *sct_cert_issuer = NULL;
static int sct_ocsp_bad_ext = 0;

/*
 * An OCSP response for |server_cert| whose single response carries an SCT
 * list extension that does not decode.
 */
static OCSP_RESPONSE *create_ocsp_resp_bad_scts(X509 *server_cert, X509 *issuer)
{
    static const unsigned char not_an_sct_list[] = { 0x00, 0x05, 0x01 };
    ASN1_TIME *thisupd = X509_gmtime_adj(NULL, 0);
    ASN1_TIME *nextupd = X509_time_adj_ex(NULL, 1, 0, NULL);
    EVP_MD *md = EVP_MD_fetch(libctx, "SHA-256", NULL);
    OCSP_BASICRESP *bs = OCSP_BASICRESP_new();
    OCSP_CERTID *cert_id = NULL;
    OCSP_SINGLERESP *single;
    ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
    X509_EXTENSION *ext = NULL;
    char *key_file = test_mk_file_path(certsdir, "embeddedSCTs1_issuer-key.pem");
    char *cert_file = test_mk_file_path(certsdir, "embeddedSCTs1_issuer.pem");
    EVP_PKEY *signer_key = NULL;
    X509 *signer_cert = NULL;
    OCSP_RESPONSE *resp = NULL;

    if (!TEST_ptr(thisupd) || !TEST_ptr(nextupd) || !TEST_ptr(md)
        || !TEST_ptr(bs) || !TEST_ptr(value) || !TEST_ptr(key_file)
        || !TEST_ptr(cert_file)
        || !TEST_ptr(cert_id = OCSP_cert_to_id(md, server_cert, issuer))
        || !TEST_ptr(single = OCSP_basic_add1_status(bs, cert_id,
                         V_OCSP_CERTSTATUS_GOOD, 0, NULL, thisupd, nextupd))
        || !TEST_true(ASN1_OCTET_STRING_set(value, not_an_sct_list,
            sizeof(not_an_sct_list)))
        || !TEST_ptr(ext = X509_EXTENSION_create_by_NID(NULL,
                         NID_ct_cert_scts, 0, value))
        || !TEST_true(OCSP_SINGLERESP_add_ext(single, ext, -1))
        || !TEST_ptr(signer_key = load_pkey_pem(key_file, libctx))
        || !TEST_ptr(signer_cert = load_cert_pem(cert_file, libctx))
        || !TEST_true(OCSP_basic_sign(bs, signer_cert, signer_key,
            EVP_sha256(), NULL, OCSP_NOCERTS)))
        goto end;
    resp = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, bs);

end:
    X509_free(signer_cert);
    EVP_PKEY_free(signer_key);
    OPENSSL_free(cert_file);
    OPENSSL_free(key_file);
    X509_EXTENSION_free(ext);
    ASN1_OCTET_STRING_free(value);
    OCSP_CERTID_free(cert_id);
    OCSP_BASICRESP_free(bs);
    EVP_MD_free(md);
    ASN1_TIME_free(nextupd);
    ASN1_TIME_free(thisupd);
    return resp;
}

/*
 * Staples an OCSP response for the server certificate without SCTs: an
 * ordinary one, or, with sct_ocsp_bad_ext, one whose SCT extension does not
 * decode.
 */
static int ocsp_server_cb_no_scts(SSL *s, void *arg)
{
    OCSP_RESPONSE *resp;
    unsigned char *der = NULL;
    int len;

    if (sct_ocsp_bad_ext)
        resp = create_ocsp_resp_bad_scts(SSL_get_certificate(s),
            sct_cert_issuer);
    else
        resp = create_ocsp_resp(SSL_get_certificate(s), sct_cert_issuer,
            V_OCSP_CERTSTATUS_GOOD, "embeddedSCTs1_issuer-key.pem",
            "embeddedSCTs1_issuer.pem");
    if (!TEST_ptr(resp))
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    len = i2d_OCSP_RESPONSE(resp, &der);
    OCSP_RESPONSE_free(resp);
    if (!TEST_int_gt(len, 0)
        || !TEST_true(SSL_set_tlsext_status_ocsp_resp(s, der, len))) {
        OPENSSL_free(der);
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    ocsp_server_called = 1;
    return SSL_TLSEXT_ERR_OK;
}

/*
 * A stapled OCSP response without the SCT extension, the usual kind, or with
 * one that does not decode, must not make SSL_get0_peer_scts() fail and
 * discard the SCTs embedded in the certificate.
 * Test 0: TLS 1.2, no SCT extension
 * Test 1: TLS 1.3, no SCT extension
 * Test 2: TLS 1.2, undecodable SCT extension
 * Test 3: TLS 1.3, undecodable SCT extension
 */
static int test_peer_scts_with_stapled_ocsp(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    const STACK_OF(SCT) *scts;
    char *certfile = NULL, *keyfile = NULL, *issuerfile = NULL;
    int version = idx % 2 == 0 ? TLS1_2_VERSION : TLS1_3_VERSION;
    int testresult = 0;

#ifdef OPENSSL_NO_TLS1_2
    if (version == TLS1_2_VERSION)
        return TEST_skip("TLS 1.2 is disabled");
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (version == TLS1_3_VERSION)
        return TEST_skip("TLS 1.3 is disabled");
#endif

    certfile = test_mk_file_path(certsdir, "embeddedSCTs1.pem");
    keyfile = test_mk_file_path(certsdir, "embeddedSCTs1-key.pem");
    issuerfile = test_mk_file_path(certsdir, "embeddedSCTs1_issuer.pem");
    if (!TEST_ptr(certfile) || !TEST_ptr(keyfile) || !TEST_ptr(issuerfile)
        || !TEST_ptr(sct_cert_issuer = load_cert_pem(issuerfile, libctx))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), version, version, &sctx, &cctx, certfile,
            keyfile)))
        goto end;
    SSL_CTX_set_tlsext_status_cb(sctx, ocsp_server_cb_no_scts);
    sct_ocsp_bad_ext = idx >= 2;

    /* Enabling CT also requests a stapled OCSP response. */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_enable_ct(clientssl, SSL_CT_VALIDATION_PERMISSIVE))
        || !TEST_int_eq(SSL_get_tlsext_status_type(clientssl),
            TLSEXT_STATUSTYPE_ocsp))
        goto end;

    ocsp_server_called = 0;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(ocsp_server_called))
        goto end;

    /* An ignored SCT extension leaves nothing on the error queue. */
    ERR_clear_error();
    if (!TEST_ptr(scts = SSL_get0_peer_scts(clientssl))
        || !TEST_ulong_eq(ERR_peek_error(), 0)
        || !TEST_int_eq(sk_SCT_num(scts), 1)
        || !TEST_int_eq(SCT_get_source(sk_SCT_value(scts, 0)),
            SCT_SOURCE_X509V3_EXTENSION))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(sct_cert_issuer);
    sct_cert_issuer = NULL;
    sct_ocsp_bad_ext = 0;
    OPENSSL_free(certfile);
    OPENSSL_free(keyfile);
    OPENSSL_free(issuerfile);
    return testresult;
}
#endif /* !defined(OPENSSL_NO_OCSP) && !defined(OPENSSL_NO_CT) */

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2) \
    || !defined(OSSL_NO_USABLE_DTLS1_3)
static int new_called, get_called;

static int new_session_cb(SSL *ssl, SSL_SESSION *sess)
{
    new_called++;
    /*
     * sess has been up-refed for us, but we don't actually need it so free it
     * immediately.
     */
    SSL_SESSION_free(sess);
    return 1;
}

static SSL_SESSION *get_sess_val = NULL;

static SSL_SESSION *get_session_cb(SSL *ssl, const unsigned char *id, int len,
    int *copy)
{
    get_called++;
    *copy = 1;
    return get_sess_val;
}
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2)
static int remove_called;

static void remove_session_cb(SSL_CTX *ctx, SSL_SESSION *sess)
{
    remove_called++;
}

static int execute_test_session(int maxprot, int use_int_cache,
    int use_ext_cache, long s_options)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl1 = NULL, *clientssl1 = NULL;
    SSL *serverssl2 = NULL, *clientssl2 = NULL;
#ifndef OPENSSL_NO_TLS1_1
    SSL *serverssl3 = NULL, *clientssl3 = NULL;
#endif
    SSL_SESSION *sess1 = NULL, *sess2 = NULL;
    int testresult = 0, numnewsesstick = 1;

    new_called = remove_called = 0;

    /* TLSv1.3 sends 2 NewSessionTickets */
    if (maxprot == TLS1_3_VERSION)
        numnewsesstick = 2;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        return 0;

    /*
     * Only allow the max protocol version so we can force a connection failure
     * later
     */
    SSL_CTX_set_min_proto_version(cctx, maxprot);
    SSL_CTX_set_max_proto_version(cctx, maxprot);

    /* Set up session cache */
    if (use_ext_cache) {
        SSL_CTX_sess_set_new_cb(cctx, new_session_cb);
        SSL_CTX_sess_set_remove_cb(cctx, remove_session_cb);
    }
    if (use_int_cache) {
        /* Also covers instance where both are set */
        SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    } else {
        SSL_CTX_set_session_cache_mode(cctx,
            SSL_SESS_CACHE_CLIENT
                | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    }

    if (s_options) {
        SSL_CTX_set_options(sctx, s_options);
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl1, &clientssl1,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl1, clientssl1,
            SSL_ERROR_NONE))
        || !TEST_ptr(sess1 = SSL_get1_session(clientssl1)))
        goto end;

    /* Should fail because it should already be in the cache */
    if (use_int_cache && !TEST_false(SSL_CTX_add_session(cctx, sess1)))
        goto end;
    if (use_ext_cache
        && (!TEST_int_eq(new_called, numnewsesstick)

            || !TEST_int_eq(remove_called, 0)))
        goto end;

    new_called = remove_called = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl2,
            &clientssl2, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl2, sess1))
        || !TEST_true(create_ssl_connection(serverssl2, clientssl2,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl2)))
        goto end;

    if (maxprot == TLS1_3_VERSION) {
        /*
         * In TLSv1.3 we should have created a new session even though we have
         * resumed. Since we attempted a resume we should also have removed the
         * old ticket from the cache so that we try to only use tickets once.
         */
        if (use_ext_cache
            && (!TEST_int_eq(new_called, 1)
                || !TEST_int_eq(remove_called, 1)))
            goto end;
    } else {
        /*
         * In TLSv1.2 we expect to have resumed so no sessions added or
         * removed.
         */
        if (use_ext_cache
            && (!TEST_int_eq(new_called, 0)
                || !TEST_int_eq(remove_called, 0)))
            goto end;
    }

    SSL_SESSION_free(sess1);
    if (!TEST_ptr(sess1 = SSL_get1_session(clientssl2)))
        goto end;
    shutdown_ssl_connection(serverssl2, clientssl2);
    serverssl2 = clientssl2 = NULL;

    new_called = remove_called = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl2,
            &clientssl2, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl2, clientssl2,
            SSL_ERROR_NONE)))
        goto end;

    if (!TEST_ptr(sess2 = SSL_get1_session(clientssl2)))
        goto end;

    if (use_ext_cache
        && (!TEST_int_eq(new_called, numnewsesstick)
            || !TEST_int_eq(remove_called, 0)))
        goto end;

    new_called = remove_called = 0;
    /*
     * This should clear sess2 from the cache because it is a "bad" session.
     * See SSL_set_session() documentation.
     */
    if (!TEST_true(SSL_set_session(clientssl2, sess1)))
        goto end;
    if (use_ext_cache
        && (!TEST_int_eq(new_called, 0) || !TEST_int_eq(remove_called, 1)))
        goto end;
    if (!TEST_ptr_eq(SSL_get_session(clientssl2), sess1))
        goto end;

    if (use_int_cache) {
        /* Should succeeded because it should not already be in the cache */
        if (!TEST_true(SSL_CTX_add_session(cctx, sess2))
            || !TEST_true(SSL_CTX_remove_session(cctx, sess2)))
            goto end;
    }

    new_called = remove_called = 0;
    /* This shouldn't be in the cache so should fail */
    if (!TEST_false(SSL_CTX_remove_session(cctx, sess2)))
        goto end;

    if (use_ext_cache
        && (!TEST_int_eq(new_called, 0) || !TEST_int_eq(remove_called, 1)))
        goto end;

#if !defined(OPENSSL_NO_TLS1_1)
    new_called = remove_called = 0;
    /* Force a connection failure */
    SSL_CTX_set_max_proto_version(sctx, TLS1_1_VERSION);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl3,
            &clientssl3, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl3, sess1))
        /* This should fail because of the mismatched protocol versions */
        || !TEST_false(create_ssl_connection(serverssl3, clientssl3,
            SSL_ERROR_NONE)))
        goto end;

    /* We should have automatically removed the session from the cache */
    if (use_ext_cache
        && (!TEST_int_eq(new_called, 0) || !TEST_int_eq(remove_called, 1)))
        goto end;

    /* Should succeed because it should not already be in the cache */
    if (use_int_cache && !TEST_true(SSL_CTX_add_session(cctx, sess2)))
        goto end;
#endif

    /* Now do some tests for server side caching */
    if (use_ext_cache) {
        SSL_CTX_sess_set_new_cb(cctx, NULL);
        SSL_CTX_sess_set_remove_cb(cctx, NULL);
        SSL_CTX_sess_set_new_cb(sctx, new_session_cb);
        SSL_CTX_sess_set_remove_cb(sctx, remove_session_cb);
        SSL_CTX_sess_set_get_cb(sctx, get_session_cb);
        get_sess_val = NULL;
    }

    SSL_CTX_set_session_cache_mode(cctx, 0);
    /* Internal caching is the default on the server side */
    if (!use_int_cache)
        SSL_CTX_set_session_cache_mode(sctx,
            SSL_SESS_CACHE_SERVER
                | SSL_SESS_CACHE_NO_INTERNAL_STORE);

    SSL_free(serverssl1);
    SSL_free(clientssl1);
    serverssl1 = clientssl1 = NULL;
    SSL_free(serverssl2);
    SSL_free(clientssl2);
    serverssl2 = clientssl2 = NULL;
    SSL_SESSION_free(sess1);
    sess1 = NULL;
    SSL_SESSION_free(sess2);
    sess2 = NULL;

    SSL_CTX_set_max_proto_version(sctx, maxprot);
    if (maxprot == TLS1_2_VERSION)
        SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
    new_called = remove_called = get_called = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl1, &clientssl1,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl1, clientssl1,
            SSL_ERROR_NONE))
        || !TEST_ptr(sess1 = SSL_get1_session(clientssl1))
        || !TEST_ptr(sess2 = SSL_get1_session(serverssl1)))
        goto end;

    if (use_int_cache) {
        if (maxprot == TLS1_3_VERSION && !use_ext_cache) {
            /*
             * In TLSv1.3 it should not have been added to the internal cache,
             * except in the case where we also have an external cache (in that
             * case it gets added to the cache in order to generate remove
             * events after timeout).
             */
            if (!TEST_false(SSL_CTX_remove_session(sctx, sess2)))
                goto end;
        } else {
            /* Should fail because it should already be in the cache */
            if (!TEST_false(SSL_CTX_add_session(sctx, sess2)))
                goto end;
        }
    }

    if (use_ext_cache) {
        SSL_SESSION *tmp = sess2;

        if (!TEST_int_eq(new_called, numnewsesstick)
            || !TEST_int_eq(remove_called, 0)
            || !TEST_int_eq(get_called, 0))
            goto end;
        /*
         * Delete the session from the internal cache to force a lookup from
         * the external cache. We take a copy first because
         * SSL_CTX_remove_session() also marks the session as non-resumable.
         */
        if (use_int_cache && maxprot != TLS1_3_VERSION) {
            if (!TEST_ptr(tmp = SSL_SESSION_dup(sess2))
                || !TEST_true(sess2->owner != NULL)
                || !TEST_true(tmp->owner == NULL)
                || !TEST_true(SSL_CTX_remove_session(sctx, sess2)))
                goto end;
            SSL_SESSION_free(sess2);
        }
        sess2 = tmp;
    }

    new_called = remove_called = get_called = 0;
    get_sess_val = sess2;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl2,
            &clientssl2, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl2, sess1))
        || !TEST_true(create_ssl_connection(serverssl2, clientssl2,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl2)))
        goto end;

    if (use_ext_cache) {
        if (!TEST_int_eq(remove_called, 0))
            goto end;

        if (maxprot == TLS1_3_VERSION) {
            if (!TEST_int_eq(new_called, 1)
                || !TEST_int_eq(get_called, 0))
                goto end;
        } else {
            if (!TEST_int_eq(new_called, 0)
                || !TEST_int_eq(get_called, 1))
                goto end;
        }
    }
    /*
     * Make a small cache, force out all other sessions but
     * sess2, try to add sess1, which should succeed. Then
     * make sure it's there by checking the owners. Despite
     * the timeouts, sess1 should have kicked out sess2
     */

    /* Make sess1 expire before sess2 */
    if (!TEST_time_t_gt(SSL_SESSION_set_time_ex(sess1, 1000), 0)
        || !TEST_long_gt(SSL_SESSION_set_timeout(sess1, 1000), 0)
        || !TEST_time_t_gt(SSL_SESSION_set_time_ex(sess2, 2000), 0)
        || !TEST_long_gt(SSL_SESSION_set_timeout(sess2, 2000), 0))
        goto end;

    if (!TEST_long_ne(SSL_CTX_sess_set_cache_size(sctx, 1), 0))
        goto end;

    /* Don't care about results - cache should only be sess2 at end */
    SSL_CTX_add_session(sctx, sess1);
    SSL_CTX_add_session(sctx, sess2);

    /* Now add sess1, and make sure it remains, despite timeout */
    if (!TEST_true(SSL_CTX_add_session(sctx, sess1))
        || !TEST_ptr(sess1->owner)
        || !TEST_ptr_null(sess2->owner))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl1);
    SSL_free(clientssl1);
    SSL_free(serverssl2);
    SSL_free(clientssl2);
#ifndef OPENSSL_NO_TLS1_1
    SSL_free(serverssl3);
    SSL_free(clientssl3);
#endif
    SSL_SESSION_free(sess1);
    SSL_SESSION_free(sess2);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2) */

static int test_session_with_only_int_cache(void)
{
#ifndef OSSL_NO_USABLE_TLS1_3
    if (!execute_test_session(TLS1_3_VERSION, 1, 0, 0))
        return 0;
#endif

#ifndef OPENSSL_NO_TLS1_2
    return execute_test_session(TLS1_2_VERSION, 1, 0, 0);
#else
    return 1;
#endif
}

static int test_session_with_only_ext_cache(void)
{
#ifndef OSSL_NO_USABLE_TLS1_3
    if (!execute_test_session(TLS1_3_VERSION, 0, 1, 0))
        return 0;
#endif

#ifndef OPENSSL_NO_TLS1_2
    return execute_test_session(TLS1_2_VERSION, 0, 1, 0);
#else
    return 1;
#endif
}

static int test_session_with_both_cache(void)
{
#ifndef OSSL_NO_USABLE_TLS1_3
    if (!execute_test_session(TLS1_3_VERSION, 1, 1, 0))
        return 0;
#endif

#ifndef OPENSSL_NO_TLS1_2
    return execute_test_session(TLS1_2_VERSION, 1, 1, 0);
#else
    return 1;
#endif
}

/*
 * Test that remove_session_cb is not invoked while ctx->lock is held.
 * The callback calls SSL_CTX_flush_sessions_ex(), which itself tries to
 * acquire ctx->lock; if the lock is already held when the callback fires,
 * the nested acquisition deadlocks immediately.  t = 1 (Unix epoch + 1s) is
 * used so that no current sessions are flushed and the callback is not
 * re-entered.
 */
static void remove_session_lock_test_cb(SSL_CTX *ctx, SSL_SESSION *sess)
{
    SSL_CTX_flush_sessions_ex(ctx, 1);
}

static int test_remove_session_cb_not_under_lock(void)
{
    SSL_CTX *ctx = NULL;
    SSL_SESSION *sess1 = NULL, *sess2 = NULL;
    static const unsigned char sid1[] = { 1 };
    static const unsigned char sid2[] = { 2 };
    int testresult = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method())))
        goto end;

    SSL_CTX_sess_set_cache_size(ctx, 1);
    SSL_CTX_sess_set_remove_cb(ctx, remove_session_lock_test_cb);

    if (!TEST_ptr(sess1 = SSL_SESSION_new())
        || !TEST_true(SSL_SESSION_set1_id(sess1, sid1, sizeof(sid1)))
        || !TEST_true(SSL_CTX_add_session(ctx, sess1)))
        goto end;

    if (!TEST_ptr(sess2 = SSL_SESSION_new())
        || !TEST_true(SSL_SESSION_set1_id(sess2, sid2, sizeof(sid2))))
        goto end;

    /*
     * Adding sess2 evicts sess1 (cache is full), firing remove_session_cb.
     * If the callback is invoked while holding ctx->lock the flush call
     * inside it will deadlock.
     */
    if (!TEST_true(SSL_CTX_add_session(ctx, sess2)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess1);
    SSL_SESSION_free(sess2);
    SSL_CTX_free(ctx);
    return testresult;
}

static int test_session_wo_ca_names(void)
{
#ifndef OSSL_NO_USABLE_TLS1_3
    if (!execute_test_session(TLS1_3_VERSION, 1, 0, SSL_OP_DISABLE_TLSEXT_CA_NAMES))
        return 0;
#endif

#ifndef OPENSSL_NO_TLS1_2
    return execute_test_session(TLS1_2_VERSION, 1, 0, SSL_OP_DISABLE_TLSEXT_CA_NAMES);
#else
    return 1;
#endif
}

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
static SSL_SESSION *sesscache[6];
static int do_cache;

static int new_cachesession_cb(SSL *ssl, SSL_SESSION *sess)
{
    if (do_cache) {
        sesscache[new_called] = sess;
    } else {
        /* We don't need the reference to the session, so free it */
        SSL_SESSION_free(sess);
    }
    new_called++;

    return 1;
}

static int post_handshake_verify(SSL *sssl, SSL *cssl)
{
    SSL_set_verify(sssl, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(sssl)))
        return 0;

    /* Start handshake on the server and client */
    if (!TEST_int_eq(SSL_do_handshake(sssl), 1)
        || !TEST_int_le(SSL_read(cssl, NULL, 0), 0)
        || !TEST_int_le(SSL_read(sssl, NULL, 0), 0)
        || !TEST_true(create_ssl_connection(sssl, cssl,
            SSL_ERROR_NONE)))
        return 0;

    return 1;
}

static int setup_ticket_test(int testdtls, int stateful, int idx, SSL_CTX **sctx,
    SSL_CTX **cctx)
{
    int sess_id_ctx = 1;
    const SSL_METHOD *smeth, *cmeth;
    int vermin;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, 0,
            sctx, cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(*sctx, idx))
        || !TEST_true(SSL_CTX_set_session_id_context(*sctx,
            (void *)&sess_id_ctx,
            sizeof(sess_id_ctx))))
        return 0;

    if (stateful)
        SSL_CTX_set_options(*sctx, SSL_OP_NO_TICKET);

    SSL_CTX_set_session_cache_mode(*cctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(*cctx, new_cachesession_cb);

    return 1;
}

static int check_resumption(int idx, SSL_CTX *sctx, SSL_CTX *cctx, int succ)
{
    SSL *serverssl = NULL, *clientssl = NULL;
    int i;

    /* Test that we can resume with all the tickets we got given */
    for (i = 0; i < idx * 2; i++) {
        new_called = 0;
        if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
                &clientssl, NULL, NULL))
            || !TEST_true(SSL_set_session(clientssl, sesscache[i])))
            goto end;

        SSL_set_post_handshake_auth(clientssl, 1);

        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;

        /*
         * Following a successful resumption we only get 1 ticket. After a
         * failed one we should get idx tickets.
         */
        if (succ) {
            if (!TEST_true(SSL_session_reused(clientssl))
                || !TEST_int_eq(new_called, 1))
                goto end;
        } else {
            if (!TEST_false(SSL_session_reused(clientssl))
                || !TEST_int_eq(new_called, idx))
                goto end;
        }

        new_called = 0;
        /* After a post-handshake authentication we should get 1 new ticket */
        if (succ
            && (!post_handshake_verify(serverssl, clientssl)
                || !TEST_int_eq(new_called, 1)))
            goto end;

        SSL_shutdown(clientssl);
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
        SSL_free(clientssl);
        serverssl = clientssl = NULL;
        SSL_SESSION_free(sesscache[i]);
        sesscache[i] = NULL;
    }

    return 1;

end:
    SSL_free(clientssl);
    SSL_free(serverssl);
    return 0;
}

static int test_tickets(int stateful, int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    size_t j;
    int testdtls = idx >= 3;

#if defined(OSSL_NO_USABLE_TLS1_3)
    if (!testdtls) {
        testresult = TEST_skip("TLSv1.3 is not usable");
        goto end;
    }
#endif
#if defined(OSSL_NO_USABLE_DTLS1_3)
    if (testdtls) {
        testresult = TEST_skip("DTLSv1.3 is not usable");
        goto end;
    }
#endif

    /* idx is the test number, but also the number of tickets we want */
    if (testdtls)
        idx -= 3;

    new_called = 0;
    do_cache = 1;

    if (!setup_ticket_test(testdtls, stateful, idx, &sctx, &cctx))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        /* Check we got the number of tickets we were expecting */
        || !TEST_int_eq(idx, new_called))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    clientssl = serverssl = NULL;
    sctx = cctx = NULL;

    /*
     * Now we try to resume with the tickets we previously created. The
     * resumption attempt is expected to fail (because we're now using a new
     * SSL_CTX). We should see idx number of tickets issued again.
     */

    /* Stop caching sessions - just count them */
    do_cache = 0;

    if (!setup_ticket_test(testdtls, stateful, idx, &sctx, &cctx))
        goto end;

    if (!check_resumption(idx, sctx, cctx, 0))
        goto end;

    /* Start again with caching sessions */
    new_called = 0;
    do_cache = 1;
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    sctx = cctx = NULL;

    if (!setup_ticket_test(testdtls, stateful, idx, &sctx, &cctx))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    SSL_set_post_handshake_auth(clientssl, 1);

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        /* Check we got the number of tickets we were expecting */
        || !TEST_int_eq(idx, new_called))
        goto end;

    /* After a post-handshake authentication we should get new tickets issued */
    if (!post_handshake_verify(serverssl, clientssl)
        || !TEST_int_eq(idx * 2, new_called))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* Stop caching sessions - just count them */
    do_cache = 0;

    /*
     * Check we can resume with all the tickets we created. This time around the
     * resumptions should all be successful.
     */
    if (!check_resumption(idx, sctx, cctx, 1))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    for (j = 0; j < OSSL_NELEM(sesscache); j++) {
        SSL_SESSION_free(sesscache[j]);
        sesscache[j] = NULL;
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int test_stateless_tickets(int idx)
{
    return test_tickets(0, idx);
}

static int test_stateful_tickets(int idx)
{
    return test_tickets(1, idx);
}

static int test_psk_tickets(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    int sess_id_ctx = 1;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx > 0;
    int clientpskver = TLS1_3_VERSION;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        clientpskver = DTLS1_3_VERSION;
        vermin = DTLS1_VERSION;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is not usable");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is not usable");
        goto end;
#endif
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, NULL, NULL))
        || !TEST_true(SSL_CTX_set_session_id_context(sctx,
            (void *)&sess_id_ctx,
            sizeof(sess_id_ctx))))
        goto end;

    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
    SSL_CTX_set_psk_find_session_callback(sctx, find_session_cb);
    SSL_CTX_sess_set_new_cb(cctx, new_session_cb);
    use_session_cb_cnt = 0;
    find_session_cb_cnt = 0;
    srvid = pskid;
    new_called = 0;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    clientpsk = serverpsk = create_a_psk(clientssl, SHA384_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk)
        || !TEST_true(SSL_SESSION_up_ref(clientpsk))
        || !TEST_true(SSL_SESSION_set_protocol_version(clientpsk, clientpskver)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(1, find_session_cb_cnt)
        || !TEST_int_eq(1, use_session_cb_cnt)
        /* We should always get 1 ticket when using external PSK */
        || !TEST_int_eq(1, new_called))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;

    return testresult;
}

/* Both PSK binders must remain valid if allocating the second grows the packet. */
static int test_psk_binder_growth(int idx)
{
#ifdef OSSL_NO_USABLE_TLS1_3
    return TEST_skip("TLSv1.3 is not usable");
#else
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    SSL_SESSION *sess = NULL;
    BUF_MEM *buf = NULL;
    WPACKET pkt = { 0 };
    EVP_MD *md = NULL;
    const char *tick = "a ticket";
    size_t tick_len = strlen(tick);
    const char *psksession_id = "Identity";
    size_t psksession_id_len = strlen(psksession_id);
    size_t hashsize = idx == 0 ? SHA256_DIGEST_LENGTH : SHA384_DIGEST_LENGTH;
    /* Bytes before the extension, chosen so the first binder ends at the buffer end */
    size_t prefix = PSK_GROWTH_BUFLEN
        - (PSK_PRE_BINDER_OVERHEAD + PSK_IDENTITY_OVERHEAD + tick_len
            + psksession_id_len + hashsize);
    /* Offset of the binders list, i.e. the end of the data the binders cover */
    size_t binderoffset = PSK_GROWTH_BUFLEN - hashsize - PSK_BINDER_LEN_BYTES
        - PSK_BINDERS_LIST_LEN_BYTES;
    unsigned char *resbinder, *pskbinder;
    size_t written;
    uintptr_t original;
    int ret = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method()))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sess = create_a_psk(ssl, hashsize))
        || !TEST_ptr(sess->ext.tick = OPENSSL_memdup(tick, tick_len)))
        goto end;
    sess->ext.ticklen = tick_len;
    sess->ext.tick_lifetime_hint = 7200;
    if (!TEST_true(SSL_set_session(ssl, sess)))
        goto end;
    SSL_set_connect_state(ssl);
    sc = SSL_CONNECTION_FROM_SSL(ssl);
    sc->version = sc->negotiated_version = TLS1_3_VERSION;
    sc->ext.psk_resumption_offered = 1;
    /* Secure-buffer growth allocates before freeing, forcing relocation. */
    if (!TEST_ptr(sc->psksession = create_a_psk(ssl, hashsize))
        || !TEST_ptr(sc->psksession_id = OPENSSL_memdup(psksession_id, psksession_id_len))
        || !TEST_ptr(md = EVP_MD_fetch(libctx, idx == 0 ? "SHA256" : "SHA384", NULL))
        || !TEST_ptr(buf = BUF_MEM_new_ex(BUF_MEM_FLAG_SECURE))
        || !TEST_size_t_eq(BUF_MEM_grow(buf, PSK_GROWTH_BUFLEN), PSK_GROWTH_BUFLEN))
        goto end;
    sc->psksession_id_len = psksession_id_len;
    original = (uintptr_t)buf->data;
    if (!TEST_true(WPACKET_init(&pkt, buf)))
        goto end;
    /* The first binder ends at the buffer end; the second must grow the packet. */
    if (!TEST_true(WPACKET_put_bytes_u8(&pkt, SSL3_MT_CLIENT_HELLO))
        || !TEST_true(WPACKET_start_sub_packet_u24(&pkt))
        || !TEST_true(WPACKET_memset(&pkt, 0, prefix - SSL3_HM_HEADER_LENGTH))
        || !TEST_int_eq(tls_construct_ctos_psk(sc, &pkt, SSL_EXT_CLIENT_HELLO,
                            NULL, 0),
            EXT_RETURN_SENT)
        || !TEST_true(WPACKET_close(&pkt))
        || !TEST_true(WPACKET_finish(&pkt))
        || !TEST_true(WPACKET_get_total_written(&pkt, &written))
        || !TEST_size_t_eq(written,
            PSK_GROWTH_BUFLEN + PSK_BINDER_LEN_BYTES + hashsize)
        || !TEST_true(original != (uintptr_t)buf->data))
        goto end;
    resbinder = (unsigned char *)buf->data + PSK_GROWTH_BUFLEN - hashsize;
    pskbinder = (unsigned char *)buf->data + PSK_GROWTH_BUFLEN + PSK_BINDER_LEN_BYTES;

    if (!TEST_int_eq(tls_psk_do_binder(sc, md, (unsigned char *)buf->data,
                         binderoffset, resbinder, NULL, sess, 0, 0),
            1)
        || !TEST_int_eq(tls_psk_do_binder(sc, md, (unsigned char *)buf->data,
                            binderoffset, pskbinder, NULL, sc->psksession,
                            0, 1),
            1))
        goto end;
    ret = 1;
end:
    WPACKET_cleanup(&pkt);
    EVP_MD_free(md);
    BUF_MEM_free(buf);
    SSL_SESSION_free(sess);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ret;
#endif
}

static int test_extra_tickets(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO *bretry = BIO_new(bio_s_always_retry());
    BIO *tmp = NULL;
    int testresult = 0;
    int stateful = 0;
    size_t nbytes;
    unsigned char c, buf[1];
    int testdtls = (idx >= 6);
    int expected_new_called = 0;

    new_called = 0;
    do_cache = 1;

    if (testdtls) {
        idx -= 6;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is not usable");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is not usable");
        goto end;
#endif
    }

    if (idx >= 3) {
        idx -= 3;
        stateful = 1;
    }

    if (!TEST_ptr(bretry)
        || !setup_ticket_test(testdtls, stateful, idx, &sctx, &cctx))
        goto end;
    SSL_CTX_sess_set_new_cb(sctx, new_session_cb);
    /* setup_ticket_test() uses new_cachesession_cb which we don't need. */
    SSL_CTX_sess_set_new_cb(cctx, new_session_cb);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    /*
     * Note that we have new_session_cb on both sctx and cctx, so new_called is
     * incremented by both client and server.
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        /* Check we got the number of tickets we were expecting */
        || !TEST_int_eq(idx * 2, new_called)
        || !TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_int_eq(idx * 2, new_called))
        goto end;

    /* Now try a (real) write to actually send the tickets */
    c = '1';
    if (!TEST_true(SSL_write_ex(serverssl, &c, 1, &nbytes))
        || !TEST_size_t_eq(1, nbytes)
        || !TEST_int_eq(idx * 2 + 2, new_called)
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes))
        || !TEST_int_eq(idx * 2 + 4, new_called)
        || !TEST_size_t_eq(sizeof(buf), nbytes)
        || !TEST_int_eq(c, buf[0])
        || !TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes)))
        goto end;

    /* Try with only requesting one new ticket, too */
    c = '2';
    new_called = 0;
    if (!TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_write_ex(serverssl, &c, sizeof(c), &nbytes))
        || !TEST_size_t_eq(sizeof(c), nbytes)
        || !TEST_int_eq(1, new_called)
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes))
        || !TEST_int_eq(2, new_called)
        || !TEST_size_t_eq(sizeof(buf), nbytes)
        || !TEST_int_eq(c, buf[0]))
        goto end;

    /* Do it again but use dummy writes to drive the ticket generation */
    c = '3';
    new_called = 0;
    if (!TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_write_ex(serverssl, &c, 0, &nbytes))
        || !TEST_size_t_eq(0, nbytes)
        || !TEST_int_eq(2, new_called)
        || !TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes))
        || !TEST_int_eq(4, new_called))
        goto end;

    /* Once more, but with SSL_do_handshake() to drive the ticket generation */
    c = '4';
    new_called = 0;
    if (!TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_do_handshake(serverssl))
        || !TEST_int_eq(2, new_called)
        || !TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes))
        || !TEST_int_eq(4, new_called))
        goto end;

    /*
     * Use the always-retry BIO to exercise the logic that forces ticket
     * generation to wait until a record boundary.
     */
    c = '5';
    new_called = 0;
    tmp = SSL_get_wbio(serverssl);
    if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(serverssl, bretry);
    bretry = NULL;
    if (!TEST_false(SSL_write_ex(serverssl, &c, 1, &nbytes))
        || !TEST_int_eq(SSL_get_error(serverssl, 0), SSL_ERROR_WANT_WRITE)
        || !TEST_size_t_eq(nbytes, 0))
        goto end;
    /* Restore a BIO that will let the write succeed */
    SSL_set0_wbio(serverssl, tmp);
    tmp = NULL;

    /*
     * When the DTLS 1.3 write fails it doesn't get queued up and thus
     * New Session Tickets can be issued.
     */
    if (testdtls)
        expected_new_called = 2;

    /*
     * These calls should just queue the request and not send anything
     * even if we explicitly try to hit the state machine.
     */
    if (!TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_int_eq(0, new_called)
        || !TEST_true(SSL_do_handshake(serverssl))
        || !TEST_int_eq(expected_new_called, new_called))
        goto end;
    /* Re-do the write; still no tickets sent */
    if (!TEST_true(SSL_write_ex(serverssl, &c, 1, &nbytes))
        || !TEST_size_t_eq(1, nbytes)
        || !TEST_int_eq(expected_new_called, new_called))
        goto end;

    /*
     * When the DTLS 1.3 write fails it doesn't get queued up and thus
     * New Session Tickets can be issued.
     */
    if (testdtls)
        expected_new_called = 4;

    if (!TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes))
        || !TEST_int_eq(expected_new_called, new_called)
        || !TEST_size_t_eq(sizeof(buf), nbytes)
        || !TEST_int_eq(c, buf[0])
        || !TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes)))
        goto end;
    /* Even trying to hit the state machine now will still not send tickets */
    if (!TEST_true(SSL_do_handshake(serverssl))
        || !TEST_int_eq(expected_new_called, new_called))
        goto end;
    /* Now the *next* write should send the tickets */
    c = '6';

    if (!testdtls)
        expected_new_called = 2;

    if (!TEST_true(SSL_write_ex(serverssl, &c, 1, &nbytes))
        || !TEST_size_t_eq(1, nbytes)
        || !TEST_int_eq(expected_new_called, new_called)
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes))
        || !TEST_int_eq(4, new_called)
        || !TEST_size_t_eq(sizeof(buf), nbytes)
        || !TEST_int_eq(c, buf[0])
        || !TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf), &nbytes)))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    testresult = 1;

end:
    BIO_free(bretry);
    BIO_free(tmp);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    clientssl = serverssl = NULL;
    sctx = cctx = NULL;
    return testresult;
}
#endif

#define USE_NULL 0
#define USE_BIO_1 1
#define USE_BIO_2 2
#define USE_DEFAULT 3

#define CONNTYPE_CONNECTION_SUCCESS 0
#define CONNTYPE_CONNECTION_FAIL 1
#define CONNTYPE_NO_CONNECTION 2

#define TOTAL_NO_CONN_SSL_SET_BIO_TESTS (3 * 3 * 3 * 3)
#define TOTAL_CONN_SUCCESS_SSL_SET_BIO_TESTS (2 * 2)
#if !defined(OSSL_NO_USABLE_TLS1_3) && !defined(OPENSSL_NO_TLS1_2)
#define TOTAL_CONN_FAIL_SSL_SET_BIO_TESTS (2 * 2)
#else
#define TOTAL_CONN_FAIL_SSL_SET_BIO_TESTS 0
#endif

#define TOTAL_SSL_SET_BIO_TESTS           \
    TOTAL_NO_CONN_SSL_SET_BIO_TESTS       \
    +TOTAL_CONN_SUCCESS_SSL_SET_BIO_TESTS \
        + TOTAL_CONN_FAIL_SSL_SET_BIO_TESTS

static void setupbio(BIO **res, BIO *bio1, BIO *bio2, int type)
{
    switch (type) {
    case USE_NULL:
        *res = NULL;
        break;
    case USE_BIO_1:
        *res = bio1;
        break;
    case USE_BIO_2:
        *res = bio2;
        break;
    }
}

/*
 * Tests calls to SSL_set_bio() under various conditions.
 *
 * For the first 3 * 3 * 3 * 3 = 81 tests we do 2 calls to SSL_set_bio() with
 * various combinations of valid BIOs or NULL being set for the rbio/wbio. We
 * then do more tests where we create a successful connection first using our
 * standard connection setup functions, and then call SSL_set_bio() with
 * various combinations of valid BIOs or NULL. We then repeat these tests
 * following a failed connection. In this last case we are looking to check that
 * SSL_set_bio() functions correctly in the case where s->bbio is not NULL.
 */
static int test_ssl_set_bio(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    BIO *bio1 = NULL;
    BIO *bio2 = NULL;
    BIO *irbio = NULL, *iwbio = NULL, *nrbio = NULL, *nwbio = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int initrbio, initwbio, newrbio, newwbio, conntype;
    int testresult = 0;

    if (idx < TOTAL_NO_CONN_SSL_SET_BIO_TESTS) {
        initrbio = idx % 3;
        idx /= 3;
        initwbio = idx % 3;
        idx /= 3;
        newrbio = idx % 3;
        idx /= 3;
        newwbio = idx % 3;
        conntype = CONNTYPE_NO_CONNECTION;
    } else {
        idx -= TOTAL_NO_CONN_SSL_SET_BIO_TESTS;
        initrbio = initwbio = USE_DEFAULT;
        newrbio = idx % 2;
        idx /= 2;
        newwbio = idx % 2;
        idx /= 2;
        conntype = idx % 2;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (conntype == CONNTYPE_CONNECTION_FAIL) {
        /*
         * We won't ever get here if either TLSv1.3 or TLSv1.2 is disabled
         * because we reduced the number of tests in the definition of
         * TOTAL_CONN_FAIL_SSL_SET_BIO_TESTS to avoid this scenario. By setting
         * mismatched protocol versions we will force a connection failure.
         */
        SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION);
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (initrbio == USE_BIO_1
        || initwbio == USE_BIO_1
        || newrbio == USE_BIO_1
        || newwbio == USE_BIO_1) {
        if (!TEST_ptr(bio1 = BIO_new(BIO_s_mem())))
            goto end;
    }

    if (initrbio == USE_BIO_2
        || initwbio == USE_BIO_2
        || newrbio == USE_BIO_2
        || newwbio == USE_BIO_2) {
        if (!TEST_ptr(bio2 = BIO_new(BIO_s_mem())))
            goto end;
    }

    if (initrbio != USE_DEFAULT) {
        setupbio(&irbio, bio1, bio2, initrbio);
        setupbio(&iwbio, bio1, bio2, initwbio);
        SSL_set_bio(clientssl, irbio, iwbio);

        /*
         * We want to maintain our own refs to these BIO, so do an up ref for
         * each BIO that will have ownership transferred in the SSL_set_bio()
         * call
         */
        if (irbio != NULL && !BIO_up_ref(irbio))
            goto end;
        if (iwbio != NULL && iwbio != irbio && !BIO_up_ref(iwbio)) {
            BIO_free(irbio);
            goto end;
        }
    }

    if (conntype != CONNTYPE_NO_CONNECTION
        && !TEST_true(create_ssl_connection(serverssl, clientssl,
                          SSL_ERROR_NONE)
            == (conntype == CONNTYPE_CONNECTION_SUCCESS)))
        goto end;

    setupbio(&nrbio, bio1, bio2, newrbio);
    setupbio(&nwbio, bio1, bio2, newwbio);

    /*
     * We will (maybe) transfer ownership again so do more up refs.
     * SSL_set_bio() has some really complicated ownership rules where BIOs have
     * already been set!
     */
    if (nrbio != NULL
        && nrbio != irbio
        && (nwbio != iwbio || nrbio != nwbio))
        if (!TEST_true(BIO_up_ref(nrbio)))
            goto end;
    if (nwbio != NULL
        && nwbio != nrbio
        && (nwbio != iwbio || (nwbio == iwbio && irbio == iwbio)))
        if (!TEST_true(BIO_up_ref(nwbio))) {
            if (nrbio != irbio
                && (nwbio != iwbio || nrbio != nwbio))
                BIO_free(nrbio);
            goto end;
        }

    SSL_set_bio(clientssl, nrbio, nwbio);

    testresult = 1;

end:
    BIO_free(bio1);
    BIO_free(bio2);

    /*
     * This test is checking that the ref counting for SSL_set_bio is correct.
     * If we get here and we did too many frees then we will fail in the above
     * functions.
     */
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

typedef enum { NO_BIO_CHANGE,
    CHANGE_RBIO,
    CHANGE_WBIO } bio_change_t;

static int execute_test_ssl_bio(int pop_ssl, bio_change_t change_bio)
{
    BIO *sslbio = NULL, *membio1 = NULL, *membio2 = NULL;
    SSL_CTX *ctx;
    SSL *ssl = NULL;
    int testresult = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_method()))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sslbio = BIO_new(BIO_f_ssl()))
        || !TEST_ptr(membio1 = BIO_new(BIO_s_mem())))
        goto end;

    BIO_set_ssl(sslbio, ssl, BIO_CLOSE);

    /*
     * If anything goes wrong here then we could leak memory.
     */
    BIO_push(sslbio, membio1);

    /* Verify changing the rbio/wbio directly does not cause leaks */
    if (change_bio != NO_BIO_CHANGE) {
        if (!TEST_ptr(membio2 = BIO_new(BIO_s_mem()))) {
            ssl = NULL;
            goto end;
        }
        if (change_bio == CHANGE_RBIO)
            SSL_set0_rbio(ssl, membio2);
        else
            SSL_set0_wbio(ssl, membio2);
    }
    ssl = NULL;

    if (pop_ssl)
        BIO_pop(sslbio);
    else
        BIO_pop(membio1);

    testresult = 1;
end:
    BIO_free(membio1);
    BIO_free(sslbio);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    return testresult;
}

static int test_ssl_bio_pop_next_bio(void)
{
    return execute_test_ssl_bio(0, NO_BIO_CHANGE);
}

static int test_ssl_bio_pop_ssl_bio(void)
{
    return execute_test_ssl_bio(1, NO_BIO_CHANGE);
}

static int test_ssl_bio_change_rbio(void)
{
    return execute_test_ssl_bio(0, CHANGE_RBIO);
}

static int test_ssl_bio_change_wbio(void)
{
    return execute_test_ssl_bio(0, CHANGE_WBIO);
}

/*
 * Regression for GH #30458: tls_set1_bio() must BIO_free_all the old chain
 * when the write BIO is replaced, not only the top BIO.
 */
static int test_ssl_set_wbio_chain_no_leak(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    BIO *bio = NULL, *filter = NULL, *chain1 = NULL;
    int testresult = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_method())))
        goto end;
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto end;

    if (!TEST_ptr(filter = BIO_new(BIO_f_nbio_test())))
        goto end;
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))) {
        BIO_free(filter);
        filter = NULL;
        goto end;
    }
    if (!TEST_ptr(chain1 = BIO_push(filter, bio))) {
        BIO_free_all(filter);
        filter = bio = NULL;
        goto end;
    }
    filter = bio = NULL;

    SSL_set0_wbio(ssl, chain1);
    chain1 = NULL;
    SSL_set0_wbio(ssl, NULL);

    testresult = 1;

end:
    BIO_free(filter);
    BIO_free(bio);
    BIO_free(chain1);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    return testresult;
}

#if !defined(OPENSSL_NO_TLS1_2) || defined(OSSL_NO_USABLE_TLS1_3)
typedef struct {
    /* The list of sig algs */
    const int *list;
    /* The length of the list */
    size_t listlen;
    /* A sigalgs list in string format */
    const char *liststr;
    /* Whether setting the list should succeed */
    int valid;
    /* Whether creating a connection with the list should succeed */
    int connsuccess;
} sigalgs_list;

static const int validlist1[] = { NID_sha256, EVP_PKEY_RSA };
#ifndef OPENSSL_NO_EC
static const int validlist2[] = { NID_sha256, EVP_PKEY_RSA, NID_sha512, EVP_PKEY_EC };
static const int validlist3[] = { NID_sha512, EVP_PKEY_EC };
#endif
static const int invalidlist1[] = { NID_undef, EVP_PKEY_RSA };
static const int invalidlist2[] = { NID_sha256, NID_undef };
static const int invalidlist3[] = { NID_sha256, EVP_PKEY_RSA, NID_sha256 };
static const int invalidlist4[] = { NID_sha256 };
static const sigalgs_list testsigalgs[] = {
    { validlist1, OSSL_NELEM(validlist1), NULL, 1, 1 },
#ifndef OPENSSL_NO_EC
    { validlist2, OSSL_NELEM(validlist2), NULL, 1, 1 },
    { validlist3, OSSL_NELEM(validlist3), NULL, 1, 0 },
#endif
    { NULL, 0, "RSA+SHA256", 1, 1 },
    { NULL, 0, "RSA+SHA256:?Invalid", 1, 1 },
#ifndef OPENSSL_NO_EC
    { NULL, 0, "RSA+SHA256:ECDSA+SHA512", 1, 1 },
    { NULL, 0, "ECDSA+SHA512", 1, 0 },
#endif
    { invalidlist1, OSSL_NELEM(invalidlist1), NULL, 0, 0 },
    { invalidlist2, OSSL_NELEM(invalidlist2), NULL, 0, 0 },
    { invalidlist3, OSSL_NELEM(invalidlist3), NULL, 0, 0 },
    { invalidlist4, OSSL_NELEM(invalidlist4), NULL, 0, 0 },
    { NULL, 0, "RSA", 0, 0 },
    { NULL, 0, "SHA256", 0, 0 },
    { NULL, 0, "RSA+SHA256:SHA256", 0, 0 },
    { NULL, 0, "Invalid", 0, 0 }
};

static int test_set_sigalgs(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    const sigalgs_list *curr;
    int testctx;

    /* Should never happen */
    if (!TEST_size_t_le((size_t)idx, OSSL_NELEM(testsigalgs) * 2))
        return 0;

    testctx = ((size_t)idx < OSSL_NELEM(testsigalgs));
    curr = testctx ? &testsigalgs[idx]
                   : &testsigalgs[idx - OSSL_NELEM(testsigalgs)];

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        return 0;

    SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION);

    if (testctx) {
        int ret;

        if (curr->list != NULL)
            ret = SSL_CTX_set1_sigalgs(cctx, curr->list, (long)curr->listlen);
        else
            ret = SSL_CTX_set1_sigalgs_list(cctx, curr->liststr);

        if (!ret) {
            if (curr->valid)
                TEST_info("Failure setting sigalgs in SSL_CTX (%d)\n", idx);
            else
                testresult = 1;
            goto end;
        }
        if (!curr->valid) {
            TEST_info("Not-failed setting sigalgs in SSL_CTX (%d)\n", idx);
            goto end;
        }
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if (!testctx) {
        int ret;

        if (curr->list != NULL)
            ret = SSL_set1_sigalgs(clientssl, curr->list, (long)curr->listlen);
        else
            ret = SSL_set1_sigalgs_list(clientssl, curr->liststr);
        if (!ret) {
            if (curr->valid)
                TEST_info("Failure setting sigalgs in SSL (%d)\n", idx);
            else
                testresult = 1;
            goto end;
        }
        if (!curr->valid)
            goto end;
    }

    if (!TEST_int_eq(create_ssl_connection(serverssl, clientssl,
                         SSL_ERROR_NONE),
            curr->connsuccess))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
static int psk_client_cb_cnt = 0;
static int psk_server_cb_cnt = 0;

static int use_session_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
    size_t *idlen, SSL_SESSION **sess)
{
    switch (++use_session_cb_cnt) {
    case 1:
        /* The first call should always have a NULL md */
        if (md != NULL)
            return 0;
        break;

    case 2:
        /* The second call should always have an md */
        if (md == NULL)
            return 0;
        break;

    default:
        /* We should only be called a maximum of twice */
        return 0;
    }

    if (clientpsk != NULL && !SSL_SESSION_up_ref(clientpsk))
        return 0;

    *sess = clientpsk;
    *id = (const unsigned char *)pskid;
    *idlen = strlen(pskid);

    return 1;
}

#ifndef OPENSSL_NO_PSK
static unsigned int psk_client_cb(SSL *ssl, const char *hint, char *id,
    unsigned int max_id_len,
    unsigned char *psk,
    unsigned int max_psk_len)
{
    size_t psklen = 0;

    psk_client_cb_cnt++;

    if (strlen(pskid) + 1 > max_id_len)
        return 0;

    /* We should only ever be called a maximum of twice per connection */
    if (psk_client_cb_cnt > 2)
        return 0;

    if (clientpsk == NULL)
        return 0;

    /* We'll reuse the PSK we set up for TLSv1.3 */
    if (SSL_SESSION_get_master_key(clientpsk, NULL, 0) > max_psk_len)
        return 0;
    psklen = SSL_SESSION_get_master_key(clientpsk, psk, max_psk_len);
    strncpy(id, pskid, max_id_len);

    return (unsigned int)psklen;
}
#endif /* OPENSSL_NO_PSK */

static int find_session_cb(SSL *ssl, const unsigned char *identity,
    size_t identity_len, SSL_SESSION **sess)
{
    find_session_cb_cnt++;

    /* We should only ever be called a maximum of twice per connection */
    if (find_session_cb_cnt > 2)
        return 0;

    if (serverpsk == NULL)
        return 0;

    /* Identity should match that set by the client */
    if (strlen(srvid) != identity_len
        || strncmp(srvid, (const char *)identity, identity_len) != 0) {
        /* No PSK found, continue but without a PSK */
        *sess = NULL;
        return 1;
    }

    if (!SSL_SESSION_up_ref(serverpsk))
        return 0;

    *sess = serverpsk;

    return 1;
}

#ifndef OPENSSL_NO_PSK
static unsigned int psk_server_cb(SSL *ssl, const char *identity,
    unsigned char *psk, unsigned int max_psk_len)
{
    size_t psklen = 0;

    psk_server_cb_cnt++;

    /* We should only ever be called a maximum of twice per connection */
    if (find_session_cb_cnt > 2)
        return 0;

    if (serverpsk == NULL)
        return 0;

    /* Identity should match that set by the client */
    if (strcmp(srvid, identity) != 0) {
        return 0;
    }

    /* We'll reuse the PSK we set up for TLSv1.3 */
    if (SSL_SESSION_get_master_key(serverpsk, NULL, 0) > max_psk_len)
        return 0;
    psklen = SSL_SESSION_get_master_key(serverpsk, psk, max_psk_len);

    return (unsigned int)psklen;
}
#endif /* OPENSSL_NO_PSK */

#define MSG1 "Hello"
#define MSG2 "World."
#define MSG3 "This"
#define MSG4 "is"
#define MSG5 "a"
#define MSG6 "test"
#define MSG7 "message."

static int artificial_ticket_time = 0;

static int sub_session_time(SSL_SESSION *sess)
{
    OSSL_TIME tick_time;

    tick_time = ossl_time_from_time_t(SSL_SESSION_get_time_ex(sess));
    tick_time = ossl_time_subtract(tick_time, ossl_seconds2time(10));

    return SSL_SESSION_set_time_ex(sess, ossl_time_to_time_t(tick_time)) != 0;
}

static int ed_gen_cb(SSL *s, void *arg)
{
    SSL_SESSION *sess = SSL_get0_session(s);

    if (sess == NULL)
        return 0;

    /*
     * Artificially give the ticket some age. Just do it for the number of
     * tickets we've been told to do.
     */
    if (artificial_ticket_time == 0)
        return 1;
    artificial_ticket_time--;

    return sub_session_time(sess);
}

/*
 * Helper method to setup objects for early data test. Caller frees objects on
 * error.
 */
static int setupearly_data_test(SSL_CTX **cctx, SSL_CTX **sctx, SSL **clientssl,
    SSL **serverssl, SSL_SESSION **sess, int idx,
    size_t mdsize, int testdtls)
{
    int artificial = (artificial_ticket_time > 0);
    const SSL_METHOD *cmeth, *smeth;
    int vermin, vermax = 0;
    int pskver = TLS1_3_VERSION;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
        pskver = DTLS1_3_VERSION;
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
    }

    if (*sctx == NULL
        && !TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            sctx, cctx, cert, privkey)))
        return 0;

    if (artificial)
        SSL_CTX_set_session_ticket_cb(*sctx, ed_gen_cb, NULL, NULL);

    if (!TEST_true(SSL_CTX_set_max_early_data(*sctx, SSL3_RT_MAX_PLAIN_LENGTH)))
        return 0;

    if (idx == 1) {
        /* When idx == 1 we repeat the tests with read_ahead set */
        SSL_CTX_set_read_ahead(*cctx, 1);
        SSL_CTX_set_read_ahead(*sctx, 1);
    } else if (idx == 2) {
        /* When idx == 2 we are doing early_data with a PSK. Set up callbacks */
        SSL_CTX_set_psk_use_session_callback(*cctx, use_session_cb);
        SSL_CTX_set_psk_find_session_callback(*sctx, find_session_cb);
        use_session_cb_cnt = 0;
        find_session_cb_cnt = 0;
        srvid = pskid;
    }

    if (!TEST_true(create_ssl_objects(*sctx, *cctx, serverssl, clientssl,
            NULL, NULL)))
        return 0;

    /*
     * For one of the run throughs (doesn't matter which one), we'll try sending
     * some SNI data in the initial ClientHello. This will be ignored (because
     * there is no SNI cb set up by the server), so it should not impact
     * early_data.
     */
    if (idx == 1
        && !TEST_true(SSL_set_tlsext_host_name(*clientssl, "localhost")))
        return 0;

    if (idx == 2) {
        clientpsk = create_a_psk(*clientssl, mdsize);
        if (!TEST_ptr(clientpsk)
            /*
             * We just choose an arbitrary value for max_early_data which
             * should be big enough for testing purposes.
             */
            || !TEST_true(SSL_SESSION_set_max_early_data(clientpsk,
                0x100))
            || !TEST_true(SSL_SESSION_up_ref(clientpsk))
            || !TEST_true(SSL_SESSION_set_protocol_version(clientpsk, pskver))) {
            SSL_SESSION_free(clientpsk);
            clientpsk = NULL;
            return 0;
        }
        serverpsk = clientpsk;

        if (sess != NULL) {
            if (!TEST_true(SSL_SESSION_up_ref(clientpsk))) {
                SSL_SESSION_free(clientpsk);
                SSL_SESSION_free(serverpsk);
                clientpsk = serverpsk = NULL;
                return 0;
            }
            *sess = clientpsk;
        }
        return 1;
    }

    if (sess == NULL)
        return 1;

    if (!TEST_true(create_ssl_connection(*serverssl, *clientssl,
            SSL_ERROR_NONE)))
        return 0;

    *sess = SSL_get1_session(*clientssl);
    SSL_shutdown(*clientssl);
    SSL_shutdown(*serverssl);
    SSL_free(*serverssl);
    SSL_free(*clientssl);
    *serverssl = *clientssl = NULL;

    /*
     * Artificially give the ticket some age to match the artificial age we
     * gave it on the server side
     */
    if (artificial
        && !TEST_true(sub_session_time(*sess)))
        return 0;

    if (!TEST_true(create_ssl_objects(*sctx, *cctx, serverssl,
            clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(*clientssl, *sess)))
        return 0;

    return 1;
}

static int check_early_data_timeout(OSSL_TIME timer)
{
    int res = 0;

    /*
     * Early data is time sensitive. We have an approx 8 second allowance
     * between writing the early data and reading it. If we exceed that time
     * then this test will fail. This can sometimes (rarely) occur in normal CI
     * operation. We can try and detect this and just ignore the result of this
     * test if it has taken too long. We assume anything over 7 seconds is too
     * long
     */
    timer = ossl_time_subtract(ossl_time_now(), timer);
    if (ossl_time_compare(timer, ossl_seconds2time(7)) >= 0)
        res = TEST_skip("Test took too long, ignoring result");

    return res;
}

typedef struct {
    time_t server_time;
    uint32_t age_add;
} TICKET_AGE_TEST_DATA;

static int ticket_age_gen_cb(SSL *ssl, void *arg)
{
    TICKET_AGE_TEST_DATA *data = arg;
    SSL_SESSION *sess = SSL_get0_session(ssl);

    if (!TEST_ptr(sess))
        return 0;
    sess->ext.tick_age_add = data->age_add;
    return TEST_time_t_ne(SSL_SESSION_set_time_ex(sess, data->server_time), 0);
}

static int test_early_data_ticket_age(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *sess = NULL;
    TICKET_AGE_TEST_DATA data;
    time_t now = time(NULL);
    OSSL_TIME timer, setup_timer = ossl_time_now();
    unsigned char buf[20];
    size_t readbytes, written;
    /* Bits select rejection, wraparound, stateless tickets, and DTLS. */
    int accept = (idx & 1) == 0;
    int wrapped = (idx & 2) != 0;
    int stateless = (idx & 4) != 0;
    int testdtls = (idx & 8) != 0;
    int ret, testresult = 0;

    if (testdtls) {
#if defined(OSSL_NO_USABLE_DTLS1_3)
        return TEST_skip("No usable DTLSv1.3");
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        return TEST_skip("No usable TLSv1.3");
#endif
    }

    data.age_add = wrapped ? UINT32_MAX - 10000 : 1000000;
    data.server_time = accept ? now - 20 : now;

    if (!TEST_true(create_ssl_ctx_pair(libctx,
            testdtls ? DTLS_server_method() : TLS_server_method(),
            testdtls ? DTLS_client_method() : TLS_client_method(),
            testdtls ? DTLS1_3_VERSION : TLS1_3_VERSION, 0,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_session_ticket_cb(sctx, ticket_age_gen_cb,
            NULL, &data)))
        goto end;

    if (stateless)
        SSL_CTX_set_options(sctx, SSL_OP_NO_ANTI_REPLAY);

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl, &serverssl,
            &sess, 0, SHA256_DIGEST_LENGTH, testdtls))
        || !TEST_ptr(sess)
        || !TEST_time_t_ne(SSL_SESSION_set_time_ex(sess, now - 20), 0))
        goto end;

    /* Match the stored offset; the callback doesn't change the wire value. */
    sess->ext.tick_age_add = data.age_add;

    timer = ossl_time_now();
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1), &written))
        || !TEST_size_t_eq(written, strlen(MSG1)))
        goto end;

    ret = SSL_read_early_data(serverssl, buf, sizeof(buf), &readbytes);
    /*
     * A long setup could make the unfixed code reject wrapped early data for
     * the wrong reason, so do not count that as regression coverage.
     */
    if (!accept && wrapped
        && (testresult = check_early_data_timeout(setup_timer)) != 0)
        goto end;
    if (!TEST_int_eq(ret, accept ? SSL_READ_EARLY_DATA_SUCCESS : SSL_READ_EARLY_DATA_FINISH)) {
        testresult = check_early_data_timeout(timer);
        goto end;
    }

    if (!TEST_true(SSL_session_reused(serverssl))
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            accept ? SSL_EARLY_DATA_ACCEPTED : SSL_EARLY_DATA_REJECTED))
        goto end;

    if (accept) {
        if (!TEST_mem_eq(buf, readbytes, MSG1, strlen(MSG1)))
            goto end;
    } else {
        /* Rejecting early data must still allow session resumption. */
        if (!TEST_size_t_eq(readbytes, 0)
            || !TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE))
            || !TEST_true(SSL_session_reused(clientssl))
            || !TEST_true(SSL_session_reused(serverssl))
            || !TEST_int_eq(SSL_get_early_data_status(clientssl),
                SSL_EARLY_DATA_REJECTED)
            || !TEST_int_eq(SSL_get_early_data_status(serverssl),
                SSL_EARLY_DATA_REJECTED)
            || !TEST_true(SSL_write_ex(clientssl, MSG2, strlen(MSG2), &written))
            || !TEST_size_t_eq(written, strlen(MSG2))
            || !TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
            || !TEST_mem_eq(buf, readbytes, MSG2, strlen(MSG2)))
            goto end;
    }

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_early_data_read_write(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20], data[1024];
    size_t readbytes, written, eoedlen, rawread, rawwritten;
    BIO *rbio;
    OSSL_TIME timer;
    int testdtls = idx >= 6;

    if (testdtls) {
        idx -= 6;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is not usable");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is not usable");
        goto end;
#endif
    }

    /* Artificially give the next 2 tickets some age for non PSK sessions */
    if (idx != 2)
        artificial_ticket_time = 2;
    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, idx,
            SHA384_DIGEST_LENGTH, testdtls))) {
        artificial_ticket_time = 0;
        goto end;
    }
    artificial_ticket_time = 0;

    /* Write and read some early data */
    timer = ossl_time_now();
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written))
        || !TEST_size_t_eq(written, strlen(MSG1)))
        goto end;

    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_SUCCESS)) {
        testresult = check_early_data_timeout(timer);
        goto end;
    }

    if (!TEST_mem_eq(MSG1, readbytes, buf, strlen(MSG1))
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_ACCEPTED))
        goto end;

    /*
     * Server should be able to write data, and client should be able to
     * read it.
     */
    if (!TEST_true(SSL_write_early_data(serverssl, MSG2, strlen(MSG2),
            &written))
        || !TEST_size_t_eq(written, strlen(MSG2))
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG2, strlen(MSG2)))
        goto end;

    /* Even after reading normal data, client should be able write early data */
    if (!TEST_true(SSL_write_early_data(clientssl, MSG3, strlen(MSG3),
            &written))
        || !TEST_size_t_eq(written, strlen(MSG3)))
        goto end;

    /* Server should still be able read early data after writing data */
    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_SUCCESS)
        || !TEST_mem_eq(buf, readbytes, MSG3, strlen(MSG3)))
        goto end;

    /* Write more data from server and read it from client */
    if (!TEST_true(SSL_write_early_data(serverssl, MSG4, strlen(MSG4),
            &written))
        || !TEST_size_t_eq(written, strlen(MSG4))
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG4, strlen(MSG4)))
        goto end;

    /*
     * DTLS 1.3 Client will finish the handshake when the SSL_write_ex is called.
     * This is the same as TLS 1.3, but for DTLS 1.3 the client doesn't exit the
     * state machine. Instead it waits to read a DTLS 1.3 ACK from the server.
     * This cannot happen with how this test is written.
     *
     * Therefore the call to SSL_write_ex will return false.
     */
    if (testdtls) {
        /*
         * If client writes normal data it should mean writing early data is no
         * longer possible.
         */
        written = 0;
        if (!TEST_false(SSL_write_ex(clientssl, MSG5, strlen(MSG5), &written))
            || !TEST_size_t_eq(written, 0)
            || !TEST_int_eq(SSL_get_early_data_status(clientssl),
                SSL_EARLY_DATA_ACCEPTED))
            goto end;

        /*
         * Server should be told he can still read early data since
         * the server hasn't read the Client Finish message
         */
        readbytes = 0;
        if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                             &readbytes),
                SSL_READ_EARLY_DATA_FINISH)
            || !TEST_size_t_eq(readbytes, 0))
            goto end;

        /*
         * Server has not finished init yet, so should still be able to write early
         * data.
         */
        if (!TEST_true(SSL_write_early_data(serverssl, MSG6, strlen(MSG6),
                &written))
            || !TEST_size_t_eq(written, strlen(MSG6)))
            goto end;

        /*
         * Server should not receive anything here since the data was not sent
         * by the client in the call above. The reason for that is the client
         * is waiting for the ACK to the Client Finish message.
         */
        if (!TEST_false(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes)))
            goto end;
    } else {
        /*
         * If client writes normal data it should mean writing early data is no
         * longer possible.
         */
        if (!TEST_true(SSL_write_ex(clientssl, MSG5, strlen(MSG5), &written))
            || !TEST_size_t_eq(written, strlen(MSG5))
            || !TEST_int_eq(SSL_get_early_data_status(clientssl),
                SSL_EARLY_DATA_ACCEPTED))
            goto end;

        /*
         * At this point the client has written EndOfEarlyData, ClientFinished and
         * normal (fully protected) data. We are going to cause a delay between the
         * arrival of EndOfEarlyData and ClientFinished. We read out all the data
         * in the read BIO, and then just put back the EndOfEarlyData message.
         */
        rbio = SSL_get_rbio(serverssl);
        if (!TEST_true(BIO_read_ex(rbio, data, sizeof(data), &rawread))
            || !TEST_size_t_lt(rawread, sizeof(data))
            || !TEST_size_t_gt(rawread, SSL3_RT_HEADER_LENGTH))
            goto end;

        /* Record length is in the 4th and 5th bytes of the record header */
        eoedlen = SSL3_RT_HEADER_LENGTH + (data[3] << 8 | data[4]);
        if (!TEST_true(BIO_write_ex(rbio, data, eoedlen, &rawwritten))
            || !TEST_size_t_eq(rawwritten, eoedlen))
            goto end;

        /* Server should be told that there is no more early data */
        if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                             &readbytes),
                SSL_READ_EARLY_DATA_FINISH)
            || !TEST_size_t_eq(readbytes, 0))
            goto end;

        /*
         * Server has not finished init yet, so should still be able to write early
         * data.
         */
        if (!TEST_true(SSL_write_early_data(serverssl, MSG6, strlen(MSG6),
                &written))
            || !TEST_size_t_eq(written, strlen(MSG6)))
            goto end;

        /* Push the ClientFinished and the normal data back into the server rbio */
        if (!TEST_true(BIO_write_ex(rbio, data + eoedlen, rawread - eoedlen,
                &rawwritten))
            || !TEST_size_t_eq(rawwritten, rawread - eoedlen))
            goto end;

        /* Server should be able to read normal data */
        if (!TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
            || !TEST_size_t_eq(readbytes, strlen(MSG5)))
            goto end;
    }

    /* Client and server should not be able to write/read early data now */
    if (!TEST_false(SSL_write_early_data(clientssl, MSG6, strlen(MSG6),
            &written)))
        goto end;
    ERR_clear_error();
    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_ERROR))
        goto end;
    ERR_clear_error();

    /* Client should be able to read the data sent by the server */
    if (!TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG6, strlen(MSG6)))
        goto end;

    /*
     * Make sure we process the two NewSessionTickets. These arrive
     * post-handshake. We attempt reads which we do not expect to return any
     * data.
     */
    if (!TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf),
            &readbytes)))
        goto end;

    /* Server should be able to write normal data */
    if (!TEST_true(SSL_write_ex(serverssl, MSG7, strlen(MSG7), &written))
        || !TEST_size_t_eq(written, strlen(MSG7))
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG7, strlen(MSG7)))
        goto end;

    SSL_SESSION_free(sess);
    sess = SSL_get1_session(clientssl);
    use_session_cb_cnt = 0;
    find_session_cb_cnt = 0;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess)))
        goto end;

    /* Write and read some early data */
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written))
        || !TEST_size_t_eq(written, strlen(MSG1))
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_SUCCESS)
        || !TEST_mem_eq(buf, readbytes, MSG1, strlen(MSG1)))
        goto end;

    if (testdtls) {
        /*
         * Since DTLS1.3 requires the Client to receive an
         * ACK so the first call to SSL_connect will fail
         * since it is waiting for the ACK from the server
         */
        if (!TEST_int_lt(SSL_connect(clientssl), 0)
            || !TEST_int_gt(SSL_accept(serverssl), 0)
            || !TEST_int_gt(SSL_connect(clientssl), 0))
            goto end;
    } else {
        if (!TEST_int_gt(SSL_connect(clientssl), 0)
            || !TEST_int_gt(SSL_accept(serverssl), 0))
            goto end;
    }

    /* Client and server should not be able to write/read early data now */
    if (!TEST_false(SSL_write_early_data(clientssl, MSG6, strlen(MSG6),
            &written)))
        goto end;
    ERR_clear_error();
    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_ERROR))
        goto end;
    ERR_clear_error();

    /* Client and server should be able to write/read normal data */
    if (!TEST_true(SSL_write_ex(clientssl, MSG5, strlen(MSG5), &written))
        || !TEST_size_t_eq(written, strlen(MSG5))
        || !TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, strlen(MSG5)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int allow_ed_cb_called = 0;

static int allow_early_data_cb(SSL *s, void *arg)
{
    int *usecb = (int *)arg;

    allow_ed_cb_called++;

    if (*usecb == 1)
        return 0;

    return 1;
}

/*
 * idx == 0: Standard early_data setup
 * idx == 1: early_data setup using read_ahead
 * usecb == 0: Don't use a custom early data callback
 * usecb == 1: Use a custom early data callback and reject the early data
 * usecb == 2: Use a custom early data callback and accept the early data
 * confopt == 0: Configure anti-replay directly
 * confopt == 1: Configure anti-replay using SSL_CONF
 */
static int test_early_data_replay_int(int idx, int usecb, int confopt)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    size_t readbytes, written;
    unsigned char buf[20];
    OSSL_TIME timer;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 2;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
        idx -= 2;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is not usable");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is not usable");
        goto end;
#endif
    }

    allow_ed_cb_called = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey)))
        return 0;

    if (usecb > 0) {
        if (confopt == 0) {
            SSL_CTX_set_options(sctx, SSL_OP_NO_ANTI_REPLAY);
        } else {
            SSL_CONF_CTX *confctx = SSL_CONF_CTX_new();

            if (!TEST_ptr(confctx))
                goto end;
            SSL_CONF_CTX_set_flags(confctx, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER);
            SSL_CONF_CTX_set_ssl_ctx(confctx, sctx);
            if (!TEST_int_eq(SSL_CONF_cmd(confctx, "Options", "-AntiReplay"),
                    2)) {
                SSL_CONF_CTX_free(confctx);
                goto end;
            }
            SSL_CONF_CTX_free(confctx);
        }
        SSL_CTX_set_allow_early_data_cb(sctx, allow_early_data_cb, &usecb);
    }

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, idx,
            SHA384_DIGEST_LENGTH, testdtls)))
        goto end;

    /*
     * The server is configured to accept early data. Create a connection to
     * "use up" the ticket
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl)))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess)))
        goto end;

    /* Write and read some early data */
    timer = ossl_time_now();
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written))
        || !TEST_size_t_eq(written, strlen(MSG1)))
        goto end;

    if (usecb <= 1) {
        if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                             &readbytes),
                SSL_READ_EARLY_DATA_FINISH)
            /*
             * The ticket was reused, so the we should have rejected the
             * early data
             */
            || !TEST_int_eq(SSL_get_early_data_status(serverssl),
                SSL_EARLY_DATA_REJECTED))
            goto end;
    } else {
        /* In this case the callback decides to accept the early data */
        if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                             &readbytes),
                SSL_READ_EARLY_DATA_SUCCESS)) {
            testresult = check_early_data_timeout(timer);
            goto end;
        }
        if (!TEST_mem_eq(MSG1, strlen(MSG1), buf, readbytes))
            goto end;

        if (testdtls) {
            /*
             * Server will have sent its flight so client can now send
             * end of early data and complete its half of the handshake
             * DTLS1.3 will return an error for the client is waiting
             * for an ACK from the server
             */
            if (!TEST_int_lt(SSL_connect(clientssl), 0))
                goto end;
        } else {
            /*
             * Server will have sent its flight so client can now send
             * end of early data and complete its half of the handshake
             */
            if (!TEST_int_gt(SSL_connect(clientssl), 0))
                goto end;
        }

        if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                             &readbytes),
                SSL_READ_EARLY_DATA_FINISH)
            || !TEST_int_eq(SSL_get_early_data_status(serverssl),
                SSL_EARLY_DATA_ACCEPTED))
            goto end;
    }

    /* Complete the connection */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_session_reused(clientssl), (usecb > 0) ? 1 : 0)
        || !TEST_int_eq(allow_ed_cb_called, usecb > 0 ? 1 : 0))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_early_data_replay(int idx)
{
    int ret = 1, usecb, confopt;

    for (usecb = 0; usecb < 3; usecb++) {
        for (confopt = 0; confopt < 2; confopt++)
            ret &= test_early_data_replay_int(idx, usecb, confopt);
    }

    return ret;
}

static const char *ciphersuites[] = {
    "tls_aes_128_ccm_8_sha256",
    "tls_aes_128_gcm_sha256",
    "tls_aes_256_gcm_sha384",
    "tls_aes_128_ccm_sha256",
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    "tls_chacha20_poly1305_sha256",
#else
    NULL,
#endif
#if !defined(OPENSSL_NO_INTEGRITY_ONLY_CIPHERS)
    "tls_sha256_sha256",
    "tls_sha384_sha384"
#endif
};

/*
 * Helper function to test that a server attempting to read early data can
 * handle a connection from a client where the early data should be skipped.
 * testtype: 0 == No HRR
 * testtype: 1 == HRR
 * testtype: 2 == HRR, invalid early_data sent after HRR
 * testtype: 3 == recv_max_early_data set to 0
 */
static int early_data_skip_helper(int testdtls, int testtype, int cipher, int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20];
    size_t readbytes, written;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
    }

    if (is_fips && cipher >= 4)
        return 1;

    /*
     * RFC 9147 (DTLS 1.3): TLS_AES_128_CCM_8_SHA256 MUST NOT be used in
     * DTLS without additional safeguards against forgery, which we do not
     * implement, so this cipher is not offered under DTLS.
     */
    if (testdtls && cipher == 0)
        return 1;

    if (ciphersuites[cipher] == NULL)
        return TEST_skip("Cipher not supported");

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (cipher == 0 || cipher == 5 || cipher == 6) {
        SSL_CTX_set_security_level(sctx, 0);
        SSL_CTX_set_security_level(cctx, 0);
    }

    if (!TEST_true(SSL_CTX_set_ciphersuites(sctx, ciphersuites[cipher])))
        goto end;
    if (idx == 2) {
        /*
         * The external PSK (see create_a_psk) is stamped with a fixed
         * ciphersuite that need not be the one under test.  For the client to
         * offer 0-RTT that ciphersuite must be among those it offers, so offer
         * it alongside the ciphersuite under test.  The server offers only the
         * ciphersuite under test, so the one it selects differs from the PSK's
         * whenever the two are not the same.
         */
        char clientsuites[128];

        snprintf(clientsuites, sizeof(clientsuites), "%s:%s",
            ciphersuites[cipher],
            (cipher == 2 || cipher == 6)
                ? "TLS_AES_256_GCM_SHA384"
                : "TLS_AES_128_GCM_SHA256");
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, clientsuites)))
            goto end;
    } else if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, ciphersuites[cipher]))) {
        goto end;
    }

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, idx,
            (cipher == 2 || cipher == 6)
                ? SHA384_DIGEST_LENGTH
                : SHA256_DIGEST_LENGTH,
            testdtls)))
        goto end;

    if (testtype == 1 || testtype == 2) {
        /* Force an HRR to occur */
#if defined(OPENSSL_NO_EC)
        if (!TEST_true(SSL_set1_groups_list(serverssl, "ffdhe3072")))
            goto end;
#else
        if (!TEST_true(SSL_set1_groups_list(serverssl, "P-384")))
            goto end;
#endif
    } else if (idx == 2) {
        /*
         * We force early_data rejection by ensuring the PSK identity is
         * unrecognised
         */
        srvid = "Dummy Identity";
    } else {
        /*
         * Deliberately corrupt the creation time. We take 20 seconds off the
         * time. It could be any value as long as it is not within tolerance.
         * This should mean the ticket is rejected.
         */
        if (!TEST_true(SSL_SESSION_set_time_ex(sess, time(NULL) - 20)))
            goto end;
    }

    if (testtype == 3
        && !TEST_true(SSL_set_recv_max_early_data(serverssl, 0)))
        goto end;

    /* Write some early data */
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written))
        || !TEST_size_t_eq(written, strlen(MSG1)))
        goto end;

    /* Server should reject the early data */
    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_FINISH)
        || !TEST_size_t_eq(readbytes, 0)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_REJECTED))
        goto end;

    switch (testtype) {
    case 0:
        /* Nothing to do */
        break;

    case 1:
        /*
         * Finish off the handshake. We perform the same writes and reads as
         * further down but we expect them to fail due to the incomplete
         * handshake.
         */
        if (!TEST_false(SSL_write_ex(clientssl, MSG2, strlen(MSG2), &written))
            || !TEST_false(SSL_read_ex(serverssl, buf, sizeof(buf),
                &readbytes)))
            goto end;
        break;

    case 2: {
        BIO *wbio = SSL_get_wbio(clientssl);
        /* A record that will appear as bad early_data */
        const unsigned char bad_early_data[] = {
            0x17, 0x03, 0x03, 0x00, 0x01, 0x00
        };

        /* A record with the DTLS1.3 Unified Header */
        const unsigned char bad_early_data_dtls[] = {
            0x2D, 0x00, 0x00, 0x00, 0x01, 0x00
        };

        /*
         * We force the client to attempt a write. This will fail because
         * we're still in the handshake. It will cause the second
         * ClientHello to be sent.
         */
        if (!TEST_false(SSL_write_ex(clientssl, MSG2, strlen(MSG2),
                &written)))
            goto end;

        /*
         * Inject some early_data after the second ClientHello. This should
         * cause the server to fail
         */
        if (testdtls) {
            /*
             * Injecting bad DTLS data, but since the sequence number needs
             * to be encrypted the SSL_read() below will result in a different
             * error message.
             */
            if (!TEST_true(BIO_write_ex(wbio, bad_early_data_dtls,
                    sizeof(bad_early_data_dtls), &written)))
                goto end;

        } else {
            if (!TEST_true(BIO_write_ex(wbio, bad_early_data,
                    sizeof(bad_early_data), &written)))
                goto end;
        }
    }
        /* FALLTHROUGH */

    case 3: {
        /*
         * This client has sent more early_data than we are willing to skip
         * (case 3) or sent invalid early_data (case 2) so the connection should
         * abort.
         */
        int sslerr = testdtls ? SSL_ERROR_WANT_READ : SSL_ERROR_SSL;

        if (!TEST_false(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
            || !TEST_int_eq(SSL_get_error(serverssl, 0), sslerr))
            goto end;

        /* Connection has failed - nothing more to do */
        testresult = 1;
        goto end;
    }
    default:
        TEST_error("Invalid test type");
        goto end;
    }

    /*
     * To finish the DTLS1.3 handshake the client needs to
     * process the ack message from the server before it
     * can write data.
     *
     * The SSL_write_ex from the client will fail since
     * the client needs to send a finish message and will
     * wait for the server to send the ACK response.
     */
    if (testdtls) {
        if (!TEST_true(SSL_connect(clientssl)))
            goto end;

        if (!TEST_true(SSL_accept(serverssl)))
            goto end;
    }

    ERR_clear_error();
    /*
     * Should be able to send normal data despite rejection of early data. The
     * early_data should be skipped.
     */
    if (!TEST_true(SSL_write_ex(clientssl, MSG2, strlen(MSG2), &written))
        || !TEST_size_t_eq(written, strlen(MSG2))
        || !TEST_int_eq(SSL_get_early_data_status(clientssl),
            SSL_EARLY_DATA_REJECTED)
        || !TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG2, strlen(MSG2)))
        goto end;

    /*
     * Failure to decrypt early data records should not leave spurious errors
     * on the error stack
     */
    if (!TEST_long_eq(ERR_peek_error(), 0))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that a server attempting to read early data can handle a connection
 * from a client where the early data is not acceptable.
 */
static int test_early_data_skip(int idx)
{
    int testdtls = ((size_t)idx) >= OSSL_NELEM(ciphersuites) * 3;

    if (testdtls) {
        idx -= OSSL_NELEM(ciphersuites) * 3;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        return TEST_skip("No usable DTLSv1.3");
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        return TEST_skip("No usable TLSv1.3");
#endif
    }

    return early_data_skip_helper(testdtls, 0,
        idx % OSSL_NELEM(ciphersuites),
        idx / OSSL_NELEM(ciphersuites));
}

/*
 * Test that a server attempting to read early data can handle a connection
 * from a client where an HRR occurs.
 */
static int test_early_data_skip_hrr(int idx)
{
    int testdtls = ((size_t)idx) >= OSSL_NELEM(ciphersuites) * 3;

    if (testdtls) {
        idx -= OSSL_NELEM(ciphersuites) * 3;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        return TEST_skip("No usable DTLSv1.3");
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        return TEST_skip("No usable TLSv1.3");
#endif
    }

    return early_data_skip_helper(testdtls, 1,
        idx % OSSL_NELEM(ciphersuites),
        idx / OSSL_NELEM(ciphersuites));
}

/*
 * Test that a server attempting to read early data can handle a connection
 * from a client where an HRR occurs and correctly fails if early_data is sent
 * after the HRR
 */
static int test_early_data_skip_hrr_fail(int idx)
{
    int testdtls = ((size_t)idx) >= OSSL_NELEM(ciphersuites) * 3;

    if (testdtls) {
        idx -= OSSL_NELEM(ciphersuites) * 3;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        return TEST_skip("No usable DTLSv1.3");
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        return TEST_skip("No usable TLSv1.3");
#endif
    }

    return early_data_skip_helper(testdtls, 2,
        idx % OSSL_NELEM(ciphersuites),
        idx / OSSL_NELEM(ciphersuites));
}

/*
 * Test that a server attempting to read early data will abort if it tries to
 * skip over too much.
 */
static int test_early_data_skip_abort(int idx)
{
    int testdtls = ((size_t)idx) >= OSSL_NELEM(ciphersuites) * 3;

    if (testdtls) {
        idx -= OSSL_NELEM(ciphersuites) * 3;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        return TEST_skip("No usable DTLSv1.3");
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        return TEST_skip("No usable TLSv1.3");
#endif
    }

    return early_data_skip_helper(testdtls, 3,
        idx % OSSL_NELEM(ciphersuites),
        idx / OSSL_NELEM(ciphersuites));
}

/*
 * Test that a server attempting to read early data can handle a connection
 * from a client that doesn't send any.
 */
static int test_early_data_not_sent(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20];
    size_t readbytes, written;
    int testdtls = idx >= 3;

    if (testdtls) {
        idx -= 3;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    }

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, idx,
            SHA384_DIGEST_LENGTH, testdtls)))
        goto end;

    /* Write some data - should block due to handshake with server */
    SSL_set_connect_state(clientssl);
    if (!TEST_false(SSL_write_ex(clientssl, MSG1, strlen(MSG1), &written)))
        goto end;

    /* Server should detect that early data has not been sent */
    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_FINISH)
        || !TEST_size_t_eq(readbytes, 0)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_NOT_SENT)
        || !TEST_int_eq(SSL_get_early_data_status(clientssl),
            SSL_EARLY_DATA_NOT_SENT))
        goto end;

    if (testdtls) {
        /*
         * We need to move the state machine along for DTLS1.3
         * The client needs to read the server hello and send its
         * finish message and the server needs to ACK the finish
         * message
         */
        if (!TEST_true(SSL_connect(clientssl)))
            goto end;

        if (!TEST_true(SSL_accept(serverssl)))
            goto end;
    }

    /* Continue writing the message we started earlier */
    if (!TEST_true(SSL_write_ex(clientssl, MSG1, strlen(MSG1), &written))
        || !TEST_size_t_eq(written, strlen(MSG1))
        || !TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG1, strlen(MSG1))
        || !SSL_write_ex(serverssl, MSG2, strlen(MSG2), &written)
        || !TEST_size_t_eq(written, strlen(MSG2)))
        goto end;

    if (!TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG2, strlen(MSG2)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static const char *servalpn;

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
    unsigned char *outlen, const unsigned char *in,
    unsigned int inlen, void *arg)
{
    unsigned int protlen = 0;
    const unsigned char *prot;

    for (prot = in; prot < in + inlen; prot += protlen) {
        protlen = *prot++;
        if (in + inlen < prot + protlen)
            return SSL_TLSEXT_ERR_NOACK;

        if (protlen == strlen(servalpn)
            && memcmp(prot, servalpn, protlen) == 0) {
            *out = prot;
            *outlen = protlen;
            return SSL_TLSEXT_ERR_OK;
        }
    }

    return SSL_TLSEXT_ERR_NOACK;
}

/* Test that a PSK can be used to send early_data */
static int test_early_data_psk(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char alpnlist[] = {
        0x08, 'g', 'o', 'o', 'd', 'a', 'l', 'p', 'n', 0x07, 'b', 'a', 'd', 'a',
        'l', 'p', 'n'
    };
#define GOODALPNLEN 9
#define BADALPNLEN 8
#define GOODALPN (alpnlist)
#define BADALPN (alpnlist + GOODALPNLEN)
    int err = 0, suppressed = 0;
    unsigned char buf[20];
    size_t readbytes, written;
    int readearlyres = SSL_READ_EARLY_DATA_SUCCESS, connectres = 1;
    int edstatus = SSL_EARLY_DATA_ACCEPTED;
    int testdtls = idx >= 8;
    int version1_2 = testdtls ? DTLS1_2_VERSION : TLS1_2_VERSION;

    if (testdtls) {
        idx -= 8;
        version1_2 = DTLS1_2_VERSION;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    }

    /* We always set this up with a final parameter of "2" for PSK */
    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, 2,
            SHA384_DIGEST_LENGTH, testdtls)))
        goto end;

    servalpn = "goodalpn";

    /*
     * Note: There is no test for inconsistent SNI with late client detection.
     * This is because servers do not acknowledge SNI even if they are using
     * it in a resumption handshake - so it is not actually possible for a
     * client to detect a problem.
     */
    switch (idx) {
    case 0:
        /* Set inconsistent SNI (early client detection) */
        err = SSL_R_INCONSISTENT_EARLY_DATA_SNI;
        if (!TEST_true(SSL_SESSION_set1_hostname(sess, "goodhost"))
            || !TEST_true(SSL_set_tlsext_host_name(clientssl, "badhost")))
            goto end;
        break;

    case 1:
        /*
         * Inconsistent ALPN, detected by the client before it sends: the
         * offered ALPN cannot include the session's, so the client suppresses
         * 0-RTT and completes a full handshake instead of failing.
         */
        suppressed = 1;
        /* SSL_set_alpn_protos returns 0 for success and 1 for failure */
        if (!TEST_true(SSL_SESSION_set1_alpn_selected(sess, GOODALPN,
                GOODALPNLEN))
            || !TEST_false(SSL_set_alpn_protos(clientssl, BADALPN,
                BADALPNLEN)))
            goto end;
        break;

    case 2:
        /*
         * Set invalid protocol version. Technically this affects PSKs without
         * early_data too, but we test it here because it is similar to the
         * SNI/ALPN consistency tests.
         */
        err = SSL_R_BAD_PSK;
        if (!TEST_true(SSL_SESSION_set_protocol_version(sess, version1_2)))
            goto end;
        break;

    case 3:
        /*
         * Set inconsistent SNI (server side). In this case the connection
         * will succeed and accept early_data. In TLSv1.3 on the server side SNI
         * is associated with each handshake - not the session. Therefore it
         * should not matter that we used a different server name last time.
         */
        SSL_SESSION_free(serverpsk);
        serverpsk = SSL_SESSION_dup(clientpsk);
        if (!TEST_ptr(serverpsk)
            || !TEST_true(SSL_SESSION_set1_hostname(serverpsk, "badhost")))
            goto end;
        /* Fall through */
    case 4:
        /* Set consistent SNI */
        if (!TEST_true(SSL_SESSION_set1_hostname(sess, "goodhost"))
            || !TEST_true(SSL_set_tlsext_host_name(clientssl, "goodhost"))
            || !TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx,
                hostname_cb)))
            goto end;
        break;

    case 5:
        /*
         * Set inconsistent ALPN (server detected). In this case the connection
         * will succeed but reject early_data.
         */
        servalpn = "badalpn";
        edstatus = SSL_EARLY_DATA_REJECTED;
        readearlyres = SSL_READ_EARLY_DATA_FINISH;
        /* Fall through */
    case 6:
        /*
         * Set consistent ALPN.
         * SSL_set_alpn_protos returns 0 for success and 1 for failure. It
         * accepts a list of protos (each one length prefixed).
         * SSL_set1_alpn_selected accepts a single protocol (not length
         * prefixed)
         */
        if (!TEST_true(SSL_SESSION_set1_alpn_selected(sess, GOODALPN + 1,
                GOODALPNLEN - 1))
            || !TEST_false(SSL_set_alpn_protos(clientssl, GOODALPN,
                GOODALPNLEN)))
            goto end;

        SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb, NULL);
        break;

    case 7:
        /* Set inconsistent ALPN (late client detection) */
        SSL_SESSION_free(serverpsk);
        serverpsk = SSL_SESSION_dup(clientpsk);
        if (!TEST_ptr(serverpsk)
            || !TEST_true(SSL_SESSION_set1_alpn_selected(clientpsk,
                BADALPN + 1,
                BADALPNLEN - 1))
            || !TEST_true(SSL_SESSION_set1_alpn_selected(serverpsk,
                GOODALPN + 1,
                GOODALPNLEN - 1))
            || !TEST_false(SSL_set_alpn_protos(clientssl, alpnlist,
                sizeof(alpnlist))))
            goto end;
        SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb, NULL);
        edstatus = SSL_EARLY_DATA_ACCEPTED;
        readearlyres = SSL_READ_EARLY_DATA_SUCCESS;
        /* SSL_connect() call should fail */
        connectres = -1;
        break;

    default:
        TEST_error("Bad test index");
        goto end;
    }

    SSL_set_connect_state(clientssl);
    if (err != 0) {
        if (!TEST_false(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
                &written))
            || !TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_SSL)
            || !TEST_int_eq(ERR_GET_REASON(ERR_get_error()), err))
            goto end;
    } else if (suppressed) {
        /*
         * The client suppresses 0-RTT: the first SSL_write_early_data() writes
         * the ClientHello (without early data) and reports "retry".  The server
         * sees no early data, and both ends complete a full handshake with the
         * early data reported as rejected on the client.
         */
        if (!TEST_false(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
                &written))
            || !TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                                &readbytes),
                SSL_READ_EARLY_DATA_FINISH)
            || !TEST_size_t_eq(readbytes, 0)
            || !TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE))
            || !TEST_int_eq(SSL_get_early_data_status(clientssl),
                SSL_EARLY_DATA_REJECTED))
            goto end;
    } else {
        OSSL_TIME timer = ossl_time_now();

        if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
                &written)))
            goto end;

        if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                             &readbytes),
                readearlyres)) {
            testresult = check_early_data_timeout(timer);
            goto end;
        }

        if (testdtls) {
            /*
             * We need to move the state machine along for DTLS1.3
             * The client needs to read the server hello and send its
             * finish message and the server needs to ACK the finish
             * message
             */
            if (!TEST_true(SSL_connect(clientssl)))
                goto end;

            if (!TEST_true(SSL_accept(serverssl)))
                goto end;
        }

        if ((readearlyres == SSL_READ_EARLY_DATA_SUCCESS
                && !TEST_mem_eq(buf, readbytes, MSG1, strlen(MSG1)))
            || !TEST_int_eq(SSL_get_early_data_status(serverssl), edstatus)
            || !TEST_int_eq(SSL_connect(clientssl), connectres))
            goto end;
    }

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test TLSv1.3 PSK can be used to send early_data with all 7 ciphersuites
 * idx == 0: Test with TLS1_3_RFC_AES_128_GCM_SHA256
 * idx == 1: Test with TLS1_3_RFC_AES_256_GCM_SHA384
 * idx == 2: Test with TLS1_3_RFC_CHACHA20_POLY1305_SHA256,
 * idx == 3: Test with TLS1_3_RFC_AES_128_CCM_SHA256
 * idx == 4: Test with TLS1_3_RFC_AES_128_CCM_8_SHA256
 * idx == 5: Test with TLS1_3_RFC_SHA256_SHA256
 * idx == 6: Test with TLS1_3_RFC_SHA384_SHA384
 *
 * idx > 6: Tests are repeated with DTLS.
 */
static int test_early_data_psk_with_all_ciphers(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20];
    size_t readbytes, written;
    const SSL_CIPHER *cipher;
    OSSL_TIME timer;
    const char *cipher_str[] = {
        TLS1_3_RFC_AES_128_GCM_SHA256,
        TLS1_3_RFC_AES_256_GCM_SHA384,
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
        TLS1_3_RFC_CHACHA20_POLY1305_SHA256,
#else
        NULL,
#endif
        TLS1_3_RFC_AES_128_CCM_SHA256,
        TLS1_3_RFC_AES_128_CCM_8_SHA256,
#if !defined(OPENSSL_NO_INTEGRITY_ONLY_CIPHERS)
        TLS1_3_RFC_SHA256_SHA256,
        TLS1_3_RFC_SHA384_SHA384
#else
        NULL,
        NULL
#endif
    };
    const unsigned char *cipher_bytes[] = {
        TLS13_AES_128_GCM_SHA256_BYTES,
        TLS13_AES_256_GCM_SHA384_BYTES,
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
        TLS13_CHACHA20_POLY1305_SHA256_BYTES,
#else
        NULL,
#endif
        TLS13_AES_128_CCM_SHA256_BYTES,
        TLS13_AES_128_CCM_8_SHA256_BYTES,
#if !defined(OPENSSL_NO_INTEGRITY_ONLY_CIPHERS)
        TLS13_SHA256_SHA256_BYTES,
        TLS13_SHA384_SHA384_BYTES
#else
        NULL,
        NULL
#endif
    };
    int testdtls = idx >= 7;

    if (testdtls) {
        idx -= 7;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    }

    if (cipher_str[idx] == NULL)
        return 1;
    /*
     * Skip ChaCha20Poly1305 and TLS_SHA{256,384}_SHA{256,384} ciphers
     * as currently FIPS module does not support them.
     */
    if ((idx == 2 || idx == 5 || idx == 6) && is_fips == 1)
        return 1;
    /*
     * RFC 9147 (DTLS 1.3): TLS_AES_128_CCM_8_SHA256 MUST NOT be used in
     * DTLS without additional safeguards against forgery, which we do not
     * implement, so this cipher is not offered under DTLS.
     */
    if (idx == 4 && testdtls)
        return 1;

    /* We always set this up with a final parameter of "2" for PSK */
    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, 2,
            SHA384_DIGEST_LENGTH, testdtls)))
        goto end;

    if (idx == 4 || idx == 5 || idx == 6) {
        /*
         * CCM8 ciphers are considered low security due to their short tag.
         * Integrity-only cipher do not provide any confidentiality.
         */
        SSL_set_security_level(clientssl, 0);
        SSL_set_security_level(serverssl, 0);
    }

    if (!TEST_true(SSL_set_ciphersuites(clientssl, cipher_str[idx]))
        || !TEST_true(SSL_set_ciphersuites(serverssl, cipher_str[idx])))
        goto end;

    /*
     * 'setupearly_data_test' creates only one instance of SSL_SESSION
     * and assigns to both client and server with incremented reference
     * and the same instance is updated in 'sess'.
     * So updating ciphersuite in 'sess' which will get reflected in
     * PSK handshake using psk use sess and find sess cb.
     */
    cipher = SSL_CIPHER_find(clientssl, cipher_bytes[idx]);
    if (!TEST_ptr(cipher) || !TEST_true(SSL_SESSION_set_cipher(sess, cipher)))
        goto end;

    SSL_set_connect_state(clientssl);
    timer = ossl_time_now();
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written)))
        goto end;

    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_SUCCESS)) {
        testresult = check_early_data_timeout(timer);
        goto end;
    }

    if (testdtls) {
        /*
         * We need to move the state machine along for DTLS1.3
         * The client needs to read the server hello and send its
         * finish message and the server needs to ACK the finish
         * message
         */
        if (!TEST_true(SSL_connect(clientssl)))
            goto end;

        if (!TEST_true(SSL_accept(serverssl)))
            goto end;
    }

    if (!TEST_mem_eq(buf, readbytes, MSG1, strlen(MSG1))
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_ACCEPTED)
        || !TEST_int_eq(SSL_connect(clientssl), 1)
        || !TEST_int_eq(SSL_accept(serverssl), 1))
        goto end;

    /* Send some normal data from client to server */
    if (!TEST_true(SSL_write_ex(clientssl, MSG2, strlen(MSG2), &written))
        || !TEST_size_t_eq(written, strlen(MSG2)))
        goto end;

    if (!TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG2, strlen(MSG2)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    if (clientssl != NULL)
        SSL_shutdown(clientssl);
    if (serverssl != NULL)
        SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that a server that doesn't try to read early data can handle a
 * client sending some.
 */
static int test_early_data_not_expected(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20];
    size_t readbytes, written;
    int testdtls = idx >= 3;

    if (testdtls) {
        idx -= 3;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    }

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, idx,
            SHA384_DIGEST_LENGTH, testdtls)))
        goto end;

    /* Write some early data */
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written)))
        goto end;

    if (!TEST_int_le(SSL_accept(serverssl), 0))
        goto end;

    /*
     * For DTLS1.3 the call to SSL_connect here still fails since
     * it is waiting on the server to send an ACK to its Finished message.
     */
    if (testdtls) {
        if (!TEST_int_lt(SSL_connect(clientssl), 0))
            goto end;
    } else {
        if (!TEST_int_gt(SSL_connect(clientssl), 0))
            goto end;
    }
    if (!TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_REJECTED)
        || !TEST_int_gt(SSL_accept(serverssl), 0)
        || !TEST_int_eq(SSL_get_early_data_status(clientssl),
            SSL_EARLY_DATA_REJECTED))
        goto end;

    /* Send some normal data from client to server */
    if (!TEST_true(SSL_write_ex(clientssl, MSG2, strlen(MSG2), &written))
        || !TEST_size_t_eq(written, strlen(MSG2)))
        goto end;

    if (!TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG2, strlen(MSG2)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * Locks in the requirement that a resumed PSK's exact ciphersuite, not
 * merely a shared digest, must match the negotiated one before 0-RTT data
 * is accepted: the client encrypts its early data with the AEAD bound to
 * its own PSK session before it can know what cipher the server will
 * negotiate, so a same-digest-but-different-cipher negotiation must fall
 * back to an ordinary connection rather than attempt decryption with the
 * wrong cipher.
 */
static int test_early_data_psk_cipher_mismatch(void)
{
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20];
    size_t readbytes, written;

    if (is_fips) {
        testresult = TEST_skip("CHACHA is not supported in FIPS");
        return 1;
    }

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, 2, SHA256_DIGEST_LENGTH, 0)))
        goto end;

    /*
     * The PSK is bound to AES-128-GCM (SHA256 digest).  The client offers
     * both AES-128-GCM and ChaCha20-Poly1305, so it can (and does) send 0-RTT
     * keyed with the PSK's cipher; the server offers only ChaCha20-Poly1305.
     * The server therefore selects a different cipher than the one that keyed
     * the early data -- same digest -- and rejects the early data.
     */
    if (!TEST_true(SSL_set_ciphersuites(clientssl,
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_set_ciphersuites(serverssl,
            "TLS_CHACHA20_POLY1305_SHA256")))
        goto end;

    SSL_set_connect_state(clientssl);
    if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written)))
        goto end;

    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_FINISH)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_REJECTED))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
#else
    return 1;
#endif
}

#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
/*
 * A security callback that keeps TLS_AES_128_GCM_SHA256 off the wire, while
 * leaving it in the configured ciphersuite list.
 */
static int no_aes128gcm_supported_cb(const SSL *ssl, const SSL_CTX *ctx,
    int op, int bits, int nid, void *other, void *ex)
{
    if (op == SSL_SECOP_CIPHER_SUPPORTED && other != NULL
        && strcmp(SSL_CIPHER_get_name((const SSL_CIPHER *)other),
               "TLS_AES_128_GCM_SHA256")
            == 0)
        return 0;
    return 1;
}

/*
 * A PSK bound to a SHA-256 cipher is offered, but a security callback drops
 * that exact cipher from the ClientHello (leaving ChaCha20-Poly1305, same
 * digest). Per RFC 9846 4.3.10 0-RTT needs the PSK's exact cipher on the wire,
 * so early_data must be suppressed -- yet the PSK is still digest-compatible
 * and resumes at 1-RTT. Regression guard for tls13_early_cipher_offered() /
 * tls13_digest_offered() testing SSL_SECOP_CIPHER_SUPPORTED (what is actually
 * serialised) rather than the configured list under SSL_SECOP_CIPHER_CHECK.
 */
static int test_early_data_psk_cipher_off_wire(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20];
    unsigned char edexp[32];
    size_t readbytes, written;

    if (is_fips)
        return TEST_skip("CHACHA is not supported in FIPS");

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, 2, SHA256_DIGEST_LENGTH, 0)))
        goto end;

    if (!TEST_true(SSL_set_ciphersuites(clientssl,
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_set_ciphersuites(serverssl,
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256")))
        goto end;

    /* Drop the PSK's exact cipher from the client's wire offer. */
    SSL_set_security_level(clientssl, 0);
    SSL_set_security_callback(clientssl, no_aes128gcm_supported_cb);

    SSL_set_connect_state(clientssl);

    /*
     * The client suppresses 0-RTT (the PSK cipher is not on the wire): the
     * first SSL_write_early_data() sends the ClientHello without early data and
     * reports "retry"; the server sees no early data; the connection completes
     * at 1-RTT with early data rejected on the client.
     */
    if (!TEST_false(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written))
        || !TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_READ)
        /*
         * Suppressing 0-RTT derives no early secrets, so the early exporter
         * must be unavailable, both before the handshake completes -- where
         * there is not even a negotiated cipher to take a digest from -- and
         * after, where the status reads REJECTED as it would for a server
         * rejection.
         */
        || !TEST_false(SSL_export_keying_material_early(clientssl, edexp,
            sizeof(edexp), "label", 5, NULL, 0))
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_FINISH)
        || !TEST_size_t_eq(readbytes, 0)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_get_early_data_status(clientssl),
            SSL_EARLY_DATA_REJECTED)
        || !TEST_false(SSL_export_keying_material_early(clientssl, edexp,
            sizeof(edexp), "label", 5, NULL, 0)))
        goto end;

    /* But the PSK still resumed, on the digest-compatible cipher. */
    if (!TEST_true(SSL_session_reused(clientssl))
        || !TEST_str_eq(SSL_CIPHER_get_name(SSL_get_current_cipher(clientssl)),
            "TLS_CHACHA20_POLY1305_SHA256"))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

#ifndef OPENSSL_NO_EC
/* A raw external PSK bound to |suite_id|'s ciphersuite, master key all 0x01. */
static SSL_SESSION *make_hrr_psk(SSL *ssl, const unsigned char *suite_id)
{
    static const unsigned char key[32] = {
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };
    const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, suite_id);
    SSL_SESSION *s = SSL_SESSION_new();

    if (s == NULL || cipher == NULL
        || !SSL_SESSION_set1_master_key(s, key, sizeof(key))
        || !SSL_SESSION_set_cipher(s, cipher)
        || !SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION)) {
        SSL_SESSION_free(s);
        return NULL;
    }
    return s;
}

static const unsigned char hrr_psk_id[] = "hrrpskid";

/*
 * A poorly-behaved callback that yields a PSK bound to a SHA-384 cipher on the
 * first (md == NULL) call and a SHA-256 one once the digest is known.
 */
static int hrr_use_session_cb(SSL *ssl, const EVP_MD *md,
    const unsigned char **id, size_t *idlen, SSL_SESSION **sess)
{
    static const unsigned char sha384_id[] = { 0x13, 0x02 };
    static const unsigned char sha256_id[] = { 0x13, 0x01 };

    *id = hrr_psk_id;
    *idlen = sizeof(hrr_psk_id) - 1;
    if (md == NULL)
        *sess = make_hrr_psk(ssl, sha384_id);
    else if (EVP_MD_is_a(md, "SHA256"))
        *sess = make_hrr_psk(ssl, sha256_id);
    else
        *sess = NULL;
    return *sess != NULL;
}

static int hrr_find_session_cb(SSL *ssl, const unsigned char *identity,
    size_t identity_len, SSL_SESSION **sess)
{
    static const unsigned char sha256_id[] = { 0x13, 0x01 };

    if (identity_len != sizeof(hrr_psk_id) - 1
        || memcmp(identity, hrr_psk_id, identity_len) != 0) {
        *sess = NULL;
        return 1;
    }
    *sess = make_hrr_psk(ssl, sha256_id);
    return *sess != NULL;
}

/*
 * After a HelloRetryRequest the second ClientHello must not introduce a
 * pre_shared_key extension the first lacked (RFC 9846 4.2.2). Here the client
 * offers only TLS_AES_128_GCM_SHA256, so the callback's first (SHA-384) PSK is
 * dropped and CH1 carries no PSK; the retry then makes the callback yield a
 * digest-compatible SHA-256 PSK. Check that no PSK extension is added in CH2.
 */
static int test_hrr_psk_no_ch2_add(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx, "TLS_AES_128_GCM_SHA256")))
        goto end;
    SSL_CTX_set_psk_use_session_callback(cctx, hrr_use_session_cb);
    SSL_CTX_set_psk_find_session_callback(sctx, hrr_find_session_cb);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        /* Client sends a P-256 key_share; server forces a retry to P-384. */
        || !TEST_true(SSL_set1_groups_list(clientssl, "P-256:P-384"))
        || !TEST_true(SSL_set1_groups_list(serverssl, "P-384")))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* CH2 must not have added a PSK, so no resumption happened. */
    if (!TEST_false(SSL_session_reused(clientssl)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_EC */
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) */

#if !defined(OSSL_NO_USABLE_TLS1_3) && !defined(OPENSSL_NO_TLS1_2)
/*
 * Test that a server attempting to read early data can handle a connection
 * from a TLSv1.2 client.
 */
static int test_early_data_tls1_2(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    unsigned char buf[20];
    size_t readbytes, written;

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, NULL, idx,
            SHA384_DIGEST_LENGTH, 0)))
        goto end;

    /* Write some data - should block due to handshake with server */
    SSL_set_max_proto_version(clientssl, TLS1_2_VERSION);
    SSL_set_connect_state(clientssl);
    if (!TEST_false(SSL_write_ex(clientssl, MSG1, strlen(MSG1), &written)))
        goto end;

    /*
     * Server should do TLSv1.2 handshake. First it will block waiting for more
     * messages from client after ServerDone. Then SSL_read_early_data should
     * finish and detect that early data has not been sent
     */
    if (!TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                         &readbytes),
            SSL_READ_EARLY_DATA_ERROR))
        goto end;

    /*
     * Continue writing the message we started earlier. Will still block waiting
     * for the CCS/Finished from server
     */
    if (!TEST_false(SSL_write_ex(clientssl, MSG1, strlen(MSG1), &written))
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_FINISH)
        || !TEST_size_t_eq(readbytes, 0)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_NOT_SENT))
        goto end;

    /* Continue writing the message we started earlier */
    if (!TEST_true(SSL_write_ex(clientssl, MSG1, strlen(MSG1), &written))
        || !TEST_size_t_eq(written, strlen(MSG1))
        || !TEST_int_eq(SSL_get_early_data_status(clientssl),
            SSL_EARLY_DATA_NOT_SENT)
        || !TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, MSG1, strlen(MSG1))
        || !TEST_true(SSL_write_ex(serverssl, MSG2, strlen(MSG2), &written))
        || !TEST_size_t_eq(written, strlen(MSG2))
        || !SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes)
        || !TEST_mem_eq(buf, readbytes, MSG2, strlen(MSG2)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* OSSL_NO_USABLE_TLS1_3 || OPENSSL_NO_TLS1_2 */

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
/*
 * Test configuring the TLSv1.3 ciphersuites
 *
 * Test 0: Set a default ciphersuite in the SSL_CTX (no explicit cipher_list)
 * Test 1: Set a non-default ciphersuite in the SSL_CTX (no explicit cipher_list)
 * Test 2: Set a default ciphersuite in the SSL (no explicit cipher_list)
 * Test 3: Set a non-default ciphersuite in the SSL (no explicit cipher_list)
 * Test 4: Set a default ciphersuite in the SSL_CTX (SSL_CTX cipher_list)
 * Test 5: Set a non-default ciphersuite in the SSL_CTX (SSL_CTX cipher_list)
 * Test 6: Set a default ciphersuite in the SSL (SSL_CTX cipher_list)
 * Test 7: Set a non-default ciphersuite in the SSL (SSL_CTX cipher_list)
 * Test 8: Set a default ciphersuite in the SSL (SSL cipher_list)
 * Test 9: Set a non-default ciphersuite in the SSL (SSL cipher_list)
 *
 * Test >9: Test are repeated for DTLS.
 */
static int test_set_ciphersuite(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 10;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
        idx -= 10;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is disabled");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is disabled");
        goto end;
#endif
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx,
            "tls_aes_128_gcm_sha256:tls_aes_128_ccm_sha256")))
        goto end;

    if (idx >= 4 && idx <= 7) {
        /* SSL_CTX explicit cipher list */
        if (!TEST_true(SSL_CTX_set_cipher_list(cctx, "aes256-gcm-sha384")))
            goto end;
    }

    if (idx == 0 || idx == 4) {
        /* Default ciphersuite */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_128_GCM_SHA256")))
            goto end;
    } else if (idx == 1 || idx == 5) {
        /* Non default ciphersuite */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_128_CCM_SHA256")))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if (idx == 8 || idx == 9) {
        /* SSL explicit cipher list */
        if (!TEST_true(SSL_set_cipher_list(clientssl, "AES256-GCM-SHA384")))
            goto end;
    }

    if (idx == 2 || idx == 6 || idx == 8) {
        /* Default ciphersuite */
        if (!TEST_true(SSL_set_ciphersuites(clientssl,
                "TLS_AES_128_GCM_SHA256")))
            goto end;
    } else if (idx == 3 || idx == 7 || idx == 9) {
        /* Non default ciphersuite */
        if (!TEST_true(SSL_set_ciphersuites(clientssl,
                "tls_aes_128_ccm_sha256")))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int test_ciphersuite_change(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *clntsess = NULL;
    int testresult = 0;
    const SSL_CIPHER *aes_128_gcm_sha256 = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 1;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is not usable");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is not usable");
        goto end;
#endif
    }

    /* Create a session based on SHA-256 */
    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx,
            "tls_aes_128_gcm_sha256:"
            "TLS_AES_256_GCM_SHA384:"
            "tls_aes_128_ccm_sha256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx,
            "TLS_AES_128_GCM_SHA256")))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    clntsess = SSL_get1_session(clientssl);
    /* Save for later */
    aes_128_gcm_sha256 = SSL_SESSION_get0_cipher(clntsess);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* Check we can resume a session with a different SHA-256 ciphersuite */
    if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
            "TLS_AES_128_CCM_SHA256"))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, clntsess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl)))
        goto end;

    SSL_SESSION_free(clntsess);
    clntsess = SSL_get1_session(clientssl);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /*
     * Check attempting to resume a SHA-256 session with no SHA-256 ciphersuites
     * succeeds but does not resume.
     */
    if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_256_GCM_SHA384"))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, clntsess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_false(SSL_session_reused(clientssl)))
        goto end;

    SSL_SESSION_free(clntsess);
    clntsess = NULL;
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* Create a session based on SHA384 */
    if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_256_GCM_SHA384"))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    clntsess = SSL_get1_session(clientssl);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx,
            "TLS_AES_256_GCM_SHA384"))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, clntsess))
        /*
         * We use SSL_ERROR_WANT_READ below so that we can pause the
         * connection after the initial ClientHello has been sent to
         * enable us to make some session changes.
         */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ)))
        goto end;

    /* Trick the client into thinking this session is for a different digest */
    clntsess->cipher = aes_128_gcm_sha256;
    clntsess->cipher_id = clntsess->cipher->id;

    /*
     * Continue the previously started connection. Server has selected a SHA-384
     * ciphersuite, but client thinks the session is for SHA-256, so it should
     * bail out.
     */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_int_eq(ERR_GET_REASON(ERR_get_error()),
            SSL_R_CIPHERSUITE_DIGEST_HAS_CHANGED))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(clntsess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#if !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * Test TLSv1.3 Key exchange
 * Test 0 = Test all ECDHE Key exchange with TLSv1.3 client and server
 * Test 1 = Test NID_X9_62_prime256v1 with TLSv1.3 client and server
 * Test 2 = Test NID_secp384r1 with TLSv1.3 client and server
 * Test 3 = Test NID_secp521r1 with TLSv1.3 client and server
 * Test 4 = Test NID_X25519 with TLSv1.3 client and server
 * Test 5 = Test NID_X448 with TLSv1.3 client and server
 * Test 6 = Test all FFDHE Key exchange with TLSv1.3 client and server
 * Test 7 = Test NID_ffdhe2048 with TLSv1.3 client and server
 * Test 8 = Test NID_ffdhe3072 with TLSv1.3 client and server
 * Test 9 = Test NID_ffdhe4096 with TLSv1.3 client and server
 * Test 10 = Test NID_ffdhe6144 with TLSv1.3 client and server
 * Test 11 = Test NID_ffdhe8192 with TLSv1.3 client and server
 * Test 12 = Test all ML-KEM with TLSv1.3 client and server
 * Test 13 = Test MLKEM512
 * Test 14 = Test MLKEM768
 * Test 15 = Test MLKEM1024
 * Test 16 = Test MLKEM512X25519
 * Test 17 = Test X25519MLKEM768
 * Test 18 = Test MLKEM1024X448
 * Test 19 = Test SecP256r1MLKEM512
 * Test 20 = Test SecP256r1MLKEM768
 * Test 21 = Test SecP384r1MLKEM1024
 * Test 22 = Test curveSM2 with TLSv1.3 client and server
 * Test 23 = Test curveSM2MLKEM768 with TLSv1.3 client and server
 * Test 24 = Test all ML-KEM with TLSv1.2 client and server
 * Test 25 = Test all FFDHE with TLSv1.2 client and server
 * Test 26 = Test all ECDHE with TLSv1.2 client and server
 */
#ifndef OPENSSL_NO_EC
static int ecdhe_kexch_groups[] = { NID_X9_62_prime256v1, NID_secp384r1,
    NID_secp521r1,
#ifndef OPENSSL_NO_ECX
    NID_X25519, NID_X448
#endif /* OPENSSL_NO_ECX */
};
#endif /* OPENSSL_NO_EC */
#ifndef OPENSSL_NO_DH
static int ffdhe_kexch_groups[] = { NID_ffdhe2048, NID_ffdhe3072, NID_ffdhe4096,
    NID_ffdhe6144, NID_ffdhe8192 };
#endif /* OPENSSL_NO_DH */
static int test_key_exchange(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    int kexch_alg = NID_undef;
    int *kexch_groups = &kexch_alg;
    int kexch_groups_size = 1;
    int max_version = TLS1_3_VERSION;
    char *kexch_name0 = NULL;
    const char *kexch_names = NULL;
    int shared_group0;
    const char *client_group_name = NULL;

    switch (idx) {
#ifndef OPENSSL_NO_EC
#ifndef OPENSSL_NO_TLS1_2
    case 26:
        max_version = TLS1_2_VERSION;
#endif /* OPENSSL_NO_TLS1_2 */
        /* Fall through */
    case 0:
        kexch_groups = ecdhe_kexch_groups;
        kexch_groups_size = OSSL_NELEM(ecdhe_kexch_groups);
        kexch_name0 = "secp256r1";
        break;
    case 1:
        kexch_alg = NID_X9_62_prime256v1;
        kexch_name0 = "secp256r1";
        break;
    case 2:
        kexch_alg = NID_secp384r1;
        kexch_name0 = "secp384r1";
        break;
    case 3:
        kexch_alg = NID_secp521r1;
        kexch_name0 = "secp521r1";
        break;
#ifndef OPENSSL_NO_ECX
    case 4:
        if (is_fips)
            return TEST_skip("X25519 might not be supported by fips provider.");
        kexch_alg = NID_X25519;
        kexch_name0 = "x25519";
        break;
    case 5:
        if (is_fips)
            return TEST_skip("X448 might not be supported by fips provider.");
        kexch_alg = NID_X448;
        kexch_name0 = "x448";
        break;
#endif /* OPENSSL_NO_ECX */
#endif /* OPENSSL_NO_EC */
#ifndef OPENSSL_NO_DH
#ifndef OPENSSL_NO_TLS1_2
    case 25:
        max_version = TLS1_2_VERSION;
#endif /* OPENSSL_NO_TLS1_2 */
        /* Fall through */
    case 6:
        kexch_groups = ffdhe_kexch_groups;
        kexch_groups_size = OSSL_NELEM(ffdhe_kexch_groups);
        kexch_name0 = "ffdhe2048";
        break;
    case 7:
        kexch_alg = NID_ffdhe2048;
        kexch_name0 = "ffdhe2048";
        break;
    case 8:
        kexch_alg = NID_ffdhe3072;
        kexch_name0 = "ffdhe3072";
        break;
    case 9:
        kexch_alg = NID_ffdhe4096;
        kexch_name0 = "ffdhe4096";
        break;
    case 10:
        kexch_alg = NID_ffdhe6144;
        kexch_name0 = "ffdhe6144";
        break;
    case 11:
        kexch_alg = NID_ffdhe8192;
        kexch_name0 = "ffdhe8192";
        break;
#endif /* OPENSSL_NO_DH */
#ifndef OPENSSL_NO_ML_KEM
#if !defined(OPENSSL_NO_TLS1_2)
    case 24:
        max_version = TLS1_2_VERSION;
        kexch_groups = NULL;
#if !defined(OPENSSL_NO_EC)
        /* Set at least one EC group so the handshake completes */
        kexch_names = "MLKEM512:MLKEM768:MLKEM1024:secp256r1";
        kexch_name0 = "secp256r1";
        break;
#elif !defined(OPENSSL_NO_DH)
        kexch_names = "MLKEM512:MLKEM768:MLKEM1024:ffdhe2048";
        kexch_name0 = "ffdhe2048";
        break;
#else
        /* With neither EC nor DH TLS 1.2 can't happen */
        return 1;
#endif
#endif /* OPENSSL_NO_TLS1_2 */
    case 12:
        kexch_groups = NULL;
        if (kexch_names == NULL)
            kexch_names = "MLKEM512:MLKEM768:MLKEM1024";
        kexch_name0 = "MLKEM512";
        break;
    case 13:
        kexch_groups = NULL;
        kexch_name0 = "MLKEM512";
        kexch_names = kexch_name0;
        break;
    case 14:
        kexch_groups = NULL;
        kexch_name0 = "MLKEM768";
        kexch_names = kexch_name0;
        break;
    case 15:
        kexch_groups = NULL;
        kexch_name0 = "MLKEM1024";
        kexch_names = kexch_name0;
        break;
#ifndef OPENSSL_NO_EC
#ifndef OPENSSL_NO_ECX
    case 16:
        kexch_groups = NULL;
        kexch_name0 = "MLKEM512X25519";
        kexch_names = kexch_name0;
        break;
    case 17:
        kexch_groups = NULL;
        kexch_name0 = "X25519MLKEM768";
        kexch_names = kexch_name0;
        break;
    case 18:
        kexch_groups = NULL;
        kexch_name0 = "MLKEM1024X448";
        kexch_names = kexch_name0;
        break;
#endif /* OPENSSL_NO_ECX */
    case 19:
        kexch_groups = NULL;
        kexch_name0 = "SecP256r1MLKEM512";
        kexch_names = kexch_name0;
        break;
    case 20:
        kexch_groups = NULL;
        kexch_name0 = "SecP256r1MLKEM768";
        kexch_names = kexch_name0;
        break;
    case 21:
        kexch_groups = NULL;
        kexch_name0 = "SecP384r1MLKEM1024";
        kexch_names = kexch_name0;
        break;
#endif /* OPENSSL_NO_EC */
#endif /* OPENSSL_NO_ML_KEM */

#ifndef OPENSSL_NO_EC
#ifndef OPENSSL_NO_SM2
    case 22:
        if (is_fips)
            return TEST_skip("curveSM2 is not supported by the fips provider.");
        kexch_groups = NULL;
        kexch_name0 = "curveSM2";
        kexch_names = kexch_name0;
        break;
#ifndef OPENSSL_NO_ML_KEM
    case 23:
        if (is_fips)
            return TEST_skip("curveSM2MLKEM768 is not supported by the fips provider.");
        kexch_groups = NULL;
        kexch_name0 = "curveSM2MLKEM768";
        kexch_names = kexch_name0;
        break;
#endif /* OPENSSL_NO_ML_KEM */
#endif /* OPENSSL_NO_SM2 */
#endif /* OPENSSL_NO_EC */

    default:
        /* We're skipping this test */
        return 1;
    }

    if (is_fips && fips_provider_version_lt(libctx, 3, 5, 0)
        && ((idx >= 12 && idx <= 21) || idx == 24))
        return TEST_skip("ML-KEM not supported in this version of fips provider");

    if (is_fips && fips_provider_version_lt(libctx, 4, 2, 0)
        && (idx == 16 || idx == 18 || idx == 19))
        return TEST_skip("%s not supported in this version of fips provider", kexch_name0);

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION,
            max_version, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_ciphersuites(sctx,
            TLS1_3_RFC_AES_128_GCM_SHA256)))
        goto end;

    if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
            TLS1_3_RFC_AES_128_GCM_SHA256)))
        goto end;

    if (!TEST_true(SSL_CTX_set_cipher_list(sctx,
            TLS1_TXT_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ":" TLS1_TXT_DHE_RSA_WITH_AES_128_GCM_SHA256))
        || !TEST_true(SSL_CTX_set_dh_auto(sctx, 1)))
        goto end;

    /*
     * Must include an EC ciphersuite so that we send supported groups in
     * TLSv1.2
     */
#ifndef OPENSSL_NO_TLS1_2
    if (!TEST_true(SSL_CTX_set_cipher_list(cctx,
            TLS1_TXT_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ":" TLS1_TXT_DHE_RSA_WITH_AES_128_GCM_SHA256)))
        goto end;
#endif

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (kexch_groups != NULL) {
        if (!TEST_true(SSL_set1_groups(serverssl, kexch_groups, kexch_groups_size))
            || !TEST_true(SSL_set1_groups(clientssl, kexch_groups, kexch_groups_size)))
            goto end;
    } else {
        if (!TEST_true(SSL_set1_groups_list(serverssl, kexch_names))
            || !TEST_true(SSL_set1_groups_list(clientssl, kexch_names)))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    shared_group0 = SSL_get_shared_group(serverssl, 0);
    if (kexch_groups != NULL
        && !TEST_int_eq(shared_group0, kexch_groups[0]))
        goto end;
    if (!TEST_str_eq(SSL_group_to_name(serverssl, shared_group0),
            kexch_name0))
        goto end;
    /*
     * With TLS <= 1.2, the client will not infer an FFDHE group name from
     * the server's DH parameters, so we allow NULL client names in that
     * case.
     */
    client_group_name = SSL_get0_group_name(clientssl);
    if (!TEST_str_eq(SSL_get0_group_name(serverssl), kexch_name0)
        || ((max_version >= TLS1_3_VERSION || client_group_name != NULL)
            && !TEST_str_eq(client_group_name, kexch_name0)))
        goto end;
    if (!TEST_int_eq(SSL_get_negotiated_group(serverssl), shared_group0))
        goto end;
    if (client_group_name != NULL
        && !TEST_int_eq(SSL_get_negotiated_group(clientssl), shared_group0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#if !defined(OPENSSL_NO_TLS1_2) \
    && !defined(OPENSSL_NO_EC)  \
    && !defined(OPENSSL_NO_DH)
static int set_ssl_groups(SSL *serverssl, SSL *clientssl, int clientmulti,
    int isecdhe, int idx)
{
    int kexch_alg;
    int *kexch_groups = &kexch_alg;
    int numec, numff;

    numec = OSSL_NELEM(ecdhe_kexch_groups);
    numff = OSSL_NELEM(ffdhe_kexch_groups);
    if (isecdhe)
        kexch_alg = ecdhe_kexch_groups[idx];
    else
        kexch_alg = ffdhe_kexch_groups[idx];

    if (clientmulti) {
        if (!TEST_true(SSL_set1_groups(serverssl, kexch_groups, 1)))
            return 0;
        if (isecdhe) {
            if (!TEST_true(SSL_set1_groups(clientssl, ecdhe_kexch_groups,
                    numec)))
                return 0;
        } else {
            if (!TEST_true(SSL_set1_groups(clientssl, ffdhe_kexch_groups,
                    numff)))
                return 0;
        }
    } else {
        if (!TEST_true(SSL_set1_groups(clientssl, kexch_groups, 1)))
            return 0;
        if (isecdhe) {
            if (!TEST_true(SSL_set1_groups(serverssl, ecdhe_kexch_groups,
                    numec)))
                return 0;
        } else {
            if (!TEST_true(SSL_set1_groups(serverssl, ffdhe_kexch_groups,
                    numff)))
                return 0;
        }
    }
    return 1;
}

/*-
 * Test the SSL_get_negotiated_group() API across a battery of scenarios.
 * Run through both the ECDHE and FFDHE group lists used in the previous
 * test, for both TLS 1.2 and TLS 1.3, negotiating each group in turn,
 * confirming the expected result; then perform a resumption handshake
 * while offering the same group list, and another resumption handshake
 * offering a different group list.  The returned value should be the
 * negotiated group for the initial handshake; for TLS 1.3 resumption
 * handshakes the returned value will be negotiated on the resumption
 * handshake itself, but for TLS 1.2 resumption handshakes the value will
 * be cached in the session from the original handshake, regardless of what
 * was offered in the resumption ClientHello.
 *
 * Using E for the number of EC groups and F for the number of FF groups:
 * E tests of ECDHE with TLS 1.3, server only has one group
 * F tests of FFDHE with TLS 1.3, server only has one group
 * E tests of ECDHE with TLS 1.2, server only has one group
 * F tests of FFDHE with TLS 1.2, server only has one group
 * E tests of ECDHE with TLS 1.3, client sends only one group
 * F tests of FFDHE with TLS 1.3, client sends only one group
 * E tests of ECDHE with TLS 1.2, client sends only one group
 * F tests of FFDHE with TLS 1.2, client sends only one group
 */
static int test_negotiated_group(int idx)
{
    int clientmulti, istls13, isecdhe, numec, numff, numgroups;
    int expectednid;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *origsess = NULL;
    int testresult = 0;
    int kexch_alg;
    int max_version = TLS1_3_VERSION;

    numec = OSSL_NELEM(ecdhe_kexch_groups);
    numff = OSSL_NELEM(ffdhe_kexch_groups);
    numgroups = numec + numff;
    clientmulti = (idx < 2 * numgroups);
    idx = idx % (2 * numgroups);
    istls13 = (idx < numgroups);
    idx = idx % numgroups;
    isecdhe = (idx < numec);
    if (!isecdhe)
        idx -= numec;
    /* Now 'idx' is an index into ecdhe_kexch_groups or ffdhe_kexch_groups */
    if (isecdhe)
        kexch_alg = ecdhe_kexch_groups[idx];
    else
        kexch_alg = ffdhe_kexch_groups[idx];
    expectednid = kexch_alg;

    if (is_fips && (kexch_alg == NID_X25519 || kexch_alg == NID_X448))
        return TEST_skip("X25519 and X448 might not be available in fips provider.");

    if (!istls13)
        max_version = TLS1_2_VERSION;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION,
            max_version, &sctx, &cctx, cert,
            privkey)))
        goto end;

    /*
     * Force (EC)DHE ciphers for TLS 1.2.
     * Be sure to enable auto tmp DH so that FFDHE can succeed.
     */
    if (!TEST_true(SSL_CTX_set_cipher_list(sctx,
            TLS1_TXT_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ":" TLS1_TXT_DHE_RSA_WITH_AES_128_GCM_SHA256))
        || !TEST_true(SSL_CTX_set_dh_auto(sctx, 1)))
        goto end;
    if (!TEST_true(SSL_CTX_set_cipher_list(cctx,
            TLS1_TXT_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ":" TLS1_TXT_DHE_RSA_WITH_AES_128_GCM_SHA256)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(set_ssl_groups(serverssl, clientssl, clientmulti, isecdhe,
            idx)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * Initial handshake; always the configured one.  With TLS <= 1.2 and FFDHE
     * the client does not infer a negotiated group id.
     */
    if (!TEST_uint_eq(SSL_get_negotiated_group(serverssl), expectednid)
        || ((istls13 || isecdhe)
            && !TEST_uint_eq(SSL_get_negotiated_group(clientssl), expectednid)))
        goto end;

    if (!TEST_ptr((origsess = SSL_get1_session(clientssl))))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* First resumption attempt; use the same config as initial handshake */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, origsess))
        || !TEST_true(set_ssl_groups(serverssl, clientssl, clientmulti,
            isecdhe, idx)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl)))
        goto end;

    /* Still had better agree, since nothing changed... */
    if (!TEST_uint_eq(SSL_get_negotiated_group(serverssl), expectednid)
        || ((istls13 || isecdhe)
            && !TEST_uint_eq(SSL_get_negotiated_group(clientssl), expectednid)))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /*-
     * Second resumption attempt
     * The party that picks one group changes it, which we effectuate by
     * changing 'idx' and updating what we expect.
     */
    if (idx == 0)
        idx = 1;
    else
        idx--;
    if (istls13) {
        if (isecdhe)
            expectednid = ecdhe_kexch_groups[idx];
        else
            expectednid = ffdhe_kexch_groups[idx];
        /* Verify that we are changing what we expect. */
        if (!TEST_int_ne(expectednid, kexch_alg))
            goto end;
    } else {
        expectednid = kexch_alg;
    }
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, origsess))
        || !TEST_true(set_ssl_groups(serverssl, clientssl, clientmulti,
            isecdhe, idx)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl)))
        goto end;

    /* Check that we get what we expected */
    if (!TEST_uint_eq(SSL_get_negotiated_group(serverssl), expectednid)
        || ((istls13 || isecdhe)
            && !TEST_uint_eq(SSL_get_negotiated_group(clientssl), expectednid)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_SESSION_free(origsess);
    return testresult;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) */
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3) && !defined(OPENSSL_NO_EC)
/*
 * Test TLSv1.3 group negotiation on a server running in Suite B mode.
 * In Suite B mode the server's supported groups list is replaced by a fixed
 * list of P-256 and/or P-384, and the group tuples used by the key_share
 * processing must describe that list rather than the configured one
 * (CVE-2026-35190).
 *
 * Test 0: SUITEB_128_LOS, client offers X25519 only: no shared group
 * Test 1: SUITEB_128_LOS, client offers X25519 and P-384: HRR to P-384
 * Test 2: SUITEB_128_LOS, client offers P-256 only: P-256
 * Test 3: SUITEB_128_LOS_ONLY, client offers P-384 and P-256: P-256
 * Test 4: SUITEB_192_LOS, client offers P-256 and P-384: P-384
 * Test 5: SUITEB_192_LOS, client offers X25519 and P-256: no shared group
 *
 * Each of the above is run four times so that both the client and the server
 * preference walks of the key_share processing are covered, with the server
 * group list configured either on the SSL_CTX or on the SSL object:
 *
 * Tests  0 -  5: client preference, groups set on the SSL_CTX
 * Tests  6 - 11: server preference, groups set on the SSL_CTX
 * Tests 12 - 17: client preference, groups set on the SSL
 * Tests 18 - 23: server preference, groups set on the SSL
 */
static int test_suiteb_tls13_groups(int idx)
{
    const struct {
        unsigned long cert_flags;
        const char *certfile;
        const char *keyfile;
        const char *clientgroups;
        int expectednid;
    } tests[] = {
        { SSL_CERT_FLAG_SUITEB_128_LOS, "p256-server-cert.pem",
            "p256-server-key.pem", "X25519", NID_undef },
        { SSL_CERT_FLAG_SUITEB_128_LOS, "p256-server-cert.pem",
            "p256-server-key.pem", "X25519:P-384", NID_secp384r1 },
        { SSL_CERT_FLAG_SUITEB_128_LOS, "p256-server-cert.pem",
            "p256-server-key.pem", "P-256", NID_X9_62_prime256v1 },
        { SSL_CERT_FLAG_SUITEB_128_LOS_ONLY, "p256-server-cert.pem",
            "p256-server-key.pem", "P-384:P-256", NID_X9_62_prime256v1 },
        { SSL_CERT_FLAG_SUITEB_192_LOS, "p384-server-cert.pem",
            "p384-server-key.pem", "P-256:P-384", NID_secp384r1 },
        { SSL_CERT_FLAG_SUITEB_192_LOS, "p384-server-cert.pem",
            "p384-server-key.pem", "X25519:P-256", NID_undef },
    };
    /*
     * Make the configured server group list disagree as much as possible
     * with the Suite B list: several tuples with several groups each. The
     * '?' prefix lets groups unavailable in the current provider (e.g.
     * X25519 in FIPS) drop out; the exact resulting shape does not matter
     * as long as it differs from the Suite B list.
     */
    const char *groups = "?X25519 / P-256:P-384 / ?X448:P-521 / ?ffdhe2048";
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *s = NULL, *c = NULL;
    char *scert = NULL, *skey = NULL;
    int server_pref = (idx / OSSL_NELEM(tests)) & 1;
    int groups_on_ssl = (idx / OSSL_NELEM(tests)) >> 1;
    int test = 0;

    idx %= OSSL_NELEM(tests);

#ifdef OPENSSL_NO_ECX
    if (strncmp(tests[idx].clientgroups, "X25519", 6) == 0)
        return TEST_skip("X25519 is not supported in this build.");
#endif
    if (is_fips && strncmp(tests[idx].clientgroups, "X25519", 6) == 0)
        return TEST_skip("X25519 might not be available in fips provider.");

    if (!TEST_ptr(scert = test_mk_file_path(certsdir, tests[idx].certfile))
        || !TEST_ptr(skey = test_mk_file_path(certsdir, tests[idx].keyfile)))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION,
            TLS1_3_VERSION, &sctx, &cctx, scert, skey)))
        goto end;

    if (!groups_on_ssl && !TEST_true(SSL_CTX_set1_groups_list(sctx, groups)))
        goto end;
    if (!TEST_true(SSL_CTX_set1_groups_list(cctx, tests[idx].clientgroups)))
        goto end;

    SSL_CTX_set_cert_flags(sctx, tests[idx].cert_flags);
    if (server_pref)
        SSL_CTX_set_options(sctx, SSL_OP_SERVER_PREFERENCE);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &s, &c, NULL, NULL)))
        goto end;

    if (groups_on_ssl && !TEST_true(SSL_set1_groups_list(s, groups)))
        goto end;

    if (tests[idx].expectednid == NID_undef) {
        /*
         * The server must reject the ClientHello because there is no shared
         * group and not for any other reason. Asking for SSL_ERROR_SSL makes
         * create_ssl_connection() stop at the server's failure and leave its
         * error on the queue.
         */
        if (!TEST_false(create_ssl_connection(s, c, SSL_ERROR_SSL))
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
                SSL_R_NO_SUITABLE_KEY_SHARE))
            goto end;
    } else {
        if (!TEST_true(create_ssl_connection(s, c, SSL_ERROR_NONE))
            || !TEST_int_eq(SSL_get_negotiated_group(s), tests[idx].expectednid)
            || !TEST_int_eq(SSL_get_negotiated_group(c), tests[idx].expectednid))
            goto end;
    }

    test = 1;
end:
    SSL_free(s);
    SSL_free(c);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(scert);
    OPENSSL_free(skey);
    return test;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) && !defined(OPENSSL_NO_EC) */

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
/*
 * Test (D)TLSv1.3 Cipher Suite
 * Test 0 = Set TLS1.3 cipher on context
 * Test 1 = Set TLS1.3 cipher on SSL
 * Test 2 = Set TLS1.3 and TLS1.2 cipher on context
 * Test 3 = Set TLS1.3 and TLS1.2 cipher on SSL
 * Test 4 = Set DTLS1.3 cipher on context
 * Test 5 = Set DTLS1.3 cipher on SSL
 * Test 6 = Set DTLS1.3 and DTLS1.2 cipher on context
 * Test 7 = Set DTLS1.3 and DTLS1.2 cipher on SSL
 */
static int test_tls13_ciphersuite(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    static const struct {
        const char *ciphername;
        int fipscapable;
        int low_security;
    } t13_ciphers[] = {
        { TLS1_3_RFC_AES_128_GCM_SHA256, 1, 0 },
        { TLS1_3_RFC_AES_256_GCM_SHA384, 1, 0 },
        { TLS1_3_RFC_AES_128_CCM_SHA256, 1, 0 },
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
        { TLS1_3_RFC_CHACHA20_POLY1305_SHA256, 0, 0 },
        { TLS1_3_RFC_AES_256_GCM_SHA384
            ":" TLS1_3_RFC_CHACHA20_POLY1305_SHA256,
            0, 0 },
#endif
        /* CCM8 ciphers are considered low security due to their short tag */
        { TLS1_3_RFC_AES_128_CCM_8_SHA256
            ":" TLS1_3_RFC_AES_128_CCM_SHA256,
            1, 1 },
#if !defined(OPENSSL_NO_INTEGRITY_ONLY_CIPHERS)
        /* Integrity-only cipher do not provide any confidentiality */
        { TLS1_3_RFC_SHA256_SHA256, 0, 1 },
        { TLS1_3_RFC_SHA384_SHA384, 0, 1 }
#endif
    };
    const char *t13_cipher = NULL;
    const char *t12_cipher = NULL;
    const char *negotiated_scipher;
    const char *negotiated_ccipher;
    int set_at_ctx = 0;
    int set_at_ssl = 0;
    int testresult = 0;
    int max_ver;
    size_t i;
    const SSL_METHOD *smeth, *cmeth;
    int vermin;
    int version1_3, version1_2;
    int testdtls = idx >= 4;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
        version1_2 = DTLS1_2_VERSION;
        version1_3 = DTLS1_3_VERSION;
        idx -= 4;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is not usable");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
        version1_2 = TLS1_2_VERSION;
        version1_3 = TLS1_3_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is not usable");
        goto end;
#endif
    }

    switch (idx) {
    case 0:
        set_at_ctx = 1;
        break;
    case 1:
        set_at_ssl = 1;
        break;
    case 2:
        set_at_ctx = 1;
        t12_cipher = TLS1_TXT_RSA_WITH_AES_128_SHA256;
        break;
    case 3:
        set_at_ssl = 1;
        t12_cipher = TLS1_TXT_RSA_WITH_AES_128_SHA256;
        break;
    }

    for (max_ver = version1_2; max_ver <= version1_3; testdtls ? max_ver-- : max_ver++) {
#ifdef OPENSSL_NO_TLS1_2
        if (max_ver == TLS1_2_VERSION)
            continue;
#endif
#ifdef OPENSSL_NO_USABLE_TLS1_3
        if (max_ver == TLS1_3_VERSION)
            continue;
#endif
#ifdef OPENSSL_NO_DTLS1_2
        if (max_ver == DTLS1_2_VERSION)
            continue;
#endif
#ifdef OPENSSL_NO_USABLE_DTLS1_3
        if (max_ver == DTLS1_3_VERSION)
            continue;
#endif
        for (i = 0; i < OSSL_NELEM(t13_ciphers); i++) {
            if (is_fips && !t13_ciphers[i].fipscapable)
                continue;
            t13_cipher = t13_ciphers[i].ciphername;
            if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, max_ver,
                    &sctx, &cctx, cert, privkey)))
                goto end;

            if (t13_ciphers[i].low_security) {
                SSL_CTX_set_security_level(sctx, 0);
                SSL_CTX_set_security_level(cctx, 0);
            }

            if (set_at_ctx) {
                if (!TEST_true(SSL_CTX_set_ciphersuites(sctx, t13_cipher))
                    || !TEST_true(SSL_CTX_set_ciphersuites(cctx, t13_cipher)))
                    goto end;
                if (t12_cipher != NULL) {
                    if (!TEST_true(SSL_CTX_set_cipher_list(sctx, t12_cipher))
                        || !TEST_true(SSL_CTX_set_cipher_list(cctx,
                            t12_cipher)))
                        goto end;
                }
            }

            if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
                    &clientssl, NULL, NULL)))
                goto end;

            if (set_at_ssl) {
                if (!TEST_true(SSL_set_ciphersuites(serverssl, t13_cipher))
                    || !TEST_true(SSL_set_ciphersuites(clientssl, t13_cipher)))
                    goto end;
                if (t12_cipher != NULL) {
                    if (!TEST_true(SSL_set_cipher_list(serverssl, t12_cipher))
                        || !TEST_true(SSL_set_cipher_list(clientssl,
                            t12_cipher)))
                        goto end;
                }
            }

            if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                    SSL_ERROR_NONE)))
                goto end;

            negotiated_scipher = SSL_CIPHER_get_name(SSL_get_current_cipher(
                serverssl));
            negotiated_ccipher = SSL_CIPHER_get_name(SSL_get_current_cipher(
                clientssl));
            if (!TEST_str_eq(negotiated_scipher, negotiated_ccipher))
                goto end;

            /*
             * TEST_strn_eq is used below because t13_cipher can contain
             * multiple ciphersuites
             */
            if (max_ver == version1_3) {
                const char *expected = t13_cipher;

                /*
                 * TLS_AES_128_CCM_8_SHA256 is not offered under DTLS (RFC
                 * 9147 forbids it without additional forgery safeguards we
                 * do not implement). When an entry lists it first for a
                 * DTLS1.3 run, the next cipher in the list is what actually
                 * gets negotiated instead.
                 */
                if (testdtls
                    && strncmp(t13_cipher, TLS1_3_RFC_AES_128_CCM_8_SHA256,
                           strlen(TLS1_3_RFC_AES_128_CCM_8_SHA256))
                        == 0)
                    expected = TLS1_3_RFC_AES_128_CCM_SHA256;

                if (!TEST_strn_eq(expected, negotiated_scipher,
                        strlen(negotiated_scipher)))
                    goto end;
            }

#ifndef OPENSSL_NO_TLS1_2
            /* Below validation is not done when t12_cipher is NULL */
            if (max_ver == TLS1_2_VERSION && t12_cipher != NULL
                && !TEST_str_eq(t12_cipher, negotiated_scipher))
                goto end;
#endif
#ifndef OPENSSL_NO_DTLS1_2
            /* Below validation is not done when t12_cipher is NULL */
            if (max_ver == DTLS1_2_VERSION && t12_cipher != NULL
                && !TEST_str_eq(t12_cipher, negotiated_scipher))
                goto end;
#endif

            SSL_free(serverssl);
            serverssl = NULL;
            SSL_free(clientssl);
            clientssl = NULL;
            SSL_CTX_free(sctx);
            sctx = NULL;
            SSL_CTX_free(cctx);
            cctx = NULL;
        }
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test TLSv1.3 PSKs
 * Test 0 = Test new style callbacks
 * Test 1 = Test both new and old style callbacks
 * Test 2 = Test old style callbacks
 * Test 3 = Test old style callbacks with no certificate
 *
 * Test >3: Test are repeated for DTLS.
 */
static int test_tls13_psk(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    const SSL_CIPHER *cipher = NULL;
    const unsigned char key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
    };
    int testresult = 0;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 4;
    int clientpskver = TLS1_3_VERSION;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
        clientpskver = DTLS1_3_VERSION;
        idx -= 4;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, idx == 3 ? NULL : cert,
            idx == 3 ? NULL : privkey)))
        goto end;

    if (idx != 3) {
        /*
         * We use a ciphersuite with SHA256 to ease testing old style PSK
         * callbacks which will always default to SHA256. This should not be
         * necessary if we have no cert/priv key. In that case the server should
         * prefer SHA256 automatically.
         */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_128_GCM_SHA256")))
            goto end;
    } else {
        /*
         * As noted above the server should prefer SHA256 automatically. However
         * we are careful not to offer TLS_CHACHA20_POLY1305_SHA256 so this same
         * code works even if we are testing with only the FIPS provider loaded.
         */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_256_GCM_SHA384:"
                "TLS_AES_128_GCM_SHA256")))
            goto end;
    }

    /*
     * Test 0: New style callbacks only
     * Test 1: New and old style callbacks (only the new ones should be used)
     * Test 2: Old style callbacks only
     */
    if (idx == 0 || idx == 1) {
        SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
        SSL_CTX_set_psk_find_session_callback(sctx, find_session_cb);
    }
#ifndef OPENSSL_NO_PSK
    if (idx >= 1) {
        SSL_CTX_set_psk_client_callback(cctx, psk_client_cb);
        SSL_CTX_set_psk_server_callback(sctx, psk_server_cb);
    }
#endif
    srvid = pskid;
    use_session_cb_cnt = 0;
    find_session_cb_cnt = 0;
    psk_client_cb_cnt = 0;
    psk_server_cb_cnt = 0;

    if (idx != 3) {
        /*
         * Check we can create a connection if callback decides not to send a
         * PSK
         */
        if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                NULL, NULL))
            || !TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE))
            || !TEST_false(SSL_session_reused(clientssl))
            || !TEST_false(SSL_session_reused(serverssl)))
            goto end;

        if (idx == 0 || idx == 1) {
            if (!TEST_true(use_session_cb_cnt == 1)
                || !TEST_true(find_session_cb_cnt == 0)
                /*
                 * If no old style callback then below should be 0
                 * otherwise 1
                 */
                || !TEST_true(psk_client_cb_cnt == idx)
                || !TEST_true(psk_server_cb_cnt == 0))
                goto end;
        } else {
            if (!TEST_true(use_session_cb_cnt == 0)
                || !TEST_true(find_session_cb_cnt == 0)
                || !TEST_true(psk_client_cb_cnt == 1)
                || !TEST_true(psk_server_cb_cnt == 0))
                goto end;
        }

        shutdown_ssl_connection(serverssl, clientssl);
        serverssl = clientssl = NULL;
        use_session_cb_cnt = psk_client_cb_cnt = 0;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /* Create the PSK */
    cipher = SSL_CIPHER_find(clientssl, TLS13_AES_128_GCM_SHA256_BYTES);
    clientpsk = SSL_SESSION_new();
    if (!TEST_ptr(clientpsk)
        || !TEST_ptr(cipher)
        || !TEST_true(SSL_SESSION_set1_master_key(clientpsk, key,
            sizeof(key)))
        || !TEST_true(SSL_SESSION_set_cipher(clientpsk, cipher))
        || !TEST_true(SSL_SESSION_set_protocol_version(clientpsk,
            clientpskver))
        || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    /* Check we can create a connection and the PSK is used */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl)))
        goto end;

    if (idx == 0 || idx == 1) {
        if (!TEST_true(use_session_cb_cnt == 1)
            || !TEST_true(find_session_cb_cnt == 1)
            || !TEST_true(psk_client_cb_cnt == 0)
            || !TEST_true(psk_server_cb_cnt == 0))
            goto end;
    } else {
        if (!TEST_true(use_session_cb_cnt == 0)
            || !TEST_true(find_session_cb_cnt == 0)
            || !TEST_true(psk_client_cb_cnt == 1)
            || !TEST_true(psk_server_cb_cnt == 1))
            goto end;
    }

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    use_session_cb_cnt = find_session_cb_cnt = 0;
    psk_client_cb_cnt = psk_server_cb_cnt = 0;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /* Force an HRR */
#if defined(OPENSSL_NO_EC)
    if (!TEST_true(SSL_set1_groups_list(serverssl, "ffdhe3072")))
        goto end;
#else
    if (!TEST_true(SSL_set1_groups_list(serverssl, "P-384")))
        goto end;
#endif

    /*
     * Check we can create a connection, the PSK is used and the callbacks are
     * called twice.
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl)))
        goto end;

    if (idx == 0 || idx == 1) {
        if (!TEST_true(use_session_cb_cnt == 2)
            || !TEST_true(find_session_cb_cnt == 2)
            || !TEST_true(psk_client_cb_cnt == 0)
            || !TEST_true(psk_server_cb_cnt == 0))
            goto end;
    } else {
        if (!TEST_true(use_session_cb_cnt == 0)
            || !TEST_true(find_session_cb_cnt == 0)
            || !TEST_true(psk_client_cb_cnt == 2)
            || !TEST_true(psk_server_cb_cnt == 2))
            goto end;
    }

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    use_session_cb_cnt = find_session_cb_cnt = 0;
    psk_client_cb_cnt = psk_server_cb_cnt = 0;

    if (idx != 3) {
        /*
         * Check that if the server rejects the PSK we can still connect, but with
         * a full handshake
         */
        srvid = "Dummy Identity";
        if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                NULL, NULL))
            || !TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE))
            || !TEST_false(SSL_session_reused(clientssl))
            || !TEST_false(SSL_session_reused(serverssl)))
            goto end;

        if (idx == 0 || idx == 1) {
            if (!TEST_true(use_session_cb_cnt == 1)
                || !TEST_true(find_session_cb_cnt == 1)
                || !TEST_true(psk_client_cb_cnt == 0)
                /*
                 * If no old style callback then below should be 0
                 * otherwise 1
                 */
                || !TEST_true(psk_server_cb_cnt == idx))
                goto end;
        } else {
            if (!TEST_true(use_session_cb_cnt == 0)
                || !TEST_true(find_session_cb_cnt == 0)
                || !TEST_true(psk_client_cb_cnt == 1)
                || !TEST_true(psk_server_cb_cnt == 1))
                goto end;
        }

        shutdown_ssl_connection(serverssl, clientssl);
        serverssl = clientssl = NULL;
    }
    testresult = 1;

end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test (D)TLS1.3 connection establishment succeeds with various configurations
 * of the options `SSL_OP_ALLOW_NO_DHE_KEX` and `SSL_OP_PREFER_NO_DHE_KEX`.
 * The verification of whether the right KEX mode is chosen is not covered by
 * this test but by `test_tls13kexmodes`.
 *
 * Tests (idx & 1): Server has `SSL_OP_ALLOW_NO_DHE_KEX` set.
 * Tests (idx & 2): Server has `SSL_OP_PREFER_NO_DHE_KEX` set.
 * Tests (idx & 4): Client has `SSL_OP_ALLOW_NO_DHE_KEX` set.
 * Tests (idx < 8): Tests are run with TLS.
 * Tests (idx >= 8): Tests are run with DTLS.
 */
static int test_tls13_no_dhe_kex(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    const SSL_METHOD *smeth, *cmeth;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    int vermin;
    size_t j;
    SSL_SESSION *saved_session;
    int testdtls = idx >= 8;
    int server_allow_no_dhe, server_prefer_no_dhe, client_allow_no_dhe;
    uint64_t server_options, client_options;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_3_VERSION;
        idx -= 8;

#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_3_VERSION;

#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    }

    server_allow_no_dhe = (idx & 1) != 0;
    server_prefer_no_dhe = (idx & 2) != 0;
    client_allow_no_dhe = (idx & 4) != 0;

    server_options = 0
        | (server_allow_no_dhe ? SSL_OP_ALLOW_NO_DHE_KEX : 0)
        | (server_prefer_no_dhe ? SSL_OP_PREFER_NO_DHE_KEX : 0);

    client_options = 0
        | (client_allow_no_dhe ? SSL_OP_ALLOW_NO_DHE_KEX : 0);

    new_called = 0;
    do_cache = 1;

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);

    SSL_CTX_set_options(sctx, server_options);
    SSL_CTX_set_options(cctx, client_options);

    SSL_CTX_sess_set_new_cb(cctx, new_cachesession_cb);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        /* Check we got the number of tickets we were expecting */
        || !TEST_int_eq(2, new_called))
        goto end;

    /* We'll reuse the last ticket. */
    saved_session = sesscache[new_called - 1];

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(cctx);
    clientssl = serverssl = NULL;
    cctx = NULL;

    /*
     * Now we resume with the last ticket we created.
     */

    /* The server context already exists, so we only create the client. */
    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, 0,
            NULL, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_options(cctx, client_options);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, saved_session)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /*
     * Make sure, the session was resumed.
     */
    if (!TEST_true(SSL_session_reused(clientssl)))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    for (j = 0; j < OSSL_NELEM(sesscache); j++) {
        SSL_SESSION_free(sesscache[j]);
        sesscache[j] = NULL;
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3) */
#ifndef OSSL_NO_USABLE_TLS1_3

#if !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * A server with SSL_VERIFY_PEER set but no session ID context configured
 * must still accept a TLS 1.3 external PSK connection: the session was
 * just resolved via the application's own callback for this identity, not
 * read back out of a shared cache, so the sid_ctx check that guards
 * against cross-context cache reuse does not apply to it.
 */
static int test_tls13_psk_verify_peer_no_sid_ctx(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0, &sctx, &cctx, NULL, NULL))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256")))
        goto end;

    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);

    SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
    SSL_CTX_set_psk_find_session_callback(sctx, find_session_cb);
    srvid = pskid;
    use_session_cb_cnt = 0;
    find_session_cb_cnt = 0;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A server with SSL_VERIFY_PEER set but no session ID context configured
 * must not issue a session ticket after a full (non-PSK) handshake: any
 * such ticket would be a poison pill, since resuming it would hit exactly
 * the sid_ctx check that a fresh external PSK is exempted from above.
 */
static int test_tls13_psk_verify_peer_no_ticket(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0, &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    sess = SSL_get1_session(clientssl);
    if (!TEST_ptr(sess) || !TEST_false(SSL_SESSION_has_ticket(sess)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Set up a client and a server sharing an external PSK, where the client
 * verifies the server certificate. With |dtls|, use DTLS rather than TLS.
 */
static int setup_cert_with_extern_psk_test(SSL_CTX **sctx, SSL_CTX **cctx,
    const char *rootcert, int dtls)
{
    if (!TEST_true(create_ssl_ctx_pair(libctx,
            dtls ? DTLS_server_method() : TLS_server_method(),
            dtls ? DTLS_client_method() : TLS_client_method(),
            dtls ? DTLS1_VERSION : TLS1_VERSION, 0, sctx, cctx, cert,
            privkey))
        || !TEST_true(SSL_CTX_set_ciphersuites(*cctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_load_verify_locations(*cctx, rootcert, NULL)))
        return 0;

    SSL_CTX_set_verify(*cctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_psk_use_session_callback(*cctx, use_session_cb);
    SSL_CTX_set_psk_find_session_callback(*sctx, find_session_cb);
    srvid = pskid;
    use_session_cb_cnt = 0;
    find_session_cb_cnt = 0;

    return 1;
}

/* Use the PSK alone with a client that doesn't offer the RFC 9973 extension */
static int cert_with_extern_psk_client_hello_cb(SSL *s, int *al, void *arg)
{
    const unsigned char *ext;
    size_t extlen;

    if (!SSL_client_hello_get0_ext(s, TLSEXT_TYPE_cert_with_extern_psk, &ext,
            &extlen))
        SSL_clear_options(s, SSL_OP_CERT_WITH_EXTERN_PSK);

    return SSL_CLIENT_HELLO_SUCCESS;
}

/* Shorten the key of the PSK |psk| to |len| bytes */
static int shorten_psk(SSL_SESSION *psk, size_t len)
{
    unsigned char key[SHA384_DIGEST_LENGTH];
    size_t keylen = SSL_SESSION_get_master_key(psk, key, sizeof(key));

    return TEST_size_t_ge(keylen, len)
        && TEST_true(SSL_SESSION_set1_master_key(psk, key, len));
}

/*
 * Test the RFC 9973 "tls_cert_with_extern_psk" extension, which combines an
 * external PSK with certificate-based authentication.
 * Test 0: Both peers enable it
 * Test 1: Both peers enable it and the server authenticates the client too
 * Test 2: Both peers enable it and there is a HelloRetryRequest
 * Test 3: Both peers enable it and the server prefers psk_ke, which can't be
 *         used with the extension
 * Test 4: Only the server enables it, so it refuses to use the PSK alone and a
 *         full handshake takes place
 * Test 5: Only the client enables it, so the client must refuse a server
 *         that wants to use the PSK alone
 * Test 6: Both peers enable it, but the server doesn't know the PSK, so a
 *         full handshake takes place
 * Test 7: Both peers enable it and the client prefers a ciphersuite that
 *         doesn't match the PSK's hash, so the server picks another one
 * Test 8: As test 7, and there is a HelloRetryRequest
 * Test 9: As test 7, but with the server's preference
 * Test 10: Both peers enable it, but no ciphersuite matches the PSK's hash, so
 *          a full handshake takes place
 * Test 11: As test 4, but the server requires a client certificate, which the
 *          PSK can't replace, so the handshake fails
 * Test 12: Both peers enable it, but the PSK is shorter than 128 bits, so the
 *          client doesn't offer it and a full handshake takes place
 * Test 13: As test 12, but only the server's PSK is too short, so the server
 *          ignores it
 * Test 14: Both peers enable it with DTLS
 * Test 15: Both peers enable it, but the server doesn't know the PSK and its
 *          HelloRetryRequest selects a ciphersuite of another hash, so the
 *          client can't repeat the extension with the PSK and must abort
 * Test 16: As test 4, but the server clears the option for a client without
 *          the extension, so the PSK alone authenticates
 * A full handshake issues as many tickets as configured, also when the server
 * ignores the external PSK as in tests 4 and 13.
 */
static int test_cert_with_extern_psk(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    char *rootcert = NULL;
    int othercipher = idx >= 7 && idx <= 9, dtls = idx == 14;
    int negotiated = idx <= 3 || othercipher || dtls;
    int usepsk = negotiated || idx == 16;
    int testresult = 0;

#ifdef OPENSSL_NO_EC
    if (idx == 2 || idx == 8 || idx == 15)
        return TEST_skip("EC is disabled");
#endif
#ifdef OSSL_NO_USABLE_DTLS1_3
    if (dtls)
        return TEST_skip("DTLSv1.3 is not usable");
#endif

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert,
            dtls)))
        goto end;

    if (idx != 4 && idx != 11 && idx != 16)
        SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    if (idx != 5)
        SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);

    /* Count the tickets the client receives */
    SSL_CTX_set_session_cache_mode(cctx,
        SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(cctx, new_session_cb);
    new_called = 0;

    switch (idx) {
    case 1:
        /* The server certificate will do as client certificate */
        if (!TEST_true(SSL_CTX_load_verify_locations(sctx, rootcert, NULL))
            || !TEST_true(SSL_CTX_set_purpose(sctx, X509_PURPOSE_ANY))
            || !TEST_int_eq(SSL_CTX_use_certificate_file(cctx, cert,
                                SSL_FILETYPE_PEM),
                1)
            || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(cctx, privkey,
                                SSL_FILETYPE_PEM),
                1))
            goto end;
        /* fall through */
    case 11:
        SSL_CTX_set_verify(sctx,
            SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        break;
    case 2:
        /* The server doesn't accept the client's key_share */
        if (!TEST_true(SSL_CTX_set1_groups_list(cctx, "P-384:P-256"))
            || !TEST_true(SSL_CTX_set1_groups_list(sctx, "P-256")))
            goto end;
        break;
    case 3:
        SSL_CTX_set_options(cctx, SSL_OP_ALLOW_NO_DHE_KEX);
        SSL_CTX_set_options(sctx,
            SSL_OP_ALLOW_NO_DHE_KEX | SSL_OP_PREFER_NO_DHE_KEX);
        break;
    case 6:
        srvid = "Unknown identity";
        break;
    case 7:
    case 8:
        /* The PSK uses SHA-256 */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256")))
            goto end;
        if (idx == 8
            && (!TEST_true(SSL_CTX_set1_groups_list(cctx, "P-384:P-256"))
                || !TEST_true(SSL_CTX_set1_groups_list(sctx, "P-256"))))
            goto end;
        break;
    case 9:
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"))
            || !TEST_true(SSL_CTX_set_ciphersuites(sctx,
                "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256")))
            goto end;
        SSL_CTX_set_options(sctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
        break;
    case 10:
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_256_GCM_SHA384")))
            goto end;
        break;
    case 15:
        /* The PSK uses SHA-256 */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"))
            || !TEST_true(SSL_CTX_set_ciphersuites(sctx,
                "TLS_AES_256_GCM_SHA384"))
            || !TEST_true(SSL_CTX_set1_groups_list(cctx, "P-256:P-384"))
            || !TEST_true(SSL_CTX_set1_groups_list(sctx, "P-384")))
            goto end;
        srvid = "Unknown identity";
        break;
    case 16:
        SSL_CTX_set_client_hello_cb(sctx, cert_with_extern_psk_client_hello_cb,
            NULL);
        break;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk)
        || (dtls
            && !TEST_true(SSL_SESSION_set_protocol_version(clientpsk,
                DTLS1_3_VERSION))))
        goto end;
    if (idx == 13) {
        /* The same key, so only the length check prevents a binder failure */
        if (!TEST_ptr(serverpsk = SSL_SESSION_dup(clientpsk))
            || !shorten_psk(serverpsk, SSL_CERT_WITH_EXTERN_PSK_MIN_LEN - 1))
            goto end;
    } else {
        if (!TEST_true(SSL_SESSION_up_ref(clientpsk)))
            goto end;
        serverpsk = clientpsk;
    }
    if (idx == 12
        && !shorten_psk(clientpsk, SSL_CERT_WITH_EXTERN_PSK_MIN_LEN - 1))
        goto end;

    if (idx == 5 || idx == 15) {
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_SSL))
            || !TEST_int_eq(ERR_GET_REASON(ERR_get_error()),
                idx == 5 ? SSL_R_MISSING_CERT_WITH_EXTERN_PSK_EXTENSION
                         : SSL_R_BAD_PSK))
            goto end;
        testresult = 1;
        goto end;
    }

    if (idx == 11) {
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_SSL))
            || !TEST_int_eq(ERR_GET_REASON(ERR_get_error()),
                SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE)
            || !TEST_int_eq(find_session_cb_cnt, 1)
            || !TEST_false(SSL_session_reused(serverssl)))
            goto end;
        testresult = 1;
        goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_cert_with_extern_psk_negotiated(clientssl),
            negotiated)
        || !TEST_int_eq(SSL_cert_with_extern_psk_negotiated(serverssl),
            negotiated)
        || !TEST_int_eq(SSL_session_reused(clientssl), usepsk)
        || !TEST_int_eq(SSL_session_reused(serverssl), usepsk))
        goto end;

    /* The client only offers a PSK that is long enough and matches a hash */
    if (!TEST_int_eq(find_session_cb_cnt > 0, idx != 10 && idx != 12))
        goto end;

    /* Unless the PSK alone is used the server authenticates with its cert */
    if (idx == 16) {
        if (!TEST_ptr_null(SSL_get0_peer_certificate(clientssl)))
            goto end;
    } else if (!TEST_ptr(SSL_get0_peer_certificate(clientssl))
        || !TEST_long_eq(SSL_get_verify_result(clientssl), X509_V_OK)) {
        goto end;
    }

    if (idx == 1
        && !TEST_ptr(SSL_get0_peer_certificate(serverssl)))
        goto end;

    /*
     * As after a full handshake, the server reports success, whether or not it
     * verified a client certificate
     */
    if (negotiated
        && !TEST_long_eq(SSL_get_verify_result(serverssl), X509_V_OK))
        goto end;

    /* The key exchange must have used (EC)DHE */
    if (negotiated
        && !TEST_int_ne(SSL_get_negotiated_group(serverssl), NID_undef))
        goto end;

#ifndef OPENSSL_NO_EC
    if ((idx == 2 || idx == 8)
        && !TEST_int_eq(SSL_get_negotiated_group(serverssl),
            NID_X9_62_prime256v1))
        goto end;
#endif

    /* The ciphersuite matching the PSK's hash was chosen */
    if (othercipher
        && (!TEST_str_eq(SSL_get_cipher_name(clientssl),
                "TLS_AES_128_GCM_SHA256")
            || !TEST_str_eq(SSL_get_cipher_name(serverssl),
                "TLS_AES_128_GCM_SHA256")))
        goto end;

    /* A full handshake issues the default number of tickets */
    if (!usepsk && !TEST_int_eq(new_called, 2))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * A session established with "tls_cert_with_extern_psk" can be resumed as
 * usual. While resuming, the client must not offer its external PSK as well,
 * as without the extension the server could use it as the sole means of
 * authentication.
 */
static int test_cert_with_extern_psk_resume(void)
{
    SSL_CTX *sctx = NULL, *sctx2 = NULL, *cctx = NULL, *cctx2 = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    char *rootcert = NULL;
    int testresult = 0;

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert, 0))
        /* A second server that has the PSK, but can't decrypt our ticket */
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0, &sctx2, &cctx2, cert,
            privkey)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx2, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_psk_find_session_callback(sctx2, find_session_cb);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_ptr(sess = SSL_get1_session(clientssl))
        || !TEST_true(SSL_SESSION_is_resumable(sess)))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /* Resumption works as usual */
    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(serverssl))
        || !TEST_ptr(SSL_get0_peer_certificate(clientssl)))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /*
     * The second server can't resume. Had we offered the external PSK, it
     * would have accepted it.
     */
    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx2, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_false(SSL_session_reused(clientssl))
        || !TEST_false(SSL_session_reused(serverssl))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_ptr(SSL_get0_peer_certificate(clientssl))
        || !TEST_long_eq(SSL_get_verify_result(clientssl), X509_V_OK))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(sctx2);
    SSL_CTX_free(cctx);
    SSL_CTX_free(cctx2);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * A session from a full handshake, in which the server didn't use the external
 * PSK, lacks the PSK's protection. Rather than resume it, the client offers the
 * PSK again. It resumes the session from that RFC 9973 handshake though, also
 * after serialising it, as resuming that keeps the protection.
 */
static int test_cert_with_extern_psk_fallback_resume(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL, *sess2 = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    char *rootcert = NULL;
    int derlen, testresult = 0;

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert,
            0)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);

    /* The server doesn't know the PSK yet, so a full handshake takes place */
    srvid = "Unknown identity";
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_ptr(sess = SSL_get1_session(clientssl))
        || !TEST_true(SSL_SESSION_is_resumable(sess))
        || !TEST_false(sess->flags & SSL_SESS_FLAG_CERT_WITH_EXTERN_PSK))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /* Now it does, and the client offers the PSK rather than resume */
    srvid = pskid;
    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl)))
        goto end;
    SSL_SESSION_free(sess);
    if (!TEST_ptr(sess = SSL_get1_session(clientssl))
        || !TEST_true(SSL_SESSION_is_resumable(sess))
        || !TEST_true(sess->flags & SSL_SESS_FLAG_CERT_WITH_EXTERN_PSK))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /* The serialised session keeps its mark, and the client resumes it */
    if (!TEST_int_gt(derlen = i2d_SSL_SESSION(sess, &der), 0))
        goto end;
    p = der;
    if (!TEST_ptr(sess2 = d2i_SSL_SESSION_ex(NULL, &p, derlen, libctx, NULL))
        || !TEST_true(sess2->flags & SSL_SESS_FLAG_CERT_WITH_EXTERN_PSK))
        goto end;
    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess2))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(clientssl)))
        goto end;

    testresult = 1;
end:
    OPENSSL_free(der);
    SSL_SESSION_free(sess);
    SSL_SESSION_free(sess2);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * A client that resumes in its first ClientHello doesn't offer its external
 * PSK, and mustn't offer it in its second ClientHello either, where it can't
 * add "tls_cert_with_extern_psk" anymore. Here the HelloRetryRequest selects a
 * ciphersuite that doesn't match the ticket, but matches the external PSK.
 */
static int test_cert_with_extern_psk_hrr_resume(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    char *rootcert = NULL;
    int testresult = 0;

#ifdef OPENSSL_NO_EC
    return TEST_skip("EC is disabled");
#endif

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert, 0)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);

    /*
     * An RFC 9973 handshake for a SHA-256 ticket, which the client resumes
     * rather than offer the external PSK again
     */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_ptr(sess = SSL_get1_session(clientssl))
        || !TEST_true(SSL_SESSION_is_resumable(sess)))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;

    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_ciphersuites(clientssl,
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"))
        || !TEST_true(SSL_set1_groups_list(clientssl, "P-256:P-384"))
        || !TEST_true(SSL_set_ciphersuites(serverssl, "TLS_AES_256_GCM_SHA384"))
        || !TEST_true(SSL_set1_groups_list(serverssl, "P-384"))
        || !TEST_true(SSL_set_session(clientssl, sess)))
        goto end;
    /* A server that would accept the external PSK on its own */
    SSL_clear_options(serverssl, SSL_OP_CERT_WITH_EXTERN_PSK);

    clientpsk = create_a_psk(clientssl, SHA384_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    /* A full handshake rather than one with the PSK alone */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_false(SSL_session_reused(clientssl))
        || !TEST_false(SSL_session_reused(serverssl))
        || !TEST_ptr(SSL_get0_peer_certificate(clientssl)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * The client's RFC 9973 session records the key exchange group like that of a
 * full handshake, so both peers report it when resuming with psk_ke.
 */
static int test_cert_with_extern_psk_kex_group(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    char *rootcert = NULL;
    int group, testresult = 0;

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert, 0)))
        goto end;

    SSL_CTX_set_options(cctx,
        SSL_OP_CERT_WITH_EXTERN_PSK | SSL_OP_ALLOW_NO_DHE_KEX);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_int_ne(group = SSL_get_negotiated_group(clientssl), NID_undef)
        || !TEST_ptr(sess = SSL_get1_session(clientssl)))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    SSL_CTX_set_options(sctx, SSL_OP_ALLOW_NO_DHE_KEX | SSL_OP_PREFER_NO_DHE_KEX);
    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_int_eq(SSL_get_negotiated_group(serverssl), group)
        || !TEST_int_eq(SSL_get_negotiated_group(clientssl), group))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * An RFC 9973 handshake starts a new session, as a full handshake does, so its
 * tickets are associated with the values negotiated in that connection (RFC
 * 9846, 4.3.10), not with those provisioned with the external PSK. Check the
 * SNI, ALPN and timeout of both peers' sessions, that the external PSK is left
 * alone, and that 0-RTT works when resuming with such a ticket.
 */
static int test_cert_with_extern_psk_session_state(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL, *ssl;
    SSL_SESSION *sess = NULL;
    const unsigned char *alpn;
    size_t alpnlen, readbytes, written;
    unsigned char buf[20];
    char *rootcert = NULL;
    int i, testresult = 0;

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert, 0)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    servalpn = "goodalpn";
    SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb, NULL);
    if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx, hostname_cb))
        || !TEST_true(SSL_CTX_set_max_early_data(sctx,
            SSL3_RT_MAX_PLAIN_LENGTH))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "goodhost"))
        || !TEST_false(SSL_set_alpn_protos(clientssl,
            (const unsigned char *)"\x08goodalpn", 9)))
        goto end;

    /* The external PSK was provisioned with different values */
    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk)
        || !TEST_true(SSL_SESSION_set1_hostname(clientpsk, "pskhost"))
        || !TEST_true(SSL_SESSION_set1_alpn_selected(clientpsk,
            (const unsigned char *)"pskalpn", 7))
        || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl)))
        goto end;

    /* The sessions that tickets are issued from and stored in */
    for (i = 0; i < 2; i++) {
        ssl = i == 0 ? clientssl : serverssl;
        SSL_SESSION_get0_alpn_selected(SSL_get_session(ssl), &alpn, &alpnlen);
        if (!TEST_str_eq(SSL_SESSION_get0_hostname(SSL_get_session(ssl)),
                "goodhost")
            || !TEST_mem_eq(alpn, alpnlen, "goodalpn", 8)
            || !TEST_long_eq(SSL_SESSION_get_timeout(SSL_get_session(ssl)),
                SSL_CTX_get_timeout(i == 0 ? cctx : sctx)))
            goto end;
    }
    SSL_SESSION_get0_alpn_selected(clientpsk, &alpn, &alpnlen);
    if (!TEST_str_eq(SSL_SESSION_get0_hostname(clientpsk), "pskhost")
        || !TEST_mem_eq(alpn, alpnlen, "pskalpn", 7))
        goto end;

    if (!TEST_ptr(sess = SSL_get1_session(clientssl))
        || !TEST_true(SSL_SESSION_is_resumable(sess)))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /* Resume with the ticket and send early data */
    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "goodhost"))
        || !TEST_false(SSL_set_alpn_protos(clientssl,
            (const unsigned char *)"\x08goodalpn", 9))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written))
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_SUCCESS)
        || !TEST_mem_eq(buf, readbytes, MSG1, strlen(MSG1))
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_ACCEPTED)
        || !TEST_int_eq(SSL_connect(clientssl), 1)
        || !TEST_int_eq(SSL_get_early_data_status(clientssl),
            SSL_EARLY_DATA_ACCEPTED)
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(clientssl)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * RFC 9973 doesn't allow early data with "tls_cert_with_extern_psk", so the
 * client must not attempt 0-RTT with its external PSK.
 */
static int test_cert_with_extern_psk_early_data(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *sess = NULL;
    unsigned char buf[20];
    size_t readbytes, written;
    int testresult = 0;

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
            &serverssl, &sess, 2, SHA384_DIGEST_LENGTH, 0)))
        goto end;

    SSL_set_options(clientssl, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_set_options(serverssl, SSL_OP_CERT_WITH_EXTERN_PSK);

    /*
     * The external PSK allows early data, but the client sends its ClientHello
     * without it.
     */
    if (!TEST_false(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
            &written))
        || !TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_FINISH)
        || !TEST_size_t_eq(readbytes, 0)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_get_early_data_status(clientssl),
            SSL_EARLY_DATA_REJECTED)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_NOT_SENT)
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl))
        || !TEST_ptr(SSL_get0_peer_certificate(clientssl)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int cwep_cert_cb_called;

static int cwep_count_cert_cb(SSL *s, void *arg)
{
    cwep_cert_cb_called++;
    return 1;
}

/*
 * After an RFC 9973 handshake the server behaves as after a full handshake:
 * Test 0: it issues as many tickets as configured (2), not the one ticket of
 *         a resumption
 * Test 1: its certificate callback runs
 * Test 2: it staples an OCSP response
 * Test 3: with no tickets issued, its session still records the ALPN protocol
 *         and SNI of this connection
 * Test 4: it requires a client certificate if configured to, which the
 *         external PSK can't replace
 */
static int test_cert_with_extern_psk_full_hs_paths(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    const SSL_SESSION *sess;
    const unsigned char *alpn;
    size_t alpnlen;
    char *rootcert = NULL, *chain = NULL, *leafkey = NULL;
    int testresult = 0;

#ifdef OPENSSL_NO_OCSP
    if (idx == 2)
        return TEST_skip("OCSP is disabled");
#endif

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert,
            0)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);

    switch (idx) {
    case 0:
        SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(cctx, new_session_cb);
        new_called = 0;
        break;
    case 1:
        cwep_cert_cb_called = 0;
        SSL_CTX_set_cert_cb(sctx, cwep_count_cert_cb, NULL);
        break;
    case 2:
#ifndef OPENSSL_NO_OCSP
        /* The OCSP callbacks need a chain with the responder's issuer */
        if (!TEST_ptr(chain = test_mk_file_path(certsdir, "leaf-chain.pem"))
            || !TEST_ptr(leafkey = test_mk_file_path(certsdir, "leaf.key"))
            || !TEST_int_eq(SSL_CTX_use_certificate_chain_file(sctx, chain), 1)
            || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx, leafkey,
                                SSL_FILETYPE_PEM),
                1)
            || !TEST_true(SSL_CTX_set_tlsext_status_type(cctx,
                TLSEXT_STATUSTYPE_ocsp)))
            goto end;
        /* That chain isn't issued by rootcert.pem */
        SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);
        SSL_CTX_set_tlsext_status_cb(cctx, ocsp_client_cb_single);
        SSL_CTX_set_tlsext_status_arg(cctx, &cdummyarg);
        SSL_CTX_set_tlsext_status_cb(sctx, ocsp_server_cb_single);
        SSL_CTX_set_tlsext_status_arg(sctx, &cdummyarg);
        ocsp_client_called = ocsp_server_called = 0;
        cdummyarg = 1;
#endif
        break;
    case 3:
        if (!TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
            || !TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx,
                hostname_cb)))
            goto end;
        servalpn = "goodalpn";
        SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb, NULL);
        break;
    case 4:
        SSL_CTX_set_verify(sctx,
            SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        break;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    if (idx == 3
        && (!TEST_true(SSL_set_tlsext_host_name(clientssl, "goodhost"))
            || !TEST_false(SSL_set_alpn_protos(clientssl,
                (const unsigned char *)"\x08goodalpn", 9))))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    if (idx == 4) {
        /* The client has no certificate */
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_SSL))
            || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl))
            || !TEST_ptr_null(SSL_get0_peer_certificate(serverssl)))
            goto end;
        testresult = 1;
        goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl)))
        goto end;

    switch (idx) {
    case 0:
        if (!TEST_int_eq(new_called, 2))
            goto end;
        break;
    case 1:
        if (!TEST_int_eq(cwep_cert_cb_called, 1))
            goto end;
        break;
    case 2:
#ifndef OPENSSL_NO_OCSP
        if (!TEST_true(ocsp_server_called) || !TEST_true(ocsp_client_called))
            goto end;
#endif
        break;
    case 3:
        /* No ticket rewrote them, so this is what the handshake recorded */
        sess = SSL_get_session(serverssl);
        SSL_SESSION_get0_alpn_selected(sess, &alpn, &alpnlen);
        if (!TEST_mem_eq(alpn, alpnlen, "goodalpn", 8)
            || !TEST_str_eq(SSL_SESSION_get0_hostname(sess), "goodhost"))
            goto end;
        sess = SSL_get_session(clientssl);
        SSL_SESSION_get0_alpn_selected(sess, &alpn, &alpnlen);
        if (!TEST_mem_eq(alpn, alpnlen, "goodalpn", 8))
            goto end;
        break;
    }

    testresult = 1;
end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    OPENSSL_free(chain);
    OPENSSL_free(leafkey);
    return testresult;
}

/*
 * A server without a certificate that can't use the external PSK offered
 * with "tls_cert_with_extern_psk" aborts with decrypt_error.
 */
static int test_cert_with_extern_psk_no_cert(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    unsigned long err;
    int alert = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0, &sctx, &cctx, NULL, NULL))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256")))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
    SSL_CTX_set_psk_find_session_callback(sctx, find_session_cb);
    srvid = "Unknown identity";
    use_session_cb_cnt = find_session_cb_cnt = 0;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL)))
        goto end;
    /* Let the client read the server's alert, which it records */
    ERR_clear_error();
    if (!TEST_int_le(SSL_connect(clientssl), 0))
        goto end;
    while ((err = ERR_get_error()) != 0)
        if (ERR_GET_REASON(err) == SSL_R_TLSV1_ALERT_DECRYPT_ERROR)
            alert = 1;
    if (!TEST_true(alert))
        goto end;

    testresult = 1;
end:
    srvid = pskid;
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * As the peers exchange certificates in an RFC 9973 handshake, a certificate
 * type (RFC 7250) mismatch is fatal as in a full handshake. The client offers
 * only raw public keys, but the server only has X.509 certificates:
 * Test 0: for the server certificate
 * Test 1: for the client certificate, which the server requires
 */
static int test_cert_with_extern_psk_cert_type(int idx)
{
    static const unsigned char cert_type_rpk[] = { TLSEXT_cert_type_rpk };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    char *rootcert = NULL;
    int testresult = 0;

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert,
            0)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);

    if (idx == 0) {
        if (!TEST_true(SSL_CTX_set1_server_cert_type(cctx, cert_type_rpk,
                sizeof(cert_type_rpk))))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_set1_client_cert_type(cctx, cert_type_rpk,
                sizeof(cert_type_rpk))))
            goto end;
        SSL_CTX_set_verify(sctx,
            SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    /* The server accepts the external PSK, then aborts */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_WRONG_CERTIFICATE_TYPE))
        goto end;

    /* Let the client read the server's alert */
    ERR_clear_error();
    if (!TEST_int_le(SSL_connect(clientssl), 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_TLS_ALERT_UNSUPPORTED_CERTIFICATE))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * Server side PSK callbacks must be able to observe the server random via
 * SSL_get_server_random(). Prior to the fix for issue #26404 the server
 * random was only generated after the ClientHello extensions had been
 * processed, so in (D)TLSv1.3 (where the PSK callbacks run during extension
 * processing) the callbacks observed an all-zero value - or, after a
 * HelloRetryRequest, the stale value generated for the first ClientHello.
 */
/* Enough slots for a HelloRetryRequest handshake (two ClientHellos) */
#define CB_SERVER_RANDOM_MAX 2
static unsigned char cb_server_random[CB_SERVER_RANDOM_MAX][SSL3_RANDOM_SIZE];
static size_t cb_server_random_len = 0;
static int cb_server_random_cnt = 0;

static int record_cb_server_random(SSL *ssl)
{
    unsigned char *slot;

    if (cb_server_random_cnt >= CB_SERVER_RANDOM_MAX)
        return 0;
    slot = cb_server_random[cb_server_random_cnt++];
    memset(slot, 0, SSL3_RANDOM_SIZE);
    cb_server_random_len = SSL_get_server_random(ssl, slot, SSL3_RANDOM_SIZE);
    return cb_server_random_len == SSL3_RANDOM_SIZE;
}

static int find_session_cb_server_random(SSL *ssl,
    const unsigned char *identity,
    size_t identity_len,
    SSL_SESSION **sess)
{
    if (!record_cb_server_random(ssl))
        return 0;
    return find_session_cb(ssl, identity, identity_len, sess);
}

#ifndef OPENSSL_NO_PSK
static unsigned int psk_server_cb_server_random(SSL *ssl,
    const char *identity,
    unsigned char *psk,
    unsigned int max_psk_len)
{
    if (!record_cb_server_random(ssl))
        return 0;
    return psk_server_cb(ssl, identity, psk, max_psk_len);
}
#endif

/*
 * Test 0: (D)TLSv1.3, new style callback (psk_find_session_cb())
 * Test 1: (D)TLSv1.3, old style callback (psk_server_callback())
 * Test 2: (D)TLSv1.2, old style callback (psk_server_callback())
 * Test 3: (D)TLSv1.3, new style callback, with a HelloRetryRequest
 *
 * |pskver| is the protocol version to record in the PSK session and |expver|
 * the version expected to be negotiated; |vermax| caps the handshake to
 * (D)TLSv1.2 for test 2.
 */
static int psk_cb_server_random(const SSL_METHOD *smeth,
    const SSL_METHOD *cmeth,
    int vermin, int vermax,
    int pskver, int expver, int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *s = NULL, *c = NULL;
    const SSL_CIPHER *cipher = NULL;
    const unsigned char key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
    };
    unsigned char zeros[SSL3_RANDOM_SIZE] = { 0 };
    unsigned char snonce[SSL3_RANDOM_SIZE];
    unsigned char cnonce[SSL3_RANDOM_SIZE];
    const unsigned char *final;
    int oldstyle = (idx == 1 || idx == 2);
    int v12 = (idx == 2);
    int hrr = (idx == 3);
    /* With a HelloRetryRequest the callback runs once per ClientHello */
    int expcnt = hrr ? 2 : 1;
    int testresult = 0;

#ifdef OPENSSL_NO_PSK
    if (oldstyle)
        return TEST_skip("PSK not supported");
#endif
#ifdef OPENSSL_NO_EC
    if (hrr)
        return TEST_skip("No EC groups available to force a HelloRetryRequest");
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey)))
        goto end;

    cb_server_random_cnt = 0;
    cb_server_random_len = 0;
    srvid = pskid;
    use_session_cb_cnt = find_session_cb_cnt = 0;
    psk_client_cb_cnt = psk_server_cb_cnt = 0;

    if (!oldstyle) {
        SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
        SSL_CTX_set_psk_find_session_callback(sctx,
            find_session_cb_server_random);
    } else {
#ifndef OPENSSL_NO_PSK
        SSL_CTX_set_psk_client_callback(cctx, psk_client_cb);
        SSL_CTX_set_psk_server_callback(sctx, psk_server_cb_server_random);
#endif
    }

    if (v12) {
        /* Make sure a (D)TLSv1.2 PSK ciphersuite gets selected */
        if (!TEST_true(SSL_CTX_set_cipher_list(cctx, "PSK-AES128-GCM-SHA256")))
            goto end;
    } else {
        /* Old style callbacks always default to SHA256 */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256")))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &s, &c, NULL, NULL)))
        goto end;

    if (hrr) {
        /* Client sends a P-256 key_share; server forces a retry to P-384 */
        if (!TEST_true(SSL_set1_groups_list(c, "P-256:P-384"))
            || !TEST_true(SSL_set1_groups_list(s, "P-384")))
            goto end;
    }

    /* Create the PSK */
    cipher = SSL_CIPHER_find(c, TLS13_AES_128_GCM_SHA256_BYTES);
    clientpsk = SSL_SESSION_new();
    if (!TEST_ptr(clientpsk)
        || !TEST_ptr(cipher)
        || !TEST_true(SSL_SESSION_set1_master_key(clientpsk, key, sizeof(key)))
        || !TEST_true(SSL_SESSION_set_cipher(clientpsk, cipher))
        || !TEST_true(SSL_SESSION_set_protocol_version(clientpsk, pskver))
        || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    final = cb_server_random[expcnt - 1];
    if (!TEST_true(create_ssl_connection(s, c, SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_version(s), expver)
        || !TEST_int_eq(cb_server_random_cnt, expcnt)
        || !TEST_size_t_eq(cb_server_random_len, SSL3_RANDOM_SIZE)
        /* The value seen by the callback must be populated ... */
        || !TEST_mem_ne(final, SSL3_RANDOM_SIZE, zeros, sizeof(zeros))
        /* ... and must be the value actually used in the handshake */
        || !TEST_size_t_eq(SSL_get_server_random(s, snonce, sizeof(snonce)),
            SSL3_RANDOM_SIZE)
        || !TEST_size_t_eq(SSL_get_server_random(c, cnonce, sizeof(cnonce)),
            SSL3_RANDOM_SIZE)
        || !TEST_mem_eq(final, SSL3_RANDOM_SIZE, snonce, sizeof(snonce))
        || !TEST_mem_eq(final, SSL3_RANDOM_SIZE, cnonce, sizeof(cnonce)))
        goto end;

    if (hrr) {
        /*
         * A fresh server_random is generated for the second ClientHello, so the
         * value seen while processing the first one must have been populated
         * too but differs from the one finally sent.
         */
        if (!TEST_mem_ne(cb_server_random[0], SSL3_RANDOM_SIZE,
                zeros, sizeof(zeros))
            || !TEST_mem_ne(cb_server_random[0], SSL3_RANDOM_SIZE,
                cb_server_random[1], SSL3_RANDOM_SIZE))
            goto end;
    }

    if (!oldstyle) {
        /* The PSK must actually have been accepted via the wrapped callback */
        if (!TEST_true(SSL_session_reused(s))
            || !TEST_int_eq(find_session_cb_cnt, expcnt)
            || !TEST_int_eq(psk_server_cb_cnt, 0))
            goto end;
    } else {
        if (!TEST_int_eq(find_session_cb_cnt, 0)
            || !TEST_int_eq(psk_server_cb_cnt, 1))
            goto end;
    }

    testresult = 1;

end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(s);
    SSL_free(c);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_tls_psk_cb_server_random(int idx)
{
    int v12 = (idx == 2);

#ifdef OPENSSL_NO_TLS1_2
    if (v12)
        return TEST_skip("No TLSv1.2");
#endif
    return psk_cb_server_random(TLS_server_method(), TLS_client_method(),
        TLS1_VERSION, v12 ? TLS1_2_VERSION : 0,
        TLS1_3_VERSION,
        v12 ? TLS1_2_VERSION : TLS1_3_VERSION, idx);
}

#ifndef OPENSSL_NO_DTLS
static int test_dtls_psk_cb_server_random(int idx)
{
    int v12 = (idx == 2);

#ifdef OPENSSL_NO_DTLS1_2
    if (v12)
        return TEST_skip("No DTLSv1.2");
#endif
#ifdef OSSL_NO_USABLE_DTLS1_3
    if (!v12)
        return TEST_skip("No usable DTLSv1.3");
#endif
    return psk_cb_server_random(DTLS_server_method(), DTLS_client_method(),
        DTLS1_VERSION, v12 ? DTLS1_2_VERSION : 0,
        DTLS1_3_VERSION,
        v12 ? DTLS1_2_VERSION : DTLS1_3_VERSION, idx);
}
#endif /* OPENSSL_NO_DTLS */

/*
 * A client with its own session ID context configured must still be able
 * to resume a TLS 1.3 external PSK obtained via the legacy
 * psk_use_session_cb()/psk_client_callback() callbacks. s->psksession is
 * never routed through ssl_get_new_session(), so, unlike an ordinary
 * session, it was never stamped with the client's own sid_ctx; without
 * that stamp tls_process_server_hello()'s own sid_ctx self-consistency
 * check fatally rejects marking it reused.
 *
 * Test 0: new style callback (psk_use_session_cb()/psk_find_session_cb()).
 * Test 1: old style callback (psk_client_callback()/psk_server_callback()).
 */
static int test_tls13_psk_client_sid_ctx(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int sess_id_ctx = 1;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0, &sctx, &cctx, NULL, NULL))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_session_id_context(cctx,
            (void *)&sess_id_ctx, sizeof(sess_id_ctx))))
        goto end;

    srvid = pskid;
    if (idx == 0) {
        SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
        SSL_CTX_set_psk_find_session_callback(sctx, find_session_cb);
        use_session_cb_cnt = 0;
        find_session_cb_cnt = 0;
    }
#ifndef OPENSSL_NO_PSK
    else {
        SSL_CTX_set_psk_client_callback(cctx, psk_client_cb);
        SSL_CTX_set_psk_server_callback(sctx, psk_server_cb);
        psk_client_cb_cnt = 0;
        psk_server_cb_cnt = 0;
    }
#endif

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) */

static unsigned char cookie_magic_value[] = "cookie magic";

static int generate_cookie_callback(SSL *ssl, unsigned char *cookie,
    unsigned int *cookie_len)
{
    /*
     * Not suitable as a real cookie generation function but good enough for
     * testing!
     */
    memcpy(cookie, cookie_magic_value, sizeof(cookie_magic_value) - 1);
    *cookie_len = sizeof(cookie_magic_value) - 1;

    return 1;
}

static int verify_cookie_callback(SSL *ssl, const unsigned char *cookie,
    unsigned int cookie_len)
{
    if (cookie_len == sizeof(cookie_magic_value) - 1
        && memcmp(cookie, cookie_magic_value, cookie_len) == 0)
        return 1;

    return 0;
}

static int generate_stateless_cookie_callback(SSL *ssl, unsigned char *cookie,
    size_t *cookie_len)
{
    unsigned int temp;
    int res = generate_cookie_callback(ssl, cookie, &temp);
    *cookie_len = temp;
    return res;
}

static int verify_stateless_cookie_callback(SSL *ssl, const unsigned char *cookie,
    size_t cookie_len)
{
    return verify_cookie_callback(ssl, cookie, (unsigned int)cookie_len);
}

static int test_stateless(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* The arrival of CCS messages can confuse the test */
    SSL_CTX_clear_options(cctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        /* Send the first ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /*
         * This should fail with a -1 return because we have no callbacks
         * set up
         */
        || !TEST_int_eq(SSL_stateless(serverssl), -1))
        goto end;

    /* Fatal error so abandon the connection from this client */
    SSL_free(clientssl);
    clientssl = NULL;

    /* Set up the cookie generation and verification callbacks */
    SSL_CTX_set_stateless_cookie_generate_cb(sctx, generate_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(sctx, verify_stateless_cookie_callback);

    /*
     * Create a new connection from the client (we can reuse the server SSL
     * object).
     */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        /* Send the first ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* This should fail because there is no cookie */
        || !TEST_int_eq(SSL_stateless(serverssl), 0))
        goto end;

    /* Abandon the connection from this client */
    SSL_free(clientssl);
    clientssl = NULL;

    /*
     * Now create a connection from a new client but with the same server SSL
     * object
     */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        /* Send the first ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* This should fail because there is no cookie */
        || !TEST_int_eq(SSL_stateless(serverssl), 0)
        /* Send the second ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* This should succeed because a cookie is now present */
        || !TEST_int_eq(SSL_stateless(serverssl), 1)
        /* Complete the connection */
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static SSL_CTX *cookie_switch_target = NULL;

static int generate_stateless_cookie_switch_callback(SSL *ssl,
    unsigned char *cookie, size_t *cookie_len)
{
    /*
     * Switch the connection to a different context, as an application
     * performing per-connection context selection might. If the connection
     * held the last reference to the original context, this frees it.
     */
    if (cookie_switch_target != NULL
        && SSL_set_SSL_CTX(ssl, cookie_switch_target) == NULL)
        return 0;

    return generate_stateless_cookie_callback(ssl, cookie, cookie_len);
}

/*
 * The stateless cookie generation callback switches the connection's
 * SSL_CTX (and frees the original context, whose last reference is held
 * by the connection). tls_construct_stoc_cookie() must not use the
 * original context after the callback returns.
 */
static int test_stateless_cookie_ctx_switch(void)
{
    SSL_CTX *sctx = NULL, *oldsctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            TLS1_VERSION, 0, &oldsctx, NULL, cert, privkey))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            TLS1_VERSION, 0, &newsctx, NULL, cert, privkey)))
        goto end;

    /* The arrival of CCS messages can confuse the test */
    SSL_CTX_clear_options(cctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);

    SSL_CTX_set_stateless_cookie_generate_cb(oldsctx,
        generate_stateless_cookie_switch_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(sctx,
        verify_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(oldsctx,
        verify_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(newsctx,
        verify_stateless_cookie_callback);

    cookie_switch_target = newsctx;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_ptr(SSL_set_SSL_CTX(serverssl, oldsctx)))
        goto end;

    /* Leave the connection holding the only reference to oldsctx */
    SSL_CTX_free(oldsctx);
    oldsctx = NULL;

    if (/* Send the first ClientHello */
        !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* Cookie generation switches (and frees) the starting context */
        || !TEST_int_eq(SSL_stateless(serverssl), 0)
        /* Send the second ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* This should succeed because a cookie is now present */
        || !TEST_int_eq(SSL_stateless(serverssl), 1)
        /* Complete the connection */
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    testresult = 1;

end:
    cookie_switch_target = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(oldsctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/* Resume a session through SSL_stateless(), which verifies the PSK binder */
static int test_stateless_psk(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* The arrival of CCS messages can confuse the test */
    SSL_CTX_clear_options(cctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    SSL_CTX_set_stateless_cookie_generate_cb(sctx, generate_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(sctx, verify_stateless_cookie_callback);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(sess = SSL_get1_session(clientssl)))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        /* Send the first ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* A HelloRetryRequest with a cookie is sent */
        || !TEST_int_eq(SSL_stateless(serverssl), 0)
        /* Send the second ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* Its binder covers the first ClientHello and the HelloRetryRequest */
        || !TEST_int_eq(SSL_stateless(serverssl), 1)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * RFC 9973 with a stateless server, which always sends a HelloRetryRequest.
 * The client prefers a ciphersuite that doesn't match the external PSK's hash,
 * so the server picks another one, which it has to pick again when it
 * processes the second ClientHello.
 */
static int test_cert_with_extern_psk_stateless(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    char *rootcert = NULL;
    int testresult = 0;

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert, 0))
        /* The PSK uses SHA-256 */
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx,
            "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256")))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    /* The arrival of CCS messages can confuse the test */
    SSL_CTX_clear_options(cctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    SSL_CTX_set_stateless_cookie_generate_cb(sctx, generate_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(sctx, verify_stateless_cookie_callback);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    /* Send the first ClientHello */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        /* A HelloRetryRequest with a cookie is sent */
        || !TEST_int_eq(SSL_stateless(serverssl), 0)
        /* Send the second ClientHello */
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        || !TEST_int_eq(SSL_stateless(serverssl), 1)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl))
        || !TEST_str_eq(SSL_get_cipher_name(clientssl),
            "TLS_AES_128_GCM_SHA256"))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * RFC 9973 with a DTLSv1.3 server that requires a cookie. It sends the
 * HelloRetryRequest, which fixes the ciphersuite, before it looks the external
 * PSK up, so it has to infer the PSK's hash from the ClientHello.
 * Test 0: The client prefers a ciphersuite of another hash
 * Test 1: Like test 0, but the server doesn't know the PSK
 * Test 2: The client prefers a ciphersuite of the PSK's hash
 * Test 3: Like test 0 with a SHA-384 PSK
 * Test 4: Like test 0, but both peers also enable a ciphersuite with SM3,
 *         which has the same size as the PSK's SHA-256
 */
static int test_cert_with_extern_psk_dtls_cookie(int idx)
{
    static const char *const suites[] = {
        "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384",
        "TLS_AES_256_GCM_SHA384:TLS_SM4_GCM_SM3:TLS_AES_128_GCM_SHA256"
    };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    char *rootcert = NULL;
    int negotiated = idx != 1;
    int testresult = 0, ret;

#ifdef OSSL_NO_USABLE_DTLS1_3
    return TEST_skip("DTLSv1.3 is not usable");
#endif
#if defined(OPENSSL_NO_SM3) || defined(OPENSSL_NO_SM4)
    if (idx == 4)
        return TEST_skip("SM3 or SM4 is disabled");
#endif
    if (idx == 4 && is_fips)
        return TEST_skip("SM3 and SM4 are not available with FIPS");

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert, 1))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, suites[idx]))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx, suites[idx])))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx,
        SSL_OP_CERT_WITH_EXTERN_PSK | SSL_OP_COOKIE_EXCHANGE);
    SSL_CTX_set_stateless_cookie_generate_cb(sctx, generate_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(sctx, verify_stateless_cookie_callback);
    if (!negotiated)
        srvid = "Unknown identity";

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl,
        idx == 3 ? SHA384_DIGEST_LENGTH : SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk)
        || !TEST_true(SSL_SESSION_set_protocol_version(clientpsk,
            DTLS1_3_VERSION))
        || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    /* The first ClientHello gets the cookie without a PSK lookup */
    if (!TEST_int_le(ret = SSL_connect(clientssl), 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_le(ret = SSL_accept(serverssl), 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(find_session_cb_cnt, 0)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(find_session_cb_cnt, 1)
        || !TEST_int_eq(SSL_cert_with_extern_psk_negotiated(clientssl),
            negotiated)
        || !TEST_int_eq(SSL_cert_with_extern_psk_negotiated(serverssl),
            negotiated)
        || !TEST_ptr(SSL_get0_peer_certificate(clientssl))
        || !TEST_str_eq(SSL_get_cipher_name(clientssl),
            idx == 3 ? "TLS_AES_256_GCM_SHA384" : "TLS_AES_128_GCM_SHA256"))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}

/*
 * With anti-replay (max_early_data > 0 and no SSL_OP_NO_ANTI_REPLAY) the
 * server keeps its tickets in the session cache and uses each one only once.
 * These tests check when a ticket is used up, over TLS and DTLS 1.3.
 */
#if defined(OPENSSL_NO_EC)
#define AR_HRR_GROUP "ffdhe3072"
#define AR_HRR_GROUP_NID NID_ffdhe3072
#else
#define AR_HRR_GROUP "P-384"
#define AR_HRR_GROUP_NID NID_secp384r1
#endif

/*
 * How the server answers the first ClientHello of a resumption: 0 for a
 * ServerHello, else a HelloRetryRequest for a key_share group, with a cookie,
 * or both. The cookie comes from SSL_stateless() for TLS and from
 * SSL_OP_COOKIE_EXCHANGE for DTLS.
 */
#define AR_GROUP 1
#define AR_COOKIE 2
#define AR_MODES 4

/* The ClientHellos each server connection has received */
static int ar_hello_cb(SSL *s, int *al, void *arg)
{
    int *count = SSL_get_app_data(s);

    if (count != NULL)
        (*count)++;
    return SSL_CLIENT_HELLO_SUCCESS;
}

/* Skip a DTLS case when DTLS 1.3 is not usable */
static int anti_replay_skip(int dtls)
{
#ifdef OSSL_NO_USABLE_DTLS1_3
    if (dtls)
        return 1;
#endif
    return 0;
}

/* Make a server with anti-replay on and a session to resume from it */
static int anti_replay_setup(int dtls, SSL_CTX **sctx, SSL_CTX **cctx,
    SSL_SESSION **sess)
{
    SSL *serverssl = NULL, *clientssl = NULL;
    int ret = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx,
            dtls ? DTLS_server_method() : TLS_server_method(),
            dtls ? DTLS_client_method() : TLS_client_method(),
            dtls ? DTLS1_VERSION : TLS1_VERSION, 0,
            sctx, cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_max_early_data(*sctx,
            SSL3_RT_MAX_PLAIN_LENGTH)))
        return 0;

    /* The arrival of CCS messages can confuse SSL_stateless() */
    SSL_CTX_clear_options(*cctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    SSL_CTX_set_stateless_cookie_generate_cb(*sctx,
        generate_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(*sctx,
        verify_stateless_cookie_callback);
    SSL_CTX_set_client_hello_cb(*sctx, ar_hello_cb, NULL);

    if (!TEST_true(create_ssl_objects(*sctx, *cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(*sess = SSL_get1_session(clientssl)))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    ret = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    return ret;
}

/*
 * Create the objects for a resumption of |sess| that gets the first answer
 * |hrr|. |*hellos| counts the ClientHellos of the server connection.
 */
static int anti_replay_objects(SSL_CTX *sctx, SSL_CTX *cctx,
    SSL_SESSION *sess, int hrr, int *hellos, SSL **serverssl,
    SSL **clientssl)
{
    *hellos = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, serverssl, clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(*clientssl, sess))
        || !TEST_true(SSL_set_app_data(*serverssl, hellos)))
        return 0;
    /* The server accepts only a group the client sends no key_share for */
    if ((hrr & AR_GROUP) != 0
        && !TEST_true(SSL_set1_groups_list(*serverssl, AR_HRR_GROUP)))
        return 0;
    if ((hrr & AR_COOKIE) != 0 && SSL_is_dtls(*serverssl))
        SSL_set_options(*serverssl, SSL_OP_COOKIE_EXCHANGE);
    return 1;
}

/* Is the cookie of |hrr| sent by SSL_stateless()? */
static int anti_replay_stateless(SSL *serverssl, int hrr)
{
    return (hrr & AR_COOKIE) != 0 && !SSL_is_dtls(serverssl);
}

/* Send the first ClientHello and the HelloRetryRequest for it */
static int anti_replay_first_hello(SSL *serverssl, SSL *clientssl)
{
    int ret;

    return TEST_int_le(ret = SSL_connect(clientssl), 0)
        && TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ)
        && TEST_int_le(ret = SSL_accept(serverssl), 0)
        && TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ);
}

/*
 * Complete a resumption started by anti_replay_objects(), after
 * |first_done| first ClientHellos with SSL_stateless(), and check that the
 * server answered as |hrr| says.
 */
static int anti_replay_finish(SSL *serverssl, SSL *clientssl, int hrr,
    int first_done, const int *hellos)
{
    if (anti_replay_stateless(serverssl, hrr)) {
        if (!first_done
            && (!TEST_false(create_ssl_connection(serverssl, clientssl,
                    SSL_ERROR_WANT_READ))
                || !TEST_int_eq(SSL_stateless(serverssl), 0)))
            return 0;
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_WANT_READ))
            || !TEST_int_eq(SSL_stateless(serverssl), 1))
            return 0;
    }
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        return 0;
    if ((hrr & AR_GROUP) != 0
        && !TEST_int_eq(SSL_get_negotiated_group(serverssl),
            AR_HRR_GROUP_NID))
        return 0;
    /* SSL_stateless() checks its own HelloRetryRequest */
    return anti_replay_stateless(serverssl, hrr)
        || TEST_int_eq(*hellos, hrr != 0 ? 2 : 1);
}

/* Resume |sess| and report in |*reused| whether the server resumed it */
static int anti_replay_resume(SSL_CTX *sctx, SSL_CTX *cctx, SSL_SESSION *sess,
    int hrr, int *reused)
{
    SSL *serverssl = NULL, *clientssl = NULL;
    int ret = 0, hellos;

    if (!anti_replay_objects(sctx, cctx, sess, hrr, &hellos, &serverssl,
            &clientssl)
        || !anti_replay_finish(serverssl, clientssl, hrr, 0, &hellos))
        goto end;
    *reused = SSL_session_reused(serverssl);

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    ret = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    return ret;
}

/*
 * A ticket is not used up by a ClientHello that does not resume. For TLS
 * (idx 0-3) and DTLS (idx 4-7):
 * 1-3: the first ClientHello gets a HelloRetryRequest (AR_GROUP, AR_COOKIE
 *      or both)
 * 0: a ClientHello whose binder does not verify
 */
static int test_anti_replay_ticket_kept(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL, *forged = NULL;
    unsigned char key[EVP_MAX_MD_SIZE] = { 0 };
    size_t keylen;
    int testresult = 0, reused = 0, hellos;
    int dtls = idx >= AR_MODES, hrr = idx % AR_MODES;

    if (anti_replay_skip(dtls))
        return TEST_skip("DTLSv1.3 is not usable");
    if (!anti_replay_setup(dtls, &sctx, &cctx, &sess))
        goto end;

    if (hrr == 0) {
        /* Same ticket, other key: the client's binder does not verify */
        if (!TEST_ptr(forged = SSL_SESSION_dup(sess))
            || !TEST_size_t_gt(keylen = SSL_SESSION_get_master_key(sess, NULL,
                                   0),
                0)
            || !TEST_size_t_le(keylen, sizeof(key))
            || !TEST_true(SSL_SESSION_set1_master_key(forged, key, keylen))
            || !anti_replay_objects(sctx, cctx, forged, 0, &hellos,
                &serverssl, &clientssl)
            || !TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_SSL))
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()),
                SSL_R_BINDER_DOES_NOT_VERIFY))
            goto end;
        ERR_clear_error();
        SSL_free(serverssl);
        SSL_free(clientssl);
        serverssl = clientssl = NULL;
    }

    if (!anti_replay_resume(sctx, cctx, sess, hrr, &reused)
        || !TEST_true(reused))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(forged);
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A ticket is still used only once. (idx / 2) % (AR_MODES - 1) + 1 is the
 * HelloRetryRequest of the first ClientHello (AR_GROUP, AR_COOKIE or both),
 * first TLS then DTLS.
 * Even idx: resumed after that HelloRetryRequest, then not again.
 * Odd idx: connection A gets the HelloRetryRequest, then connection B
 * resumes without one, then A sends its second ClientHello. The first
 * ClientHello uses the ticket up unless a cookie is still required: then B
 * cannot resume and A can. With a cookie, B resumes and A cannot.
 */
static int test_anti_replay_single_use(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    int testresult = 0, reused = 0, hellos;
    int interleaved = idx % 2;
    int hrr = (idx / 2) % (AR_MODES - 1) + 1;
    int dtls = idx >= 2 * (AR_MODES - 1);
    int cookie = (hrr & AR_COOKIE) != 0;

    if (anti_replay_skip(dtls))
        return TEST_skip("DTLSv1.3 is not usable");
    if (!anti_replay_setup(dtls, &sctx, &cctx, &sess))
        goto end;

    if (!interleaved) {
        if (!anti_replay_resume(sctx, cctx, sess, hrr, &reused)
            || !TEST_true(reused)
            /* A second use without a HelloRetryRequest could accept 0-RTT */
            || !anti_replay_resume(sctx, cctx, sess, 0, &reused)
            || !TEST_false(reused))
            goto end;
        testresult = 1;
        goto end;
    }

    /* Connection A: the first ClientHello and the HelloRetryRequest */
    if (!anti_replay_objects(sctx, cctx, sess, hrr, &hellos, &serverssl,
            &clientssl))
        goto end;
    if (anti_replay_stateless(serverssl, hrr)) {
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_WANT_READ))
            || !TEST_int_eq(SSL_stateless(serverssl), 0))
            goto end;
    } else if (!anti_replay_first_hello(serverssl, clientssl)) {
        goto end;
    }

    /* Connection B */
    if (!anti_replay_resume(sctx, cctx, sess, 0, &reused)
        || !TEST_int_eq(reused, cookie))
        goto end;

    /* Connection A: the second ClientHello */
    if (!anti_replay_finish(serverssl, clientssl, hrr, 1, &hellos)
        || !TEST_int_eq(SSL_session_reused(serverssl), !cookie))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Records the session that a resumption takes out of the session cache, and
 * when that session is freed. The ex_data free callback runs for every
 * SSL_SESSION that is freed; copies of the session have other addresses.
 */
static int ar_ex_index = -1;
static SSL_SESSION *ar_removed_session;
static int ar_session_freed;

static void ar_session_free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
    int idx, long argl, void *argp)
{
    if (parent != NULL && parent == ar_removed_session)
        ar_session_freed = 1;
}

static void ar_remove_cb(SSL_CTX *ctx, SSL_SESSION *sess)
{
    ar_removed_session = sess;
}

/*
 * The server keeps the session whose ticket it used up no longer than it
 * needs it for a retried ClientHello: when the handshake completes, nothing
 * holds it any more. idx % AR_MODES is the HelloRetryRequest of the first
 * ClientHello (0 for none), first TLS then DTLS.
 */
static int test_anti_replay_session_released(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    int testresult = 0, hellos;
    int dtls = idx >= AR_MODES, hrr = idx % AR_MODES;

    if (anti_replay_skip(dtls))
        return TEST_skip("DTLSv1.3 is not usable");
    if (ar_ex_index < 0
        && !TEST_int_ge(ar_ex_index = SSL_SESSION_get_ex_new_index(0, NULL,
                            NULL, NULL, ar_session_free_cb),
            0))
        return 0;
    if (!anti_replay_setup(dtls, &sctx, &cctx, &sess))
        goto end;

    ar_removed_session = NULL;
    ar_session_freed = 0;
    SSL_CTX_sess_set_remove_cb(sctx, ar_remove_cb);
    if (!anti_replay_objects(sctx, cctx, sess, hrr, &hellos, &serverssl,
            &clientssl)
        || !anti_replay_finish(serverssl, clientssl, hrr, 0, &hellos)
        || !TEST_true(SSL_session_reused(serverssl))
        || !TEST_ptr(ar_removed_session)
        || !TEST_true(ar_session_freed))
        goto end;

    testresult = 1;
end:
    if (sctx != NULL)
        SSL_CTX_sess_set_remove_cb(sctx, NULL);
    ar_removed_session = NULL;
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OSSL_NO_USABLE_TLS1_3 */
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3) */

/*
 * Test that the group accessors report "no group" rather than crashing when
 * they are called on a connection that has not performed a handshake yet.
 */
#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
static int test_group_before_handshake(void)
{
    SSL_CTX *cctx = NULL;
    SSL *clientssl = NULL;
    int testresult = 0;

    if (!TEST_ptr(cctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method())))
        goto end;

    if (!TEST_ptr(clientssl = SSL_new(cctx)))
        goto end;

    if (!TEST_ptr_null(SSL_get0_group_name(clientssl)))
        goto end;

    if (!TEST_int_eq(SSL_get_negotiated_group(clientssl), NID_undef))
        goto end;

    testresult = 1;
end:
    SSL_free(clientssl);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

static int clntaddoldcb = 0;
static int clntparseoldcb = 0;
static int srvaddoldcb = 0;
static int srvparseoldcb = 0;
static int clntaddnewcb = 0;
static int clntparsenewcb = 0;
static int srvaddnewcb = 0;
static int srvparsenewcb = 0;
static int snicb = 0;

#define TEST_EXT_TYPE1 0xff00

static int old_add_cb(SSL *s, unsigned int ext_type, const unsigned char **out,
    size_t *outlen, int *al, void *add_arg)
{
    int *server = (int *)add_arg;
    unsigned char *data;

    if (SSL_is_server(s))
        srvaddoldcb++;
    else
        clntaddoldcb++;

    if (*server != SSL_is_server(s)
        || (data = OPENSSL_malloc(sizeof(*data))) == NULL)
        return -1;

    *data = 1;
    *out = data;
    *outlen = sizeof(char);
    return 1;
}

static void old_free_cb(SSL *s, unsigned int ext_type, const unsigned char *out,
    void *add_arg)
{
    OPENSSL_free((unsigned char *)out);
}

static int old_parse_cb(SSL *s, unsigned int ext_type, const unsigned char *in,
    size_t inlen, int *al, void *parse_arg)
{
    int *server = (int *)parse_arg;

    if (SSL_is_server(s))
        srvparseoldcb++;
    else
        clntparseoldcb++;

    if (*server != SSL_is_server(s)
        || inlen != sizeof(char)
        || *in != 1)
        return -1;

    return 1;
}

static int new_add_cb(SSL *s, unsigned int ext_type, unsigned int context,
    const unsigned char **out, size_t *outlen, X509 *x,
    size_t chainidx, int *al, void *add_arg)
{
    int *server = (int *)add_arg;
    unsigned char *data;

    if (SSL_is_server(s))
        srvaddnewcb++;
    else
        clntaddnewcb++;

    if (*server != SSL_is_server(s)
        || (data = OPENSSL_malloc(sizeof(*data))) == NULL)
        return -1;

    *data = 1;
    *out = data;
    *outlen = sizeof(*data);
    return 1;
}

static void new_free_cb(SSL *s, unsigned int ext_type, unsigned int context,
    const unsigned char *out, void *add_arg)
{
    OPENSSL_free((unsigned char *)out);
}

static int new_parse_cb(SSL *s, unsigned int ext_type, unsigned int context,
    const unsigned char *in, size_t inlen, X509 *x,
    size_t chainidx, int *al, void *parse_arg)
{
    int *server = (int *)parse_arg;

    if (SSL_is_server(s))
        srvparsenewcb++;
    else
        clntparsenewcb++;

    if (*server != SSL_is_server(s)
        || inlen != sizeof(char) || *in != 1)
        return -1;

    return 1;
}

static int sni_cb(SSL *s, int *al, void *arg)
{
    SSL_CTX *ctx = (SSL_CTX *)arg;

    if (SSL_set_SSL_CTX(s, ctx) == NULL) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    snicb++;
    return SSL_TLSEXT_ERR_OK;
}

static int verify_cb(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    return 1;
}

/*
 * Custom call back tests.
 * Test 0: Old style callbacks in TLSv1.2
 * Test 1: New style callbacks in TLSv1.2
 * Test 2: New style callbacks in TLSv1.2 with SNI
 * Test 3: New style callbacks in TLSv1.3. Extensions in CH and EE
 * Test 4: New style callbacks in TLSv1.3. Extensions in CH, SH, EE, Cert + NST
 * Test 5: New style callbacks in TLSv1.3. Extensions in CR + Client Cert
 */
static int test_custom_exts(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL, *sctx2 = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    static int server = 1;
    static int client = 0;
    SSL_SESSION *sess = NULL;
    unsigned int context;

#if defined(OPENSSL_NO_TLS1_2) && !defined(OSSL_NO_USABLE_TLS1_3)
    /* Skip tests for TLSv1.2 and below in this case */
    if (tst < 3)
        return 1;
#endif

    /* Reset callback counters */
    clntaddoldcb = clntparseoldcb = srvaddoldcb = srvparseoldcb = 0;
    clntaddnewcb = clntparsenewcb = srvaddnewcb = srvparsenewcb = 0;
    snicb = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (tst == 2
        && !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            TLS1_VERSION, 0,
            &sctx2, NULL, cert, privkey)))
        goto end;

    if (tst < 3) {
        SSL_CTX_set_options(cctx, SSL_OP_NO_TLSv1_3);
        SSL_CTX_set_options(sctx, SSL_OP_NO_TLSv1_3);
        if (sctx2 != NULL)
            SSL_CTX_set_options(sctx2, SSL_OP_NO_TLSv1_3);
    }

    if (tst == 5) {
        context = SSL_EXT_TLS1_3_CERTIFICATE_REQUEST
            | SSL_EXT_TLS1_3_CERTIFICATE;
        SSL_CTX_set_verify(sctx,
            SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
            verify_cb);
        if (!TEST_int_eq(SSL_CTX_use_certificate_file(cctx, cert,
                             SSL_FILETYPE_PEM),
                1)
            || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(cctx, privkey,
                                SSL_FILETYPE_PEM),
                1)
            || !TEST_int_eq(SSL_CTX_check_private_key(cctx), 1))
            goto end;
    } else if (tst == 4) {
        context = SSL_EXT_CLIENT_HELLO
            | SSL_EXT_TLS1_2_SERVER_HELLO
            | SSL_EXT_TLS1_3_SERVER_HELLO
            | SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS
            | SSL_EXT_TLS1_3_CERTIFICATE
            | SSL_EXT_TLS1_3_NEW_SESSION_TICKET;
    } else {
        context = SSL_EXT_CLIENT_HELLO
            | SSL_EXT_TLS1_2_SERVER_HELLO
            | SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS;
    }

    /* Create a client side custom extension */
    if (tst == 0) {
        if (!TEST_true(SSL_CTX_add_client_custom_ext(cctx, TEST_EXT_TYPE1,
                old_add_cb, old_free_cb,
                &client, old_parse_cb,
                &client)))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_add_custom_ext(cctx, TEST_EXT_TYPE1, context,
                new_add_cb, new_free_cb,
                &client, new_parse_cb, &client)))
            goto end;
    }

    /* Should not be able to add duplicates */
    if (!TEST_false(SSL_CTX_add_client_custom_ext(cctx, TEST_EXT_TYPE1,
            old_add_cb, old_free_cb,
            &client, old_parse_cb,
            &client))
        || !TEST_false(SSL_CTX_add_custom_ext(cctx, TEST_EXT_TYPE1,
            context, new_add_cb,
            new_free_cb, &client,
            new_parse_cb, &client)))
        goto end;

    /* Create a server side custom extension */
    if (tst == 0) {
        if (!TEST_true(SSL_CTX_add_server_custom_ext(sctx, TEST_EXT_TYPE1,
                old_add_cb, old_free_cb,
                &server, old_parse_cb,
                &server)))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_add_custom_ext(sctx, TEST_EXT_TYPE1, context,
                new_add_cb, new_free_cb,
                &server, new_parse_cb, &server)))
            goto end;
        if (sctx2 != NULL
            && !TEST_true(SSL_CTX_add_custom_ext(sctx2, TEST_EXT_TYPE1,
                context, new_add_cb,
                new_free_cb, &server,
                new_parse_cb, &server)))
            goto end;
    }

    /* Should not be able to add duplicates */
    if (!TEST_false(SSL_CTX_add_server_custom_ext(sctx, TEST_EXT_TYPE1,
            old_add_cb, old_free_cb,
            &server, old_parse_cb,
            &server))
        || !TEST_false(SSL_CTX_add_custom_ext(sctx, TEST_EXT_TYPE1,
            context, new_add_cb,
            new_free_cb, &server,
            new_parse_cb, &server)))
        goto end;

    if (tst == 2) {
        /* Set up SNI */
        if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx, sni_cb))
            || !TEST_true(SSL_CTX_set_tlsext_servername_arg(sctx, sctx2)))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (tst == 0) {
        if (clntaddoldcb != 1
            || clntparseoldcb != 1
            || srvaddoldcb != 1
            || srvparseoldcb != 1)
            goto end;
    } else if (tst == 1 || tst == 2 || tst == 3) {
        if (clntaddnewcb != 1
            || clntparsenewcb != 1
            || srvaddnewcb != 1
            || srvparsenewcb != 1
            || (tst != 2 && snicb != 0)
            || (tst == 2 && snicb != 1))
            goto end;
    } else if (tst == 5) {
        if (clntaddnewcb != 1
            || clntparsenewcb != 1
            || srvaddnewcb != 1
            || srvparsenewcb != 1)
            goto end;
    } else {
        /* In this case there 2 NewSessionTicket messages created */
        if (clntaddnewcb != 1
            || clntparsenewcb != 5
            || srvaddnewcb != 5
            || srvparsenewcb != 1)
            goto end;
    }

    sess = SSL_get1_session(clientssl);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    if (tst == 3 || tst == 5) {
        /* We don't bother with the resumption aspects for these tests */
        testresult = 1;
        goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /*
     * For a resumed session we expect to add the ClientHello extension. For the
     * old style callbacks we ignore it on the server side because they set
     * SSL_EXT_IGNORE_ON_RESUMPTION. The new style callbacks do not ignore
     * them.
     */
    if (tst == 0) {
        if (clntaddoldcb != 2
            || clntparseoldcb != 1
            || srvaddoldcb != 1
            || srvparseoldcb != 1)
            goto end;
    } else if (tst == 1 || tst == 2 || tst == 3) {
        if (clntaddnewcb != 2
            || clntparsenewcb != 2
            || srvaddnewcb != 2
            || srvparsenewcb != 2)
            goto end;
    } else {
        /*
         * No Certificate message extensions in the resumption handshake,
         * 2 NewSessionTickets in the initial handshake, 1 in the resumption
         */
        if (clntaddnewcb != 2
            || clntparsenewcb != 8
            || srvaddnewcb != 8
            || srvparsenewcb != 2)
            goto end;
    }

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx2);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#ifndef OSSL_NO_USABLE_TLS1_3
/*
 * A "tls_cert_with_extern_psk" handshake uses a PSK, but it is an initial
 * handshake with certificate-based authentication rather than a resumption.
 * So custom extensions with SSL_EXT_IGNORE_ON_RESUMPTION must still be
 * processed, and only be ignored once the session is actually resumed. The
 * extension itself is handled internally, so it can't be a custom extension.
 */
static int test_cert_with_extern_psk_custom_ext(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    char *rootcert = NULL;
    static int server = 1;
    static int client = 0;
    const unsigned int context = SSL_EXT_CLIENT_HELLO
        | SSL_EXT_TLS1_3_SERVER_HELLO
        | SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS
        | SSL_EXT_TLS1_3_CERTIFICATE
        | SSL_EXT_IGNORE_ON_RESUMPTION;
    int testresult = 0;

    clntaddnewcb = clntparsenewcb = srvaddnewcb = srvparsenewcb = 0;

    if (!TEST_ptr(rootcert = test_mk_file_path(certsdir, "rootcert.pem"))
        || !TEST_true(setup_cert_with_extern_psk_test(&sctx, &cctx, rootcert, 0))
        || !TEST_true(SSL_extension_supported(TLSEXT_TYPE_cert_with_extern_psk))
        || !TEST_false(SSL_CTX_add_custom_ext(cctx,
            TLSEXT_TYPE_cert_with_extern_psk, context,
            new_add_cb, new_free_cb,
            &client, new_parse_cb, &client))
        || !TEST_true(SSL_CTX_add_custom_ext(cctx, TEST_EXT_TYPE1, context,
            new_add_cb, new_free_cb,
            &client, new_parse_cb, &client))
        || !TEST_true(SSL_CTX_add_custom_ext(sctx, TEST_EXT_TYPE1, context,
            new_add_cb, new_free_cb,
            &server, new_parse_cb, &server)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_CERT_WITH_EXTERN_PSK);
    SSL_CTX_set_options(sctx, SSL_OP_CERT_WITH_EXTERN_PSK);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    clientpsk = create_a_psk(clientssl, SHA256_DIGEST_LENGTH);
    if (!TEST_ptr(clientpsk) || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
        goto end;
    serverpsk = clientpsk;

    /* The extension is in the ClientHello, ServerHello, EE and Certificate */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_true(SSL_cert_with_extern_psk_negotiated(serverssl))
        || !TEST_int_eq(clntaddnewcb, 1)
        || !TEST_int_eq(srvparsenewcb, 1)
        || !TEST_int_eq(srvaddnewcb, 3)
        || !TEST_int_eq(clntparsenewcb, 3)
        || !TEST_ptr(sess = SSL_get1_session(clientssl)))
        goto end;
    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /*
     * When resuming, the client still sends the extension, but the server
     * ignores it.
     */
    use_session_cb_cnt = find_session_cb_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(clientssl))
        || !TEST_false(SSL_cert_with_extern_psk_negotiated(serverssl))
        || !TEST_int_eq(clntaddnewcb, 2)
        || !TEST_int_eq(srvparsenewcb, 1)
        || !TEST_int_eq(srvaddnewcb, 3)
        || !TEST_int_eq(clntparsenewcb, 3))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(rootcert);
    return testresult;
}
#endif /* OSSL_NO_USABLE_TLS1_3 */

#if (!defined(OPENSSL_NO_TLS1_2) && !defined(OSSL_NO_USABLE_TLS1_3)) \
    || (!defined(OPENSSL_NO_DTLS1_2) && !defined(OSSL_NO_USABLE_DTLS1_3))

#define SYNTHV1CONTEXT (SSL_EXT_TLS1_2_AND_BELOW_ONLY \
    | SSL_EXT_CLIENT_HELLO                            \
    | SSL_EXT_TLS1_2_SERVER_HELLO                     \
    | SSL_EXT_IGNORE_ON_RESUMPTION)

#define TLS13CONTEXT (SSL_EXT_TLS1_3_CERTIFICATE \
    | SSL_EXT_TLS1_2_SERVER_HELLO                \
    | SSL_EXT_CLIENT_HELLO)

#define SERVERINFO_CUSTOM                                 \
    0x00, (char)TLSEXT_TYPE_signed_certificate_timestamp, \
        0x00, 0x03,                                       \
        0x04, 0x05, 0x06

static const unsigned char serverinfo_custom_tls13[] = {
    0x00, 0x00, (TLS13CONTEXT >> 8) & 0xff, TLS13CONTEXT & 0xff,
    SERVERINFO_CUSTOM
};
static const unsigned char serverinfo_custom_v2[] = {
    0x00, 0x00, (SYNTHV1CONTEXT >> 8) & 0xff, SYNTHV1CONTEXT & 0xff,
    SERVERINFO_CUSTOM
};
static const unsigned char serverinfo_custom_v1[] = {
    SERVERINFO_CUSTOM
};
static const size_t serverinfo_custom_tls13_len = sizeof(serverinfo_custom_tls13);
static const size_t serverinfo_custom_v2_len = sizeof(serverinfo_custom_v2);
static const size_t serverinfo_custom_v1_len = sizeof(serverinfo_custom_v1);

static int serverinfo_custom_parse_cb(SSL *s, unsigned int ext_type,
    unsigned int context,
    const unsigned char *in,
    size_t inlen, X509 *x,
    size_t chainidx, int *al,
    void *parse_arg)
{
    const size_t len = serverinfo_custom_v1_len;
    const unsigned char *si = &serverinfo_custom_v1[len - 3];
    int *p_cb_result = (int *)parse_arg;
    *p_cb_result = TEST_mem_eq(in, inlen, si, 3);
    return 1;
}

static int test_serverinfo_custom(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    int cb_result = 0;

    /*
     * Following variables are set in the switch statement
     *  according to the test iteration.
     * Default values do not make much sense: test would fail with them.
     */
    int serverinfo_version = 0;
    int protocol_version = 0;
    unsigned int extension_context = 0;
    const unsigned char *si = NULL;
    size_t si_len = 0;

    const int call_use_serverinfo_ex = idx > 0;
    const SSL_METHOD *smeth, *cmeth;
    int testdtls = idx >= 4;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        idx -= 4;

#if defined(OPENSSL_NO_DTLS1_2) || defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLSv1.2 or DTLSv1.3 are disabled");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();

#if defined(OPENSSL_NO_TLS1_2) || defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLSv1.2 or TLSv1.3 are disabled");
        goto end;
#endif
    }

    switch (idx) {
    case 0: /* FALLTHROUGH */
    case 1:
        serverinfo_version = SSL_SERVERINFOV1;
        protocol_version = testdtls ? DTLS1_2_VERSION : TLS1_2_VERSION;
        extension_context = SYNTHV1CONTEXT;
        si = serverinfo_custom_v1;
        si_len = serverinfo_custom_v1_len;
        break;
    case 2:
        serverinfo_version = SSL_SERVERINFOV2;
        protocol_version = testdtls ? DTLS1_2_VERSION : TLS1_2_VERSION;
        extension_context = SYNTHV1CONTEXT;
        si = serverinfo_custom_v2;
        si_len = serverinfo_custom_v2_len;
        break;
    case 3:
        serverinfo_version = SSL_SERVERINFOV2;
        protocol_version = testdtls ? DTLS1_3_VERSION : TLS1_3_VERSION;
        extension_context = TLS13CONTEXT;
        si = serverinfo_custom_tls13;
        si_len = serverinfo_custom_tls13_len;
        break;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth,
            protocol_version,
            protocol_version,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (call_use_serverinfo_ex) {
        if (!TEST_true(SSL_CTX_use_serverinfo_ex(sctx, serverinfo_version,
                si, si_len)))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_use_serverinfo(sctx, si, si_len)))
            goto end;
    }

    if (!TEST_true(SSL_CTX_add_custom_ext(cctx, TLSEXT_TYPE_signed_certificate_timestamp,
            extension_context,
            NULL, NULL, NULL,
            serverinfo_custom_parse_cb,
            &cb_result))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_do_handshake(clientssl), 1))
        goto end;

    if (!TEST_true(cb_result))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif

/*
 * Test that SSL_export_keying_material() produces expected results. There are
 * no test vectors so all we do is test that both sides of the communication
 * produce the same results for different protocol versions.
 */
#define SMALL_LABEL_LEN 10
#define LONG_LABEL_LEN 249
static int test_export_key_mat(int tst)
{
    int testresult = 0;
    SSL_CTX *cctx = NULL, *sctx = NULL, *sctx2 = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    const char label[LONG_LABEL_LEN + 1] = "test label";
    const unsigned char context[] = "context";
    const unsigned char *emptycontext = NULL;
    unsigned char longcontext[1280];
    int test_longcontext = fips_provider_version_ge(libctx, 3, 3, 0);
    unsigned char ckeymat1[80], ckeymat2[80], ckeymat3[80], ckeymat4[80];
    unsigned char skeymat1[80], skeymat2[80], skeymat3[80], skeymat4[80];
    size_t labellen;
    const int protocols[] = {
        TLS1_VERSION,
        TLS1_1_VERSION,
        TLS1_2_VERSION,
        TLS1_3_VERSION,
        TLS1_3_VERSION,
        TLS1_3_VERSION
    };

#ifdef OPENSSL_NO_TLS1
    if (tst == 0)
        return 1;
#endif
#ifdef OPENSSL_NO_TLS1_1
    if (tst == 1)
        return 1;
#endif
    if (is_fips && (tst == 0 || tst == 1))
        return 1;
#ifdef OPENSSL_NO_TLS1_2
    if (tst == 2)
        return 1;
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (tst >= 3)
        return 1;
#endif
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    OPENSSL_assert(tst >= 0 && (size_t)tst < OSSL_NELEM(protocols));
    SSL_CTX_set_max_proto_version(cctx, protocols[tst]);
    SSL_CTX_set_min_proto_version(cctx, protocols[tst]);
    if ((protocols[tst] < TLS1_2_VERSION)
        && (!SSL_CTX_set_cipher_list(cctx, "default:@seclevel=0")
            || !SSL_CTX_set_cipher_list(sctx, "DEFAULT:@SECLEVEL=0")))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    /*
     * Premature call of SSL_export_keying_material should just fail.
     */
    if (!TEST_int_le(SSL_export_keying_material(clientssl, ckeymat1,
                         sizeof(ckeymat1), label,
                         SMALL_LABEL_LEN + 1, context,
                         sizeof(context) - 1, 1),
            0))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (tst == 5) {
        /*
         * TLSv1.3 imposes a maximum label len of 249 bytes. Check we fail if we
         * go over that.
         */
        if (!TEST_int_le(SSL_export_keying_material(clientssl, ckeymat1,
                             sizeof(ckeymat1), label,
                             LONG_LABEL_LEN + 1, context,
                             sizeof(context) - 1, 1),
                0))
            goto end;

        testresult = 1;
        goto end;
    } else if (tst == 4) {
        labellen = LONG_LABEL_LEN;
    } else {
        labellen = SMALL_LABEL_LEN;
    }

    memset(longcontext, 1, sizeof(longcontext));

    if (!TEST_int_eq(SSL_export_keying_material(clientssl, ckeymat1,
                         sizeof(ckeymat1), label,
                         labellen, context,
                         sizeof(context) - 1, 1),
            1)
        || !TEST_int_eq(SSL_export_keying_material(clientssl, ckeymat2,
                            sizeof(ckeymat2), label,
                            labellen,
                            emptycontext,
                            0, 1),
            1)
        || !TEST_int_eq(SSL_export_keying_material(clientssl, ckeymat3,
                            sizeof(ckeymat3), label,
                            labellen,
                            NULL, 0, 0),
            1)
        || (test_longcontext
            && !TEST_int_eq(SSL_export_keying_material(clientssl,
                                ckeymat4,
                                sizeof(ckeymat4), label,
                                labellen,
                                longcontext,
                                sizeof(longcontext), 1),
                1))
        || !TEST_int_eq(SSL_export_keying_material(serverssl, skeymat1,
                            sizeof(skeymat1), label,
                            labellen,
                            context,
                            sizeof(context) - 1, 1),
            1)
        || !TEST_int_eq(SSL_export_keying_material(serverssl, skeymat2,
                            sizeof(skeymat2), label,
                            labellen,
                            emptycontext,
                            0, 1),
            1)
        || !TEST_int_eq(SSL_export_keying_material(serverssl, skeymat3,
                            sizeof(skeymat3), label,
                            labellen,
                            NULL, 0, 0),
            1)
        || (test_longcontext
            && !TEST_int_eq(SSL_export_keying_material(serverssl, skeymat4,
                                sizeof(skeymat4), label,
                                labellen,
                                longcontext,
                                sizeof(longcontext), 1),
                1))
        /*
         * Check that both sides created the same key material with the
         * same context.
         */
        || !TEST_mem_eq(ckeymat1, sizeof(ckeymat1), skeymat1,
            sizeof(skeymat1))
        /*
         * Check that both sides created the same key material with an
         * empty context.
         */
        || !TEST_mem_eq(ckeymat2, sizeof(ckeymat2), skeymat2,
            sizeof(skeymat2))
        /*
         * Check that both sides created the same key material without a
         * context.
         */
        || !TEST_mem_eq(ckeymat3, sizeof(ckeymat3), skeymat3,
            sizeof(skeymat3))
        /*
         * Check that both sides created the same key material with a
         * long context.
         */
        || (test_longcontext
            && !TEST_mem_eq(ckeymat4, sizeof(ckeymat4), skeymat4,
                sizeof(skeymat4)))
        /* Different contexts should produce different results */
        || !TEST_mem_ne(ckeymat1, sizeof(ckeymat1), ckeymat2,
            sizeof(ckeymat2)))
        goto end;

    /*
     * Check that an empty context and no context produce different results in
     * protocols less than TLSv1.3. In TLSv1.3 they should be the same.
     */
    if ((tst < 3 && !TEST_mem_ne(ckeymat2, sizeof(ckeymat2), ckeymat3, sizeof(ckeymat3)))
        || (tst >= 3 && !TEST_mem_eq(ckeymat2, sizeof(ckeymat2), ckeymat3, sizeof(ckeymat3))))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx2);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
/*
 * Test that SSL_export_keying_material_early() produces expected
 * results. There are no test vectors so all we do is test that both
 * sides of the communication produce the same results for different
 * protocol versions.
 */
static int test_export_key_mat_early(int idx)
{
    static const char label[] = "test label";
    static const unsigned char context[] = "context";
    int testresult = 0;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *sess = NULL;
    const unsigned char *emptycontext = NULL;
    unsigned char ckeymat1[80], ckeymat2[80];
    unsigned char skeymat1[80], skeymat2[80];
    unsigned char buf[1];
    size_t readbytes, written;
    int testdtls = idx >= 3;

    if (testdtls) {
        idx -= 3;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
    }

    if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl, &serverssl,
            &sess, idx, SHA384_DIGEST_LENGTH, testdtls)))
        goto end;

    /* Here writing 0 length early data is enough. */
    if (!TEST_true(SSL_write_early_data(clientssl, NULL, 0, &written))
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_ERROR)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl),
            SSL_EARLY_DATA_ACCEPTED))
        goto end;

    if (!TEST_int_eq(SSL_export_keying_material_early(
                         clientssl, ckeymat1, sizeof(ckeymat1), label,
                         sizeof(label) - 1, context, sizeof(context) - 1),
            1)
        || !TEST_int_eq(SSL_export_keying_material_early(
                            clientssl, ckeymat2, sizeof(ckeymat2), label,
                            sizeof(label) - 1, emptycontext, 0),
            1)
        || !TEST_int_eq(SSL_export_keying_material_early(
                            serverssl, skeymat1, sizeof(skeymat1), label,
                            sizeof(label) - 1, context, sizeof(context) - 1),
            1)
        || !TEST_int_eq(SSL_export_keying_material_early(
                            serverssl, skeymat2, sizeof(skeymat2), label,
                            sizeof(label) - 1, emptycontext, 0),
            1)
        /*
         * Check that both sides created the same key material with the
         * same context.
         */
        || !TEST_mem_eq(ckeymat1, sizeof(ckeymat1), skeymat1,
            sizeof(skeymat1))
        /*
         * Check that both sides created the same key material with an
         * empty context.
         */
        || !TEST_mem_eq(ckeymat2, sizeof(ckeymat2), skeymat2,
            sizeof(skeymat2))
        /* Different contexts should produce different results */
        || !TEST_mem_ne(ckeymat1, sizeof(ckeymat1), ckeymat2,
            sizeof(ckeymat2)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#define NUM_KEY_UPDATE_MESSAGES 40
/*
 * Test KeyUpdate.
 */
static int test_key_update(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, i, j;
    char buf[20];
    static char *mess = "A test message";
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 1;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_3_VERSION;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_3_VERSION;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    for (j = 0; j < 2; j++) {
        /* Send lots of KeyUpdate messages */
        for (i = 0; i < NUM_KEY_UPDATE_MESSAGES; i++) {
            if (!TEST_true(SSL_key_update(clientssl,
                    (j == 0)
                        ? SSL_KEY_UPDATE_NOT_REQUESTED
                        : SSL_KEY_UPDATE_REQUESTED))
                || !TEST_true(SSL_do_handshake(clientssl)))
                goto end;

            if (testdtls) {
                /*
                 * For DTLS1.3 we need to call the server side too since
                 * he needs to send an ACK and client has to process that ACK
                 *
                 * For SSL_KEY_UPDATE_REQUESTED after loop 0
                 * the server read will result in sending the prior
                 * key update. So, unlike the TLS test, for DTLS
                 * we cannot wait until all 40 messages have been
                 * queued. Therefore for DTLS we will clean things
                 * up before the write/reads below.
                 * If we do not let the server send its key update
                 * then it will not be able to send the ACK from
                 * the client update and then the client will
                 * not be able to send the next key update because it
                 * is waiting on an ACK.
                 */
                if (!TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)), -1))
                    goto end;

                /*
                 * DTLS 1.3 Client will read the ACK message
                 */
                if (!TEST_int_eq(SSL_read(clientssl, buf, sizeof(buf)), -1))
                    goto end;

                /*
                 * If DTLS1.3 Server needs to send a Key Update back
                 * it needs to make a do_handshake call too
                 */
                if (j == 1) {
                    if (!TEST_int_eq(SSL_write(serverssl, mess, (int)strlen(mess)), -1))
                        goto end;

                    /*
                     * Client needs to read the servers key update and send an ACK
                     */
                    if (!TEST_int_eq(SSL_read(clientssl, buf, sizeof(buf)), -1))
                        goto end;

                    /*
                     * The server needs to read the ACK
                     */
                    if (!TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)), -1))
                        goto end;
                }
            }
        }

        /* Check that sending and receiving app data is ok */
        if (!TEST_int_eq(SSL_write(clientssl, mess, (int)strlen(mess)), (int)strlen(mess))
            || !TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)),
                (int)strlen(mess)))
            goto end;

        if (!TEST_int_eq(SSL_write(serverssl, mess, (int)strlen(mess)), (int)strlen(mess))
            || !TEST_int_eq(SSL_read(clientssl, buf, sizeof(buf)),
                (int)strlen(mess)))
            goto end;
    }

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test we can handle a KeyUpdate (update requested) message while
 * write data is pending in peer.
 * Test 0: Client sends KeyUpdate while Server is writing
 * Test 1: Server sends KeyUpdate while Client is writing
 */
static int test_key_update_peer_in_write(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char buf[20];
    static char *mess = "A test message";
    BIO *bretry = BIO_new(bio_s_always_retry());
    BIO *tmp = NULL;
    SSL *peerupdate = NULL, *peerwrite = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 2;
    int expected_update_result = 1;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_3_VERSION;
        idx -= 2;

#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_3_VERSION;
    }

    if (!TEST_ptr(bretry)
        || !TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    peerupdate = idx == 0 ? clientssl : serverssl;
    peerwrite = idx == 0 ? serverssl : clientssl;

    /*
     * DTLS 1.3 if the client sends the key update it will return -1
     * since it is waiting for an ACK from the server.
     */
    if (testdtls) {
        size_t bytes_read = 0;

        /*
         * For DTLS1.3 the server needs to read the NewSessionTicket
         * ack from the client before it can process the KeyUpdate
         * message from down below.
         */
        if (idx == 1)
            if (!TEST_false(SSL_read_ex(serverssl, buf, sizeof(buf), &bytes_read))
                || !TEST_size_t_eq(bytes_read, 0))
                goto end;

        /*
         * Expected update result is -1 for the peerupdate will be
         * waiting for an ACK from the other side.
         */
        expected_update_result = -1;
    }

    if (!TEST_true(SSL_key_update(peerupdate, SSL_KEY_UPDATE_REQUESTED))
        || !TEST_int_eq(SSL_do_handshake(peerupdate), expected_update_result))
        goto end;

    /* Swap the writing endpoint's write BIO to force a retry */
    tmp = SSL_get_wbio(peerwrite);
    if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(peerwrite, bretry);
    bretry = NULL;

    /* Write data that we know will fail with SSL_ERROR_WANT_WRITE */
    if (!TEST_int_eq(SSL_write(peerwrite, mess, (int)strlen(mess)), -1)
        || !TEST_int_eq(SSL_get_error(peerwrite, 0), SSL_ERROR_WANT_WRITE)
        || !TEST_true(SSL_want_write(peerwrite))
        || !TEST_true(SSL_net_write_desired(peerwrite)))
        goto end;

    /* Reinstate the original writing endpoint's write BIO */
    SSL_set0_wbio(peerwrite, tmp);
    tmp = NULL;

    /* Now read some data - we will read the key update */
    if (!TEST_int_eq(SSL_read(peerwrite, buf, sizeof(buf)), -1)
        || !TEST_int_eq(SSL_get_error(peerwrite, 0), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_want_read(peerwrite))
        || !TEST_true(SSL_net_read_desired(peerwrite)))
        goto end;

    if (testdtls) {
        /*
         * The peer write just sent an Key Update message
         * it is waiting to get an ACK and cannot write
         * until it receives an ACK.
         */
        if (!TEST_int_eq(SSL_read(peerupdate, buf, sizeof(buf)), -1))
            goto end;

        /*
         * The peerwrite needs to construct its key update
         */
        if (!TEST_int_eq(SSL_write(peerwrite, mess, (int)strlen(mess)), -1))
            goto end;

        /*
         * The peerupdate needs to ack the key update sent by
         * the peerwrite.
         *
         * If this doesn't happen in the SSL_write below it will
         * fail for the peerwrite is waiting on an ACK.
         */
        if (!TEST_int_eq(SSL_read(peerupdate, buf, sizeof(buf)), -1))
            goto end;
    }

    /*
     * Complete the write we started previously and read it from the other
     * endpoint
     */
    if (!TEST_int_eq(SSL_write(peerwrite, mess, (int)strlen(mess)), (int)strlen(mess))
        || !TEST_int_eq(SSL_read(peerupdate, buf, sizeof(buf)), (int)strlen(mess)))
        goto end;

    /* Write more data to ensure we send the KeyUpdate message back */
    if (!TEST_int_eq(SSL_write(peerwrite, mess, (int)strlen(mess)), (int)strlen(mess))
        || !TEST_int_eq(SSL_read(peerupdate, buf, sizeof(buf)), (int)strlen(mess)))
        goto end;

    if (!TEST_false(SSL_net_read_desired(peerwrite))
        || !TEST_false(SSL_net_write_desired(peerwrite))
        || !TEST_int_eq(SSL_want(peerwrite), SSL_NOTHING))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free(bretry);
    BIO_free(tmp);

    return testresult;
}

/*
 * Test we can handle a KeyUpdate (update requested) message while
 * peer read data is pending after peer accepted keyupdate(the msg header
 * had been read 5 bytes).
 * Test 0: Client sends KeyUpdate while Server is reading
 * Test 1: Server sends KeyUpdate while Client is reading
 */
static int test_key_update_peer_in_read(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char prbuf[515], lwbuf[515] = { 0 };
    static char *mess = "A test message";
    BIO *lbio = NULL, *pbio = NULL;
    SSL *local = NULL, *peer = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 2;
    int bio_size = 512;
    int dtls_max_size = 495; /* bio_size - DTLS1.3 Header (5 bytes) - DTLS1.3 ACK - buffer */

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_3_VERSION;
        idx -= 2;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_3_VERSION;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /* Process the session ticket ACKs before starting a KeyUpdate. */
    if (testdtls
        && !TEST_int_eq(SSL_read(serverssl, prbuf, sizeof(prbuf)), -1))
        goto end;

    local = idx == 0 ? clientssl : serverssl;
    peer = idx == 0 ? serverssl : clientssl;

    if (!testdtls) {
        if (!TEST_int_eq(BIO_new_bio_pair(&lbio, bio_size, &pbio, bio_size), 1))
            goto end;
    } else {
#if !defined(OSSL_NO_USABLE_DTLS1_3)
        if (!TEST_int_eq(BIO_new_bio_dgram_pair(&lbio, bio_size, &pbio, bio_size), 1))
            goto end;
#endif
    }

    SSL_set_bio(local, lbio, lbio);
    SSL_set_bio(peer, pbio, pbio);

    if (testdtls) {
        /*
         * DTLS 1.3 will return a SSL_ERROR_WANT_READ for the client wants
         * to read an ACK to its KeyUpdate message.
         */
        if (!TEST_true(SSL_key_update(local, SSL_KEY_UPDATE_REQUESTED))
            || !TEST_int_eq(SSL_write(local, lwbuf, sizeof(lwbuf)), -1)
            || !TEST_int_eq(SSL_get_error(local, -1), SSL_ERROR_WANT_READ))
            goto end;

        /*
         * first read keyupdate msg in peer
         * then read appdata that we know will fail with SSL_ERROR_WANT_READ
         */
        if (!TEST_int_eq(SSL_read(peer, prbuf, sizeof(prbuf)), -1)
            || !TEST_int_eq(SSL_get_error(peer, -1), SSL_ERROR_WANT_READ))
            goto end;

        /*
         * For DTLS1.3 the peer now needs to write to send out
         * its key update message.
         *
         * It will send an SSL_ERROR_WANT_READ since it is waiting
         * for an ACK from the other side.
         */
        /* Now write some data in peer - we will write the key update */
        if (!TEST_int_eq(SSL_write(peer, mess, (int)strlen(mess)), -1)
            || !TEST_int_eq(SSL_get_error(peer, -1), SSL_ERROR_WANT_READ))
            goto end;

        /*
         * Local needs to read the ACK and respond to the Key Update and
         * it will send out the ACK to the key update.
         */
        if (!TEST_int_eq(SSL_read(local, prbuf, sizeof(prbuf)), -1)
            || !TEST_int_eq(SSL_get_error(local, -1), SSL_ERROR_WANT_READ))
            goto end;

        if (!TEST_int_eq(SSL_write(local, lwbuf, dtls_max_size), dtls_max_size)
            || !TEST_int_eq(SSL_read(peer, prbuf, sizeof(prbuf)), dtls_max_size))
            goto end;

        /* check that sending and receiving appdata ok */
        if (!TEST_int_eq(SSL_write(local, mess, (int)strlen(mess)), (int)strlen(mess))
            || !TEST_int_eq(SSL_read(peer, prbuf, sizeof(prbuf)), (int)strlen(mess)))
            goto end;
    } else {
        /*
         * we first write keyupdate msg then appdata in local
         * write data in local will fail with SSL_ERROR_WANT_WRITE,because
         * lwbuf app data msg size + key updata msg size > 512(the size of
         * the bio pair buffer)
         */
        if (!TEST_true(SSL_key_update(local, SSL_KEY_UPDATE_REQUESTED))
            || !TEST_int_eq(SSL_write(local, lwbuf, sizeof(lwbuf)), -1)
            || !TEST_int_eq(SSL_get_error(local, -1), SSL_ERROR_WANT_WRITE))
            goto end;

        /*
         * first read keyupdate msg in peer in peer
         * then read appdata that we know will fail with SSL_ERROR_WANT_READ
         */
        if (!TEST_int_eq(SSL_read(peer, prbuf, sizeof(prbuf)), -1)
            || !TEST_int_eq(SSL_get_error(peer, -1), SSL_ERROR_WANT_READ))
            goto end;

        /* Now write some data in peer - we will write the key update */
        if (!TEST_int_eq(SSL_write(peer, mess, (int)strlen(mess)), (int)strlen(mess)))
            goto end;

        /*
         * write data in local previously that we will complete
         * read data in peer previously that we will complete
         */
        if (!TEST_int_eq(SSL_write(local, lwbuf, sizeof(lwbuf)), sizeof(lwbuf))
            || !TEST_int_eq(SSL_read(peer, prbuf, sizeof(prbuf)), sizeof(prbuf)))
            goto end;

        /* check that sending and receiving appdata ok */
        if (!TEST_int_eq(SSL_write(local, mess, (int)strlen(mess)), (int)strlen(mess))
            || !TEST_int_eq(SSL_read(peer, prbuf, sizeof(prbuf)), (int)strlen(mess)))
            goto end;
    }

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test we can't send a KeyUpdate (update requested) message while
 * local write data is pending.
 * Test 0: Client sends KeyUpdate while Client is writing
 * Test 1: Server sends KeyUpdate while Server is writing
 */
static int test_key_update_local_in_write(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char buf[20];
    static char *mess = "A test message";
    BIO *bretry = BIO_new(bio_s_always_retry());
    BIO *tmp = NULL;
    SSL *local = NULL, *peer = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 2;
    int expected_do_handshake_result = testdtls ? -1 : 1;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = TLS1_3_VERSION;
        idx -= 2;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLSv1.3");
        goto end;
#endif
    } else {
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLSv1.3");
        goto end;
#endif
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_3_VERSION;
    }

    if (!TEST_ptr(bretry)
        || !TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    local = idx == 0 ? clientssl : serverssl;
    peer = idx == 0 ? serverssl : clientssl;

    /* Swap the writing endpoint's write BIO to force a retry */
    tmp = SSL_get_wbio(local);
    if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(local, bretry);
    bretry = NULL;

    /* write data in local will fail with SSL_ERROR_WANT_WRITE */
    if (!TEST_int_eq(SSL_write(local, mess, (int)strlen(mess)), -1)
        || !TEST_int_eq(SSL_get_error(local, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    /* Reinstate the original writing endpoint's write BIO */
    SSL_set0_wbio(local, tmp);
    tmp = NULL;

    /*
     * For DTLS1.3 the key update will succeed for it would
     * have just dropped the packet above
     */
    if (!testdtls)
        /* SSL_key_update will fail, because writing in local */
        if (!TEST_false(SSL_key_update(local, SSL_KEY_UPDATE_REQUESTED))
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()), SSL_R_BAD_WRITE_RETRY))
            goto end;

    ERR_clear_error();
    /* write data in local previously that we will complete */
    if (!TEST_int_eq(SSL_write(local, mess, (int)strlen(mess)), (int)strlen(mess)))
        goto end;

    /* SSL_key_update will succeed because there is no pending write data */
    if (!TEST_true(SSL_key_update(local, SSL_KEY_UPDATE_REQUESTED))
        || !TEST_int_eq(SSL_do_handshake(local), expected_do_handshake_result)
        || (testdtls && !TEST_int_eq(SSL_get_error(local, -1), SSL_ERROR_WANT_READ)))
        goto end;

    if (testdtls) {
        /*
         * So the local can write again down below the
         * peer needs to read the data and the Key Update
         * and send an ACK back to the local. Though
         * first we must read the right above and the
         * ACKS from the new session ticket.
         */
        if (!TEST_int_eq(SSL_read(peer, buf, sizeof(buf)), (int)strlen(mess)))
            goto end;

        /*
         * For DTLS1.3 the peer needs to read the key update
         * and send an ACK
         */
        if (!TEST_int_eq(SSL_read(peer, buf, sizeof(buf)), -1))
            goto end;

        /*
         * That read only scheduled the peer's reciprocal KeyUpdate; it
         * doesn't get constructed and sent until the peer is next entered.
         * local has nothing new to read yet -- it only reads the ACK of
         * its own original KeyUpdate here -- and that completes local's
         * own install, but does not produce anything new for the peer to
         * read in turn.
         */
        if (!TEST_int_eq(SSL_read(local, buf, sizeof(buf)), -1))
            goto end;

        /* This is what actually constructs and sends the reciprocal. */
        if (!TEST_int_eq(SSL_read(peer, buf, sizeof(buf)), -1))
            goto end;

        /*
         * The peer's reciprocal KeyUpdate is itself withheld from
         * completing until local acknowledges it. local must read it and
         * send that ACK before the peer's own deferred write-key install
         * can finish and it stops being parked waiting for it.
         */
        if (!TEST_int_eq(SSL_read(local, buf, sizeof(buf)), -1))
            goto end;

        /* Let the peer process that ACK and complete its own install. */
        if (!TEST_int_eq(SSL_read(peer, buf, sizeof(buf)), -1))
            goto end;
    }

    /*
     * we write some appdata in local
     * read data in peer - we will read the keyupdate msg
     */
    if (!TEST_int_eq(SSL_write(local, mess, (int)strlen(mess)), (int)strlen(mess))
        || !TEST_int_eq(SSL_read(peer, buf, sizeof(buf)), (int)strlen(mess)))
        goto end;

    if (testdtls) {
        /*
         * Both sides' KeyUpdates are now fully installed (see above), so
         * this is now just an ordinary write/read -- unlike local's first
         * write back when the peer's reciprocal KeyUpdate still needed to
         * be triggered and flushed as a side effect of it.
         */
        if (!TEST_int_eq(SSL_write(peer, mess, (int)strlen(mess)), (int)strlen(mess))
            || !TEST_int_eq(SSL_read(local, buf, sizeof(buf)), (int)strlen(mess)))
            goto end;
    }

    /* Write more peer more data to ensure we send the keyupdate message back */
    if (!TEST_int_eq(SSL_write(peer, mess, (int)strlen(mess)), (int)strlen(mess))
        || !TEST_int_eq(SSL_read(local, buf, sizeof(buf)), (int)strlen(mess)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free(bretry);
    BIO_free(tmp);

    return testresult;
}
#endif /* OSSL_NO_USABLE_TLS1_3 | OSSL_NO_USABLE_DTLS1_3 */

#if !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * Test we can handle a KeyUpdate (update requested) message while
 * local read data is pending(the msg header had been read 5 bytes).
 * Test 0: Client sends KeyUpdate while Client is reading
 * Test 1: Server sends KeyUpdate while Server is reading
 */
static int test_key_update_local_in_read(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char lrbuf[515], pwbuf[515] = { 0 }, prbuf[20];
    static char *mess = "A test message";
    BIO *lbio = NULL, *pbio = NULL;
    SSL *local = NULL, *peer = NULL;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION,
            0,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    local = tst == 0 ? clientssl : serverssl;
    peer = tst == 0 ? serverssl : clientssl;

    if (!TEST_int_eq(BIO_new_bio_pair(&lbio, 512, &pbio, 512), 1))
        goto end;

    SSL_set_bio(local, lbio, lbio);
    SSL_set_bio(peer, pbio, pbio);

    /* write app data in peer will fail with SSL_ERROR_WANT_WRITE */
    if (!TEST_int_eq(SSL_write(peer, pwbuf, sizeof(pwbuf)), -1)
        || !TEST_int_eq(SSL_get_error(peer, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    /* read appdata in local will fail with SSL_ERROR_WANT_READ */
    if (!TEST_int_eq(SSL_read(local, lrbuf, sizeof(lrbuf)), -1)
        || !TEST_int_eq(SSL_get_error(local, -1), SSL_ERROR_WANT_READ))
        goto end;

    /* SSL_do_handshake will send keyupdate msg */
    if (!TEST_true(SSL_key_update(local, SSL_KEY_UPDATE_REQUESTED))
        || !TEST_int_eq(SSL_do_handshake(local), 1))
        goto end;

    /*
     * write data in peer previously that we will complete
     * read data in local previously that we will complete
     */
    if (!TEST_int_eq(SSL_write(peer, pwbuf, sizeof(pwbuf)), sizeof(pwbuf))
        || !TEST_int_eq(SSL_read(local, lrbuf, sizeof(lrbuf)), sizeof(lrbuf)))
        goto end;

    /*
     * write data in local
     * read data in peer - we will read the key update
     */
    if (!TEST_int_eq(SSL_write(local, mess, (int)strlen(mess)), (int)strlen(mess))
        || !TEST_int_eq(SSL_read(peer, prbuf, sizeof(prbuf)), (int)strlen(mess)))
        goto end;

    /* Write more peer data to ensure we send the keyupdate message back */
    if (!TEST_int_eq(SSL_write(peer, mess, (int)strlen(mess)), (int)strlen(mess))
        || !TEST_int_eq(SSL_read(local, lrbuf, sizeof(lrbuf)), (int)strlen(mess)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* OSSL_NO_USABLE_TLS1_3 */

/*
 * Test clearing a connection via SSL_clear(), or resetting it via
 * SSL_set_connect_state()/SSL_set_accept_state()
 * Test 0: SSL_set_connect_state, TLSv1.3
 * Test 1: SSL_set_connect_state, TLSv1.2
 * Test 2: SSL_set_accept_state, TLSv1.3
 * Test 3: SSL_set_accept_state, TLSv1.2
 * Test 4: SSL_clear (client), TLSv1.3
 * Test 5: SSL_clear (client), TLSv1.2
 * Test 6: SSL_clear (server), TLSv1.3
 * Test 7: SSL_clear (server), TLSv1.2
 */
static int test_ssl_clear(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL *writer, *reader;
    int testresult = 0;
    int tls12test, servertest, cleartest;
    size_t written, readbytes;
    const char *msg = "Hello World";
    unsigned char buf[5];

    tls12test = idx & 1;
    idx >>= 1;
    servertest = idx & 1;
    idx >>= 1;
    cleartest = idx & 1;

#ifdef OPENSSL_NO_TLS1_2
    if (tls12test == 1)
        return TEST_skip("No TLSv1.2 in this build");
#endif

    /* Create an initial connection */
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey))
        || (tls12test
            && !TEST_true(SSL_CTX_set_max_proto_version(cctx,
                TLS1_2_VERSION)))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (servertest) {
        writer = clientssl;
        reader = serverssl;
    } else {
        writer = serverssl;
        reader = clientssl;
    }

    /* Write some data */
    if (!TEST_true(SSL_write_ex(writer, msg, strlen(msg), &written))
        || written != strlen(msg))
        goto end;

    /*
     * Read a partial record. The remaining buffered data should be cleared by
     * the subsequent clear/reset
     */
    if (!TEST_true(SSL_read_ex(reader, buf, sizeof(buf), &readbytes))
        || readbytes != sizeof(buf))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);

    /* Reset/clear one SSL object in order to reuse it. We free the other one */
    if (servertest) {
        if (cleartest) {
            if (!TEST_true(SSL_clear(serverssl)))
                goto end;
        } else {
            SSL_set_accept_state(serverssl);
        }
        SSL_free(clientssl);
        clientssl = NULL;
    } else {
        if (cleartest) {
            if (!TEST_true(SSL_clear(clientssl)))
                goto end;
        } else {
            SSL_set_connect_state(clientssl);
        }
        SSL_free(serverssl);
        serverssl = NULL;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(servertest || SSL_session_reused(clientssl)))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/* Parse CH and retrieve any MFL extension value if present */
static int get_MFL_from_client_hello(BIO *bio, int *mfl_codemfl_code)
{
    long len;
    unsigned char *data;
    PACKET pkt, pkt2, pkt3;
    unsigned int MFL_code = 0, type = 0;

    if (!TEST_uint_gt(len = BIO_get_mem_data(bio, (char **)&data), 0))
        goto end;

    memset(&pkt, 0, sizeof(pkt));
    memset(&pkt2, 0, sizeof(pkt2));
    memset(&pkt3, 0, sizeof(pkt3));

    if (!TEST_long_gt(len, 0)
        || !TEST_true(PACKET_buf_init(&pkt, data, len))
        /* Skip the record header */
        || !PACKET_forward(&pkt, SSL3_RT_HEADER_LENGTH)
        /* Skip the handshake message header */
        || !TEST_true(PACKET_forward(&pkt, SSL3_HM_HEADER_LENGTH))
        /* Skip client version and random */
        || !TEST_true(PACKET_forward(&pkt, CLIENT_VERSION_LEN + SSL3_RANDOM_SIZE))
        /* Skip session id */
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &pkt2))
        /* Skip ciphers */
        || !TEST_true(PACKET_get_length_prefixed_2(&pkt, &pkt2))
        /* Skip compression */
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &pkt2))
        /* Extensions len */
        || !TEST_true(PACKET_as_length_prefixed_2(&pkt, &pkt2)))
        goto end;

    /* Loop through all extensions */
    while (PACKET_remaining(&pkt2)) {
        if (!TEST_true(PACKET_get_net_2(&pkt2, &type))
            || !TEST_true(PACKET_get_length_prefixed_2(&pkt2, &pkt3)))
            goto end;

        if (type == TLSEXT_TYPE_max_fragment_length) {
            if (!TEST_size_t_ne(PACKET_remaining(&pkt3), 0)
                || !TEST_true(PACKET_get_1(&pkt3, &MFL_code)))
                goto end;

            *mfl_codemfl_code = MFL_code;
            return 1;
        }
    }

end:
    return 0;
}

/* Maximum-Fragment-Length TLS extension mode to test */
static const unsigned char max_fragment_len_test[] = {
    TLSEXT_max_fragment_length_512,
    TLSEXT_max_fragment_length_1024,
    TLSEXT_max_fragment_length_2048,
    TLSEXT_max_fragment_length_4096
};

static int test_max_fragment_len_ext(int idx_tst)
{
    SSL_CTX *ctx = NULL;
    SSL *con = NULL;
    int testresult = 0, MFL_mode = 0;
    BIO *rbio, *wbio;

    if (!TEST_true(create_ssl_ctx_pair(libctx, NULL, TLS_client_method(),
            TLS1_VERSION, 0, NULL, &ctx, NULL,
            NULL)))
        return 0;

    if (!TEST_true(SSL_CTX_set_tlsext_max_fragment_length(
            ctx, max_fragment_len_test[idx_tst])))
        goto end;

    con = SSL_new(ctx);
    if (!TEST_ptr(con))
        goto end;

    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (!TEST_ptr(rbio) || !TEST_ptr(wbio)) {
        BIO_free(rbio);
        BIO_free(wbio);
        goto end;
    }

    SSL_set_bio(con, rbio, wbio);

    if (!TEST_int_le(SSL_connect(con), 0)) {
        /* This shouldn't succeed because we don't have a server! */
        goto end;
    }

    if (!TEST_true(get_MFL_from_client_hello(wbio, &MFL_mode)))
        /* no MFL in client hello */
        goto end;
    if (!TEST_true(max_fragment_len_test[idx_tst] == MFL_mode))
        goto end;

    testresult = 1;

end:
    SSL_free(con);
    SSL_CTX_free(ctx);

    return testresult;
}

#ifndef OSSL_NO_USABLE_TLS1_3
static int test_pha_key_update(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        return 0;

    if (!TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION)))
        goto end;

    SSL_CTX_set_post_handshake_auth(cctx, 1);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    SSL_set_verify(serverssl, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(serverssl)))
        goto end;

    if (!TEST_true(SSL_key_update(clientssl, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;

    /* Start handshake on the server */
    if (!TEST_int_eq(SSL_do_handshake(serverssl), 1))
        goto end;

    /* Starts with SSL_connect(), but it's really just SSL_do_handshake() */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A post-handshake authentication request fails while an application data
 * write is pending retry, and succeeds once that write is completed.
 */
static int test_pha_local_in_write(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    static const char mess[] = "A test message";
    int messlen = (int)strlen(mess);
    BIO *bretry = BIO_new(bio_s_always_retry());
    BIO *tmp = NULL;
    char buf[20];
    int testresult = 0;

    if (!TEST_ptr(bretry)
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_post_handshake_auth(cctx, 1);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /* Swap the server's write BIO to force a retry */
    tmp = SSL_get_wbio(serverssl);
    if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(serverssl, bretry);
    bretry = NULL;

    if (!TEST_int_eq(SSL_write(serverssl, mess, messlen), -1)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    /* Reinstate the original write BIO */
    SSL_set0_wbio(serverssl, tmp);
    tmp = NULL;

    /* The request fails while the write is pending */
    SSL_set_verify(serverssl, SSL_VERIFY_PEER, NULL);
    if (!TEST_false(SSL_verify_client_post_handshake(serverssl))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()),
            SSL_R_BAD_WRITE_RETRY))
        goto end;
    ERR_clear_error();

    /* Once the write is completed, the request succeeds */
    if (!TEST_int_eq(SSL_write(serverssl, mess, messlen), messlen)
        || !TEST_true(SSL_verify_client_post_handshake(serverssl))
        || !TEST_int_eq(SSL_do_handshake(serverssl), 1))
        goto end;

    /* The client reads the data, then processes the request */
    if (!TEST_int_eq(SSL_read(clientssl, buf, sizeof(buf)), messlen)
        || !TEST_mem_eq(buf, messlen, mess, messlen)
        || !TEST_int_le(SSL_read(clientssl, buf, sizeof(buf)), 0))
        goto end;

    /* The server consumes the response, and the connection remains usable */
    if (!TEST_int_le(SSL_read(serverssl, buf, sizeof(buf)), 0)
        || !TEST_int_eq(SSL_write(clientssl, mess, messlen), messlen)
        || !TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)), messlen)
        || !TEST_mem_eq(buf, messlen, mess, messlen))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free(bretry);
    BIO_free(tmp);
    return testresult;
}
#endif

#if !defined(OPENSSL_NO_SRP) && !defined(OPENSSL_NO_TLS1_2)

static SRP_VBASE *vbase = NULL;

static int ssl_srp_cb(SSL *s, int *ad, void *arg)
{
    int ret = SSL3_AL_FATAL;
    char *username;
    SRP_user_pwd *user = NULL;

    username = SSL_get_srp_username(s);
    if (username == NULL) {
        *ad = SSL_AD_INTERNAL_ERROR;
        goto err;
    }

    user = SRP_VBASE_get1_by_user(vbase, username);
    if (user == NULL) {
        *ad = SSL_AD_INTERNAL_ERROR;
        goto err;
    }

    if (SSL_set_srp_server_param(s, user->N, user->g, user->s, user->v,
            user->info)
        <= 0) {
        *ad = SSL_AD_INTERNAL_ERROR;
        goto err;
    }

    ret = 0;

err:
    SRP_user_pwd_free(user);
    return ret;
}

static int create_new_vfile(char *userid, char *password, const char *filename)
{
    char *gNid = NULL;
    OPENSSL_STRING *row = OPENSSL_calloc(DB_NUMBER + 1, sizeof(*row));
    TXT_DB *db = NULL;
    int ret = 0;
    BIO *out = NULL, *dummy = BIO_new_mem_buf("", 0);
    size_t i;

    if (!TEST_ptr(dummy) || !TEST_ptr(row))
        goto end;

    gNid = SRP_create_verifier_ex(userid, password, &row[DB_srpsalt],
        &row[DB_srpverifier], NULL, NULL, libctx, NULL);
    if (!TEST_ptr(gNid))
        goto end;

    /*
     * The only way to create an empty TXT_DB is to provide a BIO with no data
     * in it!
     */
    db = TXT_DB_read(dummy, DB_NUMBER);
    if (!TEST_ptr(db))
        goto end;

    out = BIO_new_file(filename, "w");
    if (!TEST_ptr(out))
        goto end;

    row[DB_srpid] = OPENSSL_strdup(userid);
    row[DB_srptype] = OPENSSL_strdup("V");
    row[DB_srpgN] = OPENSSL_strdup(gNid);

    if (!TEST_ptr(row[DB_srpid])
        || !TEST_ptr(row[DB_srptype])
        || !TEST_ptr(row[DB_srpgN])
        || !TEST_true(TXT_DB_insert(db, row)))
        goto end;

    row = NULL;

    if (TXT_DB_write(out, db) <= 0)
        goto end;

    ret = 1;
end:
    if (row != NULL) {
        for (i = 0; i < DB_NUMBER; i++)
            OPENSSL_free(row[i]);
    }
    OPENSSL_free(row);
    BIO_free(dummy);
    BIO_free(out);
    TXT_DB_free(db);

    return ret;
}

static int create_new_vbase(char *userid, char *password)
{
    BIGNUM *verifier = NULL, *salt = NULL;
    const SRP_gN *lgN = NULL;
    SRP_user_pwd *user_pwd = NULL;
    int ret = 0;

    lgN = SRP_get_default_gN(NULL);
    if (!TEST_ptr(lgN))
        goto end;

    if (!TEST_true(SRP_create_verifier_BN_ex(userid, password, &salt, &verifier,
            lgN->N, lgN->g, libctx, NULL)))
        goto end;

    user_pwd = OPENSSL_zalloc(sizeof(*user_pwd));
    if (!TEST_ptr(user_pwd))
        goto end;

    user_pwd->N = lgN->N;
    user_pwd->g = lgN->g;
    user_pwd->id = OPENSSL_strdup(userid);
    if (!TEST_ptr(user_pwd->id))
        goto end;

    user_pwd->v = verifier;
    user_pwd->s = salt;
    verifier = salt = NULL;

    if (sk_SRP_user_pwd_insert(vbase->users_pwd, user_pwd, 0) == 0)
        goto end;
    user_pwd = NULL;

    ret = 1;
end:
    SRP_user_pwd_free(user_pwd);
    BN_free(salt);
    BN_free(verifier);

    return ret;
}

/*
 * SRP tests
 *
 * Test 0: Simple successful SRP connection, new vbase
 * Test 1: Connection failure due to bad password, new vbase
 * Test 2: Simple successful SRP connection, vbase loaded from existing file
 * Test 3: Connection failure due to bad password, vbase loaded from existing
 *         file
 * Test 4: Simple successful SRP connection, vbase loaded from new file
 * Test 5: Connection failure due to bad password, vbase loaded from new file
 */
static int test_srp(int tst)
{
    char *userid = "test", *password = "password", *tstsrpfile;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int ret, testresult = 0;

    vbase = SRP_VBASE_new(NULL);
    if (!TEST_ptr(vbase))
        goto end;

    if (tst == 0 || tst == 1) {
        if (!TEST_true(create_new_vbase(userid, password)))
            goto end;
    } else {
        if (tst == 4 || tst == 5) {
            if (!TEST_true(create_new_vfile(userid, password, tmpfilename)))
                goto end;
            tstsrpfile = tmpfilename;
        } else {
            tstsrpfile = srpvfile;
        }
        if (!TEST_int_eq(SRP_VBASE_init(vbase, tstsrpfile), SRP_NO_ERROR))
            goto end;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_int_gt(SSL_CTX_set_srp_username_callback(sctx, ssl_srp_cb), 0)
        || !TEST_true(SSL_CTX_set_cipher_list(cctx, "SRP-AES-128-CBC-SHA"))
        || !TEST_true(SSL_CTX_set_max_proto_version(sctx, TLS1_2_VERSION))
        || !TEST_true(SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION))
        || !TEST_int_gt(SSL_CTX_set_srp_username(cctx, userid), 0))
        goto end;

    if (tst % 2 == 1) {
        if (!TEST_int_gt(SSL_CTX_set_srp_password(cctx, "badpass"), 0))
            goto end;
    } else {
        if (!TEST_int_gt(SSL_CTX_set_srp_password(cctx, password), 0))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    ret = create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE);
    if (ret) {
        if (!TEST_true(tst % 2 == 0))
            goto end;
    } else {
        if (!TEST_true(tst % 2 == 1))
            goto end;
    }

    testresult = 1;

end:
    SRP_VBASE_free(vbase);
    vbase = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif

static int info_cb_failed = 0;
static int info_cb_offset = 0;
static int info_cb_this_state = -1;

static struct info_cb_states_st {
    int where;
    const char *statestr;
} info_cb_states[][60] = {
    {
        /* TLSv1.2 server followed by resumption */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TRCH" },
        { SSL_CB_LOOP, "TWSH" },
        { SSL_CB_LOOP, "TWSC" },
        { SSL_CB_LOOP, "TWSKE" },
        { SSL_CB_LOOP, "TWSD" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWSD" },
        { SSL_CB_LOOP, "TRCKE" },
        { SSL_CB_LOOP, "TRCCS" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_ALERT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TRCH" },
        { SSL_CB_LOOP, "TWSH" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_LOOP, "TRCCS" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        /* TLSv1.2 client followed by resumption */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_LOOP, "TRSH" },
        { SSL_CB_LOOP, "TRSC" },
        { SSL_CB_LOOP, "TRSKE" },
        { SSL_CB_LOOP, "TRSD" },
        { SSL_CB_LOOP, "TWCKE" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_LOOP, "TRCCS" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_ALERT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_LOOP, "TRSH" },
        { SSL_CB_LOOP, "TRCCS" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        /* TLSv1.3 server followed by resumption */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TRCH" },
        { SSL_CB_LOOP, "TWSH" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWEE" },
        { SSL_CB_LOOP, "TWSC" },
        { SSL_CB_LOOP, "TWSCV" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_ALERT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TRCH" },
        { SSL_CB_LOOP, "TWSH" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWEE" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        /* TLSv1.3 client followed by resumption */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_LOOP, "TRSH" },
        { SSL_CB_LOOP, "TREE" },
        { SSL_CB_LOOP, "TRSC" },
        { SSL_CB_LOOP, "TRSCV" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_ALERT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_LOOP, "TRSH" },
        { SSL_CB_LOOP, "TREE" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        /* TLSv1.3 server, early_data */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TRCH" },
        { SSL_CB_LOOP, "TWSH" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWEE" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TWEOED" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        /* TLSv1.3 client, early_data */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TRSH" },
        { SSL_CB_LOOP, "TREE" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_LOOP, "TPEDE" },
        { SSL_CB_LOOP, "TWEOED" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        /* TLSv1.3 server, certificate compression, followed by resumption */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TRCH" },
        { SSL_CB_LOOP, "TWSH" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWEE" },
        { SSL_CB_LOOP, "TWSCC" },
        { SSL_CB_LOOP, "TWSCV" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_ALERT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TRCH" },
        { SSL_CB_LOOP, "TWSH" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWEE" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TED" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_LOOP, "TWST" },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        /* TLSv1.3 client, certificate compression, followed by resumption */
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_LOOP, "TRSH" },
        { SSL_CB_LOOP, "TREE" },
        { SSL_CB_LOOP, "TRSCC" },
        { SSL_CB_LOOP, "TRSCV" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_ALERT, NULL },
        { SSL_CB_HANDSHAKE_START, NULL },
        { SSL_CB_LOOP, "PINIT" },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "TWCH" },
        { SSL_CB_LOOP, "TRSH" },
        { SSL_CB_LOOP, "TREE" },
        { SSL_CB_LOOP, "TRFIN" },
        { SSL_CB_LOOP, "TWCCS" },
        { SSL_CB_LOOP, "TWFIN" },
        { SSL_CB_HANDSHAKE_DONE, NULL },
        { SSL_CB_EXIT, NULL },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "SSLOK" },
        { SSL_CB_LOOP, "TRST" },
        { SSL_CB_EXIT, NULL },
        { 0, NULL },
    },
    {
        { 0, NULL },
    }
};

static void sslapi_info_callback(const SSL *s, int where, int ret)
{
    struct info_cb_states_st *state = info_cb_states[info_cb_offset];

    /* We do not ever expect a connection to fail in this test */
    if (!TEST_false(ret == 0)) {
        info_cb_failed = 1;
        return;
    }

    /*
     * Do some sanity checks. We never expect these things to happen in this
     * test
     */
    if (!TEST_false((SSL_is_server(s) && (where & SSL_ST_CONNECT) != 0))
        || !TEST_false(!SSL_is_server(s) && (where & SSL_ST_ACCEPT) != 0)
        || !TEST_int_ne(state[++info_cb_this_state].where, 0)) {
        info_cb_failed = 1;
        return;
    }

    /* Now check we're in the right state */
    if (!TEST_true((where & state[info_cb_this_state].where) != 0)) {
        info_cb_failed = 1;
        return;
    }
    if ((where & SSL_CB_LOOP) != 0
        && !TEST_int_eq(strcmp(SSL_state_string(s),
                            state[info_cb_this_state].statestr),
            0)) {
        info_cb_failed = 1;
        return;
    }

    /*
     * Check that, if we've got SSL_CB_HANDSHAKE_DONE we are not in init
     */
    if ((where & SSL_CB_HANDSHAKE_DONE)
        && SSL_in_init((SSL *)s) != 0) {
        info_cb_failed = 1;
        return;
    }
}

/*
 * Test the info callback gets called when we expect it to.
 *
 * Test 0: TLSv1.2, server
 * Test 1: TLSv1.2, client
 * Test 2: TLSv1.3, server
 * Test 3: TLSv1.3, client
 * Test 4: TLSv1.3, server, early_data
 * Test 5: TLSv1.3, client, early_data
 * Test 6: TLSv1.3, server, compressed certificate
 * Test 7: TLSv1.3, client, compressed certificate
 */
static int test_info_callback(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *clntsess = NULL;
    int testresult = 0;
    int tlsvers;

    if (tst < 2) {
/* We need either ECDHE or DHE for the TLSv1.2 test to work */
#if !defined(OPENSSL_NO_TLS1_2) && (!defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_DH))
        tlsvers = TLS1_2_VERSION;
#else
        return 1;
#endif
    } else {
#ifndef OSSL_NO_USABLE_TLS1_3
        tlsvers = TLS1_3_VERSION;
#else
        return 1;
#endif
    }

    /* Reset globals */
    info_cb_failed = 0;
    info_cb_this_state = -1;
    info_cb_offset = tst;

#ifndef OSSL_NO_USABLE_TLS1_3
    if (tst >= 4 && tst < 6) {
        SSL_SESSION *sess = NULL;
        size_t written, readbytes;
        unsigned char buf[80];
        OSSL_TIME timer;

        /* early_data tests */
        if (!TEST_true(setupearly_data_test(&cctx, &sctx, &clientssl,
                &serverssl, &sess, 0,
                SHA384_DIGEST_LENGTH, 0)))
            goto end;

        /* We don't actually need this reference */
        SSL_SESSION_free(sess);

        SSL_set_info_callback((tst % 2) == 0 ? serverssl : clientssl,
            sslapi_info_callback);

        /* Write and read some early data and then complete the connection */
        timer = ossl_time_now();
        if (!TEST_true(SSL_write_early_data(clientssl, MSG1, strlen(MSG1),
                &written))
            || !TEST_size_t_eq(written, strlen(MSG1)))
            goto end;

        if (!TEST_int_eq(SSL_read_early_data(serverssl, buf,
                             sizeof(buf), &readbytes),
                SSL_READ_EARLY_DATA_SUCCESS)) {
            testresult = check_early_data_timeout(timer);
            goto end;
        }

        if (!TEST_mem_eq(MSG1, readbytes, buf, strlen(MSG1))
            || !TEST_int_eq(SSL_get_early_data_status(serverssl),
                SSL_EARLY_DATA_ACCEPTED)
            || !TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE))
            || !TEST_false(info_cb_failed))
            goto end;

        testresult = 1;
        goto end;
    }
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            tlsvers, tlsvers, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_dh_auto(sctx, 1)))
        goto end;

    /*
     * For even numbered tests we check the server callbacks. For odd numbers we
     * check the client.
     */
    SSL_CTX_set_info_callback((tst % 2) == 0 ? sctx : cctx,
        sslapi_info_callback);
    if (tst >= 6) {
        if (!SSL_CTX_compress_certs(sctx, 0))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_false(info_cb_failed))
        goto end;

    clntsess = SSL_get1_session(clientssl);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* Now do a resumption */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL))
        || !TEST_true(SSL_set_session(clientssl, clntsess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_false(info_cb_failed))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_SESSION_free(clntsess);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_ssl_pending(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char msg[] = "A test message";
    char buf[5];
    size_t written, readbytes;

    if (tst == 0) {
        if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
                TLS_client_method(),
                TLS1_VERSION, 0,
                &sctx, &cctx, cert, privkey)))
            goto end;
    } else {
#ifndef OPENSSL_NO_DTLS
        int maxversion = 0;

#ifdef OSSL_NO_USABLE_DTLS1_3
        maxversion = DTLS1_2_VERSION;
#endif

        if (!TEST_true(create_ssl_ctx_pair(libctx, DTLS_server_method(),
                DTLS_client_method(),
                DTLS1_VERSION, maxversion,
                &sctx, &cctx, cert, privkey)))
            goto end;

#ifdef OPENSSL_NO_DTLS1_2
        /* Not supported in the FIPS provider */
        if (is_fips) {
            testresult = 1;
            goto end;
        };
        /*
         * Default sigalgs are SHA1 based in <DTLS1.2 which is in security
         * level 0
         */
        if (!TEST_true(SSL_CTX_set_cipher_list(sctx, "DEFAULT:@seclevel=0"))
            || !TEST_true(SSL_CTX_set_cipher_list(cctx,
                "default:@SECLEVEL=0")))
            goto end;
#endif
#else
        return 1;
#endif
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (!TEST_int_eq(SSL_pending(clientssl), 0)
        || !TEST_false(SSL_has_pending(clientssl))
        || !TEST_int_eq(SSL_pending(serverssl), 0)
        || !TEST_false(SSL_has_pending(serverssl))
        || !TEST_true(SSL_write_ex(serverssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg))
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(buf))
        || !TEST_int_eq(SSL_pending(clientssl), (int)(written - readbytes))
        || !TEST_true(SSL_has_pending(clientssl)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static struct {
    unsigned int maxprot;
    const char *clntciphers;
    const char *clnttls13ciphers;
    const char *srvrciphers;
    const char *srvrtls13ciphers;
    const char *shared;
    const char *fipsshared;
} shared_ciphers_data[] = {
/*
 * We can't establish a connection (even in TLSv1.1) with these ciphersuites if
 * TLSv1.3 is enabled but TLSv1.2 is disabled.
 */
#if defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2)
    { TLS1_2_VERSION,
        "AES128-SHA:AES256-SHA",
        NULL,
        "AES256-SHA:DHE-RSA-AES128-SHA",
        NULL,
        "AES256-SHA",
        "AES256-SHA" },
#if !defined(OPENSSL_NO_CHACHA)      \
    && !defined(OPENSSL_NO_POLY1305) \
    && !defined(OPENSSL_NO_EC)
    { TLS1_2_VERSION,
        "AES128-SHA:ECDHE-RSA-CHACHA20-POLY1305",
        NULL,
        "AES128-SHA:ECDHE-RSA-CHACHA20-POLY1305",
        NULL,
        "AES128-SHA:ECDHE-RSA-CHACHA20-POLY1305",
        "AES128-SHA" },
#endif
    { TLS1_2_VERSION,
        "AES128-SHA:DHE-RSA-AES128-SHA:AES256-SHA",
        NULL,
        "AES128-SHA:DHE-RSA-AES256-SHA:AES256-SHA",
        NULL,
        "AES128-SHA:AES256-SHA",
        "AES128-SHA:AES256-SHA" },
    { TLS1_2_VERSION,
        "AES128-SHA:AES256-SHA",
        NULL,
        "AES128-SHA:DHE-RSA-AES128-SHA",
        NULL,
        "AES128-SHA",
        "AES128-SHA" },
    { TLS1_2_VERSION,
        "AES256-SHA",
        NULL,
        "AES128-SHA",
        NULL,
        "",
        "" },
#endif
/*
 * This test combines TLSv1.3 and TLSv1.2 ciphersuites so they must both be
 * enabled.
 */
#if !defined(OSSL_NO_USABLE_TLS1_3) && !defined(OPENSSL_NO_TLS1_2) \
    && !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    { TLS1_3_VERSION,
        "AES128-SHA:AES256-SHA",
        NULL,
        "AES256-SHA:AES128-SHA256",
        NULL,
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:"
        "TLS_AES_128_GCM_SHA256:AES256-SHA",
        "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:AES256-SHA" },
#endif
#ifndef OSSL_NO_USABLE_TLS1_3
    { TLS1_3_VERSION,
        "AES128-SHA",
        "TLS_AES_256_GCM_SHA384",
        "AES256-SHA",
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_256_GCM_SHA384" },
    { TLS1_3_VERSION,
        "AES128-SHA",
        "TLS_AES_128_GCM_SHA256",
        "AES256-SHA",
        "TLS_AES_256_GCM_SHA384",
        "",
        "" },
#endif
};

static int int_test_ssl_get_shared_ciphers(int tst, int clnt)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char buf[1024];
    OSSL_LIB_CTX *tmplibctx = OSSL_LIB_CTX_new();
    const char *expbuf = is_fips ? shared_ciphers_data[tst].fipsshared
                                 : shared_ciphers_data[tst].shared;
    int handshakeok = strcmp(expbuf, "") != 0;

    if (!TEST_ptr(tmplibctx))
        goto end;

    /*
     * Regardless of whether we're testing with the FIPS provider loaded into
     * libctx, we want one peer to always use the full set of ciphersuites
     * available. Therefore we use a separate libctx with the default provider
     * loaded into it. We run the same tests twice - once with the client side
     * having the full set of ciphersuites and once with the server side.
     */
    if (clnt) {
        cctx = SSL_CTX_new_ex(tmplibctx, NULL, TLS_client_method());
        if (!TEST_ptr(cctx))
            goto end;
    } else {
        sctx = SSL_CTX_new_ex(tmplibctx, NULL, TLS_server_method());
        if (!TEST_ptr(sctx))
            goto end;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION,
            shared_ciphers_data[tst].maxprot,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_cipher_list(cctx,
            shared_ciphers_data[tst].clntciphers))
        || (shared_ciphers_data[tst].clnttls13ciphers != NULL
            && !TEST_true(SSL_CTX_set_ciphersuites(cctx,
                shared_ciphers_data[tst].clnttls13ciphers)))
        || !TEST_true(SSL_CTX_set_cipher_list(sctx,
            shared_ciphers_data[tst].srvrciphers))
        || (shared_ciphers_data[tst].srvrtls13ciphers != NULL
            && !TEST_true(SSL_CTX_set_ciphersuites(sctx,
                shared_ciphers_data[tst].srvrtls13ciphers))))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (handshakeok) {
        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    } else {
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    }

    if (!TEST_ptr(SSL_get_shared_ciphers(serverssl, buf, sizeof(buf)))
        || !TEST_int_eq(strcmp(buf, expbuf), 0)) {
        TEST_info("Shared ciphers are: %s\n", buf);
        goto end;
    }

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OSSL_LIB_CTX_free(tmplibctx);

    return testresult;
}

static int test_ssl_get_shared_ciphers(int tst)
{
    return int_test_ssl_get_shared_ciphers(tst, 0)
        && int_test_ssl_get_shared_ciphers(tst, 1);
}

static const char *appdata = "Hello World";
static int gen_tick_called, dec_tick_called, tick_key_cb_called;
static int tick_key_renew = 0;
/* Key the ticket HMAC with EVP_MAC_CTX_set_params() only, as documented */
static int tick_key_set_params = 0;
static SSL_TICKET_RETURN tick_dec_ret = SSL_TICKET_RETURN_ABORT;

static int gen_tick_cb(SSL *s, void *arg)
{
    gen_tick_called = 1;

    return SSL_SESSION_set1_ticket_appdata(SSL_get_session(s), appdata,
        strlen(appdata));
}

static SSL_TICKET_RETURN dec_tick_cb(SSL *s, SSL_SESSION *ss,
    const unsigned char *keyname,
    size_t keyname_length,
    SSL_TICKET_STATUS status,
    void *arg)
{
    void *tickdata;
    size_t tickdlen;

    dec_tick_called = 1;

    if (status == SSL_TICKET_EMPTY)
        return SSL_TICKET_RETURN_IGNORE_RENEW;

    if (!TEST_true(status == SSL_TICKET_SUCCESS
            || status == SSL_TICKET_SUCCESS_RENEW))
        return SSL_TICKET_RETURN_ABORT;

    if (!TEST_true(SSL_SESSION_get0_ticket_appdata(ss, &tickdata,
            &tickdlen))
        || !TEST_size_t_eq(tickdlen, strlen(appdata))
        || !TEST_int_eq(memcmp(tickdata, appdata, tickdlen), 0))
        return SSL_TICKET_RETURN_ABORT;

    if (tick_key_cb_called) {
        /* Don't change what the ticket key callback wanted to do */
        switch (status) {
        case SSL_TICKET_NO_DECRYPT:
            return SSL_TICKET_RETURN_IGNORE_RENEW;

        case SSL_TICKET_SUCCESS:
            return SSL_TICKET_RETURN_USE;

        case SSL_TICKET_SUCCESS_RENEW:
            return SSL_TICKET_RETURN_USE_RENEW;

        default:
            return SSL_TICKET_RETURN_ABORT;
        }
    }
    return tick_dec_ret;
}

#ifndef OPENSSL_NO_DEPRECATED_3_0
static int tick_key_cb(SSL *s, unsigned char key_name[16],
    unsigned char iv[EVP_MAX_IV_LENGTH], EVP_CIPHER_CTX *ctx,
    HMAC_CTX *hctx, int enc)
{
    const unsigned char tick_aes_key[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };
    const unsigned char tick_hmac_key[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };
    EVP_CIPHER *aes128cbc;
    EVP_MD *sha256;
    int ret;

    tick_key_cb_called = 1;

    if (tick_key_renew == -1)
        return 0;

    aes128cbc = EVP_CIPHER_fetch(libctx, "AES-128-CBC", NULL);
    if (!TEST_ptr(aes128cbc))
        return 0;
    sha256 = EVP_MD_fetch(libctx, "SHA-256", NULL);
    if (!TEST_ptr(sha256)) {
        EVP_CIPHER_free(aes128cbc);
        return 0;
    }

    memset(iv, 0, AES_BLOCK_SIZE);
    memset(key_name, 0, 16);
    if (aes128cbc == NULL
        || sha256 == NULL
        || !EVP_CipherInit_ex(ctx, aes128cbc, NULL, tick_aes_key, iv, enc)
        || !HMAC_Init_ex(hctx, tick_hmac_key, sizeof(tick_hmac_key), sha256,
            NULL))
        ret = -1;
    else
        ret = tick_key_renew ? 2 : 1;

    EVP_CIPHER_free(aes128cbc);
    EVP_MD_free(sha256);

    return ret;
}
#endif

static int tick_key_evp_cb(SSL *s, unsigned char key_name[16],
    unsigned char iv[EVP_MAX_IV_LENGTH],
    EVP_CIPHER_CTX *ctx, EVP_MAC_CTX *hctx, int enc)
{
    const unsigned char tick_aes_key[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };
    unsigned char tick_hmac_key[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };
    OSSL_PARAM params[3], *p = params;
    EVP_CIPHER *aes128cbc;
    int ret;

    tick_key_cb_called = 1;

    if (tick_key_renew == -1)
        return 0;

    aes128cbc = EVP_CIPHER_fetch(libctx, "AES-128-CBC", NULL);
    if (!TEST_ptr(aes128cbc))
        return 0;

    memset(iv, 0, AES_BLOCK_SIZE);
    memset(key_name, 0, 16);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
        "SHA256", 0);
    if (tick_key_set_params)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY,
            tick_hmac_key, sizeof(tick_hmac_key));
    *p = OSSL_PARAM_construct_end();
    if (aes128cbc == NULL
        || !EVP_CipherInit_ex(ctx, aes128cbc, NULL, tick_aes_key, iv, enc)
        || !(tick_key_set_params
                ? EVP_MAC_CTX_set_params(hctx, params)
                : EVP_MAC_init(hctx, tick_hmac_key, sizeof(tick_hmac_key),
                      params)))
        ret = -1;
    else
        ret = tick_key_renew ? 2 : 1;

    EVP_CIPHER_free(aes128cbc);

    return ret;
}

/*
 * Test the various ticket callbacks
 * Test 0: TLSv1.2, no ticket key callback, no ticket, no renewal
 * Test 1: TLSv1.3, no ticket key callback, no ticket, no renewal
 * Test 2: TLSv1.2, no ticket key callback, no ticket, renewal
 * Test 3: TLSv1.3, no ticket key callback, no ticket, renewal
 * Test 4: TLSv1.2, no ticket key callback, ticket, no renewal
 * Test 5: TLSv1.3, no ticket key callback, ticket, no renewal
 * Test 6: TLSv1.2, no ticket key callback, ticket, renewal
 * Test 7: TLSv1.3, no ticket key callback, ticket, renewal
 * Test 8: TLSv1.2, old ticket key callback, ticket, no renewal
 * Test 9: TLSv1.3, old ticket key callback, ticket, no renewal
 * Test 10: TLSv1.2, old ticket key callback, ticket, renewal
 * Test 11: TLSv1.3, old ticket key callback, ticket, renewal
 * Test 12: TLSv1.2, old ticket key callback, no ticket
 * Test 13: TLSv1.3, old ticket key callback, no ticket
 * Test 14: TLSv1.2, ticket key callback, ticket, no renewal
 * Test 15: TLSv1.3, ticket key callback, ticket, no renewal
 * Test 16: TLSv1.2, ticket key callback, ticket, renewal
 * Test 17: TLSv1.3, ticket key callback, ticket, renewal
 * Test 18: TLSv1.2, ticket key callback, no ticket
 * Test 19: TLSv1.3, ticket key callback, no ticket
 * Test 20: TLSv1.2, ticket key callback using set_params, ticket, no renewal
 * Test 21: TLSv1.3, ticket key callback using set_params, ticket, no renewal
 * Test 22: TLSv1.2, ticket key callback using set_params, ticket, renewal
 * Test 23: TLSv1.3, ticket key callback using set_params, ticket, renewal
 */
static int test_ticket_callbacks(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *clntsess = NULL;
    int testresult = 0;

#ifdef OPENSSL_NO_TLS1_2
    if (tst % 2 == 0)
        return 1;
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (tst % 2 == 1)
        return 1;
#endif
#ifdef OPENSSL_NO_DEPRECATED_3_0
    if (tst >= 8 && tst <= 13)
        return 1;
#endif

    gen_tick_called = dec_tick_called = tick_key_cb_called = 0;

    /* Which tests the ticket key callback should request renewal for */

    if (tst == 10 || tst == 11 || tst == 16 || tst == 17 || tst >= 22)
        tick_key_renew = 1;
    else if (tst == 12 || tst == 13 || tst == 18 || tst == 19)
        tick_key_renew = -1; /* abort sending the ticket/0-length ticket */
    else
        tick_key_renew = 0;

    /*
     * Tests 20 to 23 only supply the HMAC key and digest through
     * EVP_MAC_CTX_set_params(), without calling EVP_MAC_init()
     */
    tick_key_set_params = (tst >= 20);

    /* Which tests the decrypt ticket callback should request renewal for */
    switch (tst) {
    case 0:
    case 1:
        tick_dec_ret = SSL_TICKET_RETURN_IGNORE;
        break;

    case 2:
    case 3:
        tick_dec_ret = SSL_TICKET_RETURN_IGNORE_RENEW;
        break;

    case 4:
    case 5:
        tick_dec_ret = SSL_TICKET_RETURN_USE;
        break;

    case 6:
    case 7:
        tick_dec_ret = SSL_TICKET_RETURN_USE_RENEW;
        break;

    default:
        tick_dec_ret = SSL_TICKET_RETURN_ABORT;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION,
            ((tst % 2) == 0) ? TLS1_2_VERSION
                             : TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * We only want sessions to resume from tickets - not the session cache. So
     * switch the cache off.
     */
    if (!TEST_true(SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF)))
        goto end;

    if (!TEST_true(SSL_CTX_set_session_ticket_cb(sctx, gen_tick_cb, dec_tick_cb,
            NULL)))
        goto end;

    if (tst >= 14) {
        if (!TEST_true(SSL_CTX_set_tlsext_ticket_key_evp_cb(sctx, tick_key_evp_cb)))
            goto end;
#ifndef OPENSSL_NO_DEPRECATED_3_0
    } else if (tst >= 8) {
        if (!TEST_true(SSL_CTX_set_tlsext_ticket_key_cb(sctx, tick_key_cb)))
            goto end;
#endif
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /*
     * The decrypt ticket key callback in TLSv1.2 should be called even though
     * we have no ticket yet, because it gets called with a status of
     * SSL_TICKET_EMPTY (the client indicates support for tickets but does not
     * actually send any ticket data). This does not happen in TLSv1.3 because
     * it is not valid to send empty ticket data in TLSv1.3.
     */
    if (!TEST_int_eq(gen_tick_called, 1)
        || !TEST_int_eq(dec_tick_called, ((tst % 2) == 0) ? 1 : 0))
        goto end;

    gen_tick_called = dec_tick_called = 0;

    clntsess = SSL_get1_session(clientssl);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* Now do a resumption */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL))
        || !TEST_true(SSL_set_session(clientssl, clntsess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (tick_dec_ret == SSL_TICKET_RETURN_IGNORE
        || tick_dec_ret == SSL_TICKET_RETURN_IGNORE_RENEW
        || tick_key_renew == -1) {
        if (!TEST_false(SSL_session_reused(clientssl)))
            goto end;
    } else {
        if (!TEST_true(SSL_session_reused(clientssl)))
            goto end;
    }

    if (!TEST_int_eq(gen_tick_called,
            (tick_key_renew
                || tick_dec_ret == SSL_TICKET_RETURN_IGNORE_RENEW
                || tick_dec_ret == SSL_TICKET_RETURN_USE_RENEW)
                ? 1
                : 0)
        /* There is no ticket to decrypt in tests 13 and 19 */
        || !TEST_int_eq(dec_tick_called, (tst == 13 || tst == 19) ? 0 : 1))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(clntsess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * The other server side callbacks invoked while the ClientHello is being
 * processed must be able to observe the server random too: the servername
 * callback, the session ticket decrypt callback and the ticket key callback
 * (in the decrypt direction). Prior to the fix for issue #26404 all of them
 * observed an all-zero value in every protocol version, since the server
 * random was only generated once the extensions had been processed.
 */
static unsigned char sni_cb_random[SSL3_RANDOM_SIZE];
static unsigned char dec_tick_cb_random[SSL3_RANDOM_SIZE];
static unsigned char tick_key_cb_random[SSL3_RANDOM_SIZE];
static int sni_cb_random_cnt, dec_tick_cb_random_cnt, tick_key_cb_random_cnt;

static int sni_cb_server_random(SSL *s, int *al, void *arg)
{
    sni_cb_random_cnt++;
    if (SSL_get_server_random(s, sni_cb_random, sizeof(sni_cb_random))
        != SSL3_RANDOM_SIZE) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

static SSL_TICKET_RETURN dec_tick_cb_server_random(SSL *s, SSL_SESSION *ss,
    const unsigned char *keyname,
    size_t keyname_length,
    SSL_TICKET_STATUS status,
    void *arg)
{
    dec_tick_cb_random_cnt++;
    if (SSL_get_server_random(s, dec_tick_cb_random,
            sizeof(dec_tick_cb_random))
        != SSL3_RANDOM_SIZE)
        return SSL_TICKET_RETURN_ABORT;

    switch (status) {
    case SSL_TICKET_SUCCESS:
        return SSL_TICKET_RETURN_USE;
    case SSL_TICKET_SUCCESS_RENEW:
        return SSL_TICKET_RETURN_USE_RENEW;
    default:
        /* No (usable) ticket: make sure one gets issued */
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    }
}

static int tick_key_evp_cb_server_random(SSL *s, unsigned char key_name[16],
    unsigned char iv[EVP_MAX_IV_LENGTH],
    EVP_CIPHER_CTX *ctx, EVP_MAC_CTX *hctx,
    int enc)
{
    /* Only the decrypt direction runs while the ClientHello is processed */
    if (!enc) {
        tick_key_cb_random_cnt++;
        if (SSL_get_server_random(s, tick_key_cb_random,
                sizeof(tick_key_cb_random))
            != SSL3_RANDOM_SIZE)
            return -1;
    }
    return tick_key_evp_cb(s, key_name, iv, ctx, hctx, enc);
}

/*
 * Do a full handshake followed by a ticket based resumption and check that
 * the value seen by each callback is the server random actually used in that
 * handshake.
 */
static int clienthello_cb_server_random(const SSL_METHOD *smeth,
    const SSL_METHOD *cmeth,
    int vermin, int vermax, int expver)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *s = NULL, *c = NULL;
    SSL_SESSION *sess = NULL;
    unsigned char zeros[SSL3_RANDOM_SIZE] = { 0 };
    unsigned char snonce[SSL3_RANDOM_SIZE];
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* Resume from the ticket only, not from the session cache */
    if (!TEST_true(SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF))
        || !TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx,
            sni_cb_server_random))
        || !TEST_true(SSL_CTX_set_session_ticket_cb(sctx, NULL,
            dec_tick_cb_server_random, NULL))
        || !TEST_true(SSL_CTX_set_tlsext_ticket_key_evp_cb(sctx,
            tick_key_evp_cb_server_random)))
        goto end;
    tick_key_renew = 0;
    tick_key_set_params = 0;
    tick_key_cb_called = 0;

    sni_cb_random_cnt = dec_tick_cb_random_cnt = tick_key_cb_random_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &s, &c, NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(c, "server.example"))
        || !TEST_true(create_ssl_connection(s, c, SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_version(s), expver)
        || !TEST_int_eq(sni_cb_random_cnt, 1)
        || !TEST_mem_ne(sni_cb_random, SSL3_RANDOM_SIZE, zeros, sizeof(zeros))
        || !TEST_size_t_eq(SSL_get_server_random(s, snonce, sizeof(snonce)),
            SSL3_RANDOM_SIZE)
        || !TEST_mem_eq(sni_cb_random, SSL3_RANDOM_SIZE, snonce, sizeof(snonce)))
        goto end;

    /*
     * In TLSv1.2 the decrypt callback also runs during the initial handshake
     * (with SSL_TICKET_EMPTY) and must have seen the same value.
     */
    if (dec_tick_cb_random_cnt != 0
        && !TEST_mem_eq(dec_tick_cb_random, SSL3_RANDOM_SIZE,
            snonce, sizeof(snonce)))
        goto end;

    if (!TEST_ptr(sess = SSL_get1_session(c)))
        goto end;
    shutdown_ssl_connection(s, c);
    s = c = NULL;

    sni_cb_random_cnt = dec_tick_cb_random_cnt = tick_key_cb_random_cnt = 0;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &s, &c, NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(c, "server.example"))
        || !TEST_true(SSL_set_session(c, sess))
        || !TEST_true(create_ssl_connection(s, c, SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(s))
        || !TEST_int_eq(sni_cb_random_cnt, 1)
        || !TEST_int_eq(dec_tick_cb_random_cnt, 1)
        || !TEST_int_eq(tick_key_cb_random_cnt, 1)
        || !TEST_size_t_eq(SSL_get_server_random(s, snonce, sizeof(snonce)),
            SSL3_RANDOM_SIZE)
        || !TEST_mem_ne(snonce, sizeof(snonce), zeros, sizeof(zeros))
        || !TEST_mem_eq(sni_cb_random, SSL3_RANDOM_SIZE, snonce, sizeof(snonce))
        || !TEST_mem_eq(dec_tick_cb_random, SSL3_RANDOM_SIZE,
            snonce, sizeof(snonce))
        || !TEST_mem_eq(tick_key_cb_random, SSL3_RANDOM_SIZE,
            snonce, sizeof(snonce)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_free(s);
    SSL_free(c);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/* Test 0: TLSv1.3, Test 1: TLSv1.2 */
static int test_tls_clienthello_cb_server_random(int idx)
{
#ifdef OSSL_NO_USABLE_TLS1_3
    if (idx == 0)
        return TEST_skip("No usable TLSv1.3");
#endif
#ifdef OPENSSL_NO_TLS1_2
    if (idx == 1)
        return TEST_skip("No TLSv1.2");
#endif
    return clienthello_cb_server_random(TLS_server_method(),
        TLS_client_method(), TLS1_VERSION,
        idx == 1 ? TLS1_2_VERSION : 0,
        idx == 1 ? TLS1_2_VERSION : TLS1_3_VERSION);
}

#ifndef OPENSSL_NO_DTLS
/* Test 0: DTLSv1.3, Test 1: DTLSv1.2 */
static int test_dtls_clienthello_cb_server_random(int idx)
{
#ifdef OSSL_NO_USABLE_DTLS1_3
    if (idx == 0)
        return TEST_skip("No usable DTLSv1.3");
#endif
#ifdef OPENSSL_NO_DTLS1_2
    if (idx == 1)
        return TEST_skip("No DTLSv1.2");
#endif
    return clienthello_cb_server_random(DTLS_server_method(),
        DTLS_client_method(), DTLS1_VERSION,
        idx == 1 ? DTLS1_2_VERSION : 0,
        idx == 1 ? DTLS1_2_VERSION : DTLS1_3_VERSION);
}
#endif /* OPENSSL_NO_DTLS */

/*
 * Callback that always returns ABORT for successfully decrypted tickets.
 * Used by test_ticket_abort_session_leak to exercise the error path in
 * tls_parse_ctos_psk() that previously leaked the SSL_SESSION.
 */
static SSL_TICKET_RETURN dec_tick_abort_cb(SSL *s, SSL_SESSION *ss,
    const unsigned char *keyname,
    size_t keyname_length,
    SSL_TICKET_STATUS status,
    void *arg)
{
    if (status == SSL_TICKET_SUCCESS || status == SSL_TICKET_SUCCESS_RENEW)
        return SSL_TICKET_RETURN_ABORT;

    return SSL_TICKET_RETURN_IGNORE_RENEW;
}

/*
 * Test that returning SSL_TICKET_RETURN_ABORT from the decrypt ticket callback
 * during TLS 1.3 resumption does not leak the SSL_SESSION allocated by
 * tls_decrypt_ticket().  Before the fix, tls_parse_ctos_psk() would execute a
 * bare "return 0" instead of "goto err", bypassing SSL_SESSION_free(sess).
 * When run under LeakSanitizer the leaked session will be reported.
 */
static int test_ticket_abort_session_leak(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *clntsess = NULL;
    int testresult = 0;

#ifdef OSSL_NO_USABLE_TLS1_3
    return 1;
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF)))
        goto end;

    /* First handshake: use the normal gen/dec callbacks to get a ticket */
    if (!TEST_true(SSL_CTX_set_session_ticket_cb(sctx, gen_tick_cb, dec_tick_cb,
            NULL)))
        goto end;

    gen_tick_called = dec_tick_called = tick_key_cb_called = 0;
    tick_dec_ret = SSL_TICKET_RETURN_USE_RENEW;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    clntsess = SSL_get1_session(clientssl);
    if (!TEST_ptr(clntsess))
        goto end;

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /*
     * Second handshake (resumption): switch to the abort callback.
     * The server will decrypt the ticket, allocate an SSL_SESSION, then the
     * callback returns ABORT.  The handshake must fail, and the session
     * allocated inside tls_decrypt_ticket() must be freed (not leaked).
     */
    if (!TEST_true(SSL_CTX_set_session_ticket_cb(sctx, gen_tick_cb,
            dec_tick_abort_cb, NULL)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, clntsess)))
        goto end;

    /* Resumption should fail because the callback aborts */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(clntsess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test incorrect shutdown.
 * Test 0: client does not shutdown properly,
 *         server does not set SSL_OP_IGNORE_UNEXPECTED_EOF,
 *         server should get SSL_ERROR_SSL
 * Test 1: client does not shutdown properly,
 *         server sets SSL_OP_IGNORE_UNEXPECTED_EOF,
 *         server should get SSL_ERROR_ZERO_RETURN
 */
static int test_incorrect_shutdown(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char buf[80];
    BIO *c2s;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (tst == 1)
        SSL_CTX_set_options(sctx, SSL_OP_IGNORE_UNEXPECTED_EOF);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    c2s = SSL_get_rbio(serverssl);
    BIO_set_mem_eof_return(c2s, 0);

    if (!TEST_false(SSL_read(serverssl, buf, sizeof(buf))))
        goto end;

    if (tst == 0 && !TEST_int_eq(SSL_get_error(serverssl, 0), SSL_ERROR_SSL))
        goto end;
    if (tst == 1 && !TEST_int_eq(SSL_get_error(serverssl, 0), SSL_ERROR_ZERO_RETURN))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Set up the objects for the SSL_send_fatal_alert() tests, and complete the
 * handshake if |connect| is set.
 * prot 0: TLSv1.3, prot 1: TLSv1.2, prot 2: DTLSv1.2, prot 3: DTLSv1.3
 */
static int fatal_alert_setup(int prot, int connect, SSL_CTX **sctx,
    SSL_CTX **cctx, SSL **serverssl, SSL **clientssl)
{
    const SSL_METHOD *smeth = TLS_server_method();
    const SSL_METHOD *cmeth = TLS_client_method();
    int version;

    switch (prot) {
    case 0:
        version = TLS1_3_VERSION;
        break;
    case 1:
        version = TLS1_2_VERSION;
        break;
    case 2:
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        version = DTLS1_2_VERSION;
        break;
    default:
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        version = DTLS1_3_VERSION;
        break;
    }

    return TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, version,
               version, sctx, cctx, cert, privkey))
        && TEST_true(create_ssl_objects(*sctx, *cctx, serverssl, clientssl,
            NULL, NULL))
        && (!connect
            || TEST_true(create_ssl_connection(*serverssl, *clientssl,
                SSL_ERROR_NONE)));
}

static int fatal_alert_prot_skip(int prot)
{
    switch (prot) {
    case 0:
#ifdef OSSL_NO_USABLE_TLS1_3
        return 1;
#else
        return 0;
#endif
    case 1:
#ifdef OPENSSL_NO_TLS1_2
        return 1;
#else
        return 0;
#endif
    case 2:
#if defined(OPENSSL_NO_DTLS) || defined(OPENSSL_NO_DTLS1_2)
        return 1;
#else
        return 0;
#endif
    default:
#if defined(OPENSSL_NO_DTLS) || defined(OSSL_NO_USABLE_DTLS1_3)
        return 1;
#else
        return 0;
#endif
    }
}

/*
 * Test SSL_send_fatal_alert() after the handshake.
 * Test 0: TLSv1.3, client sends the alert
 * Test 1: TLSv1.3, server sends the alert
 * Test 2: TLSv1.2, client sends the alert
 * Test 3: TLSv1.2, server sends the alert
 * Test 4: DTLSv1.2, client sends the alert
 * Test 5: DTLSv1.2, server sends the alert
 * Test 6: DTLSv1.3, client sends the alert
 * Test 7: DTLSv1.3, server sends the alert
 */
static int test_send_fatal_alert(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *sender, *peer;
    int testresult = 0;
    int prot = idx / 2;
    char buf[80];
    static const char *mess = "A test message";
    uint64_t written;

    if (fatal_alert_prot_skip(prot))
        return TEST_skip("Protocol version not usable");

    if (!fatal_alert_setup(prot, 1, &sctx, &cctx, &serverssl, &clientssl))
        goto end;

    sender = (idx % 2 == 0) ? clientssl : serverssl;
    peer = (idx % 2 == 0) ? serverssl : clientssl;

    ERR_clear_error();
    if (!TEST_int_eq(SSL_send_fatal_alert(sender, SSL_AD_ACCESS_DENIED), 1))
        goto end;

    /* No further alert can be sent */
    if (!TEST_int_le(SSL_send_fatal_alert(sender, SSL_AD_ACCESS_DENIED), 0)
        || !TEST_int_eq(SSL_get_error(sender, -1), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_PROTOCOL_IS_SHUTDOWN))
        goto end;
    ERR_clear_error();

    /* The connection can no longer be used to send or receive data */
    if (!TEST_int_le(SSL_write(sender, mess, (int)strlen(mess)), 0)
        || !TEST_int_eq(SSL_get_error(sender, -1), SSL_ERROR_SSL)
        || !TEST_int_le(SSL_read(sender, buf, sizeof(buf)), 0)
        || !TEST_int_eq(SSL_get_error(sender, -1), SSL_ERROR_SSL))
        goto end;
    ERR_clear_error();

    /* SSL_shutdown() must not send a close_notify after a fatal alert */
    written = BIO_number_written(SSL_get_wbio(sender));
    if (!TEST_int_lt(SSL_shutdown(sender), 0)
        || !TEST_uint64_t_eq(BIO_number_written(SSL_get_wbio(sender)),
            written)
        || !TEST_false(SSL_get_shutdown(sender) & SSL_SENT_SHUTDOWN))
        goto end;
    ERR_clear_error();

    /* The peer receives the alert as a fatal error */
    if (!TEST_int_le(SSL_read(peer, buf, sizeof(buf)), 0)
        || !TEST_int_eq(SSL_get_error(peer, -1), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_TLSV1_ALERT_ACCESS_DENIED))
        goto end;

    testresult = 1;

end:
    ERR_clear_error();
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test SSL_send_fatal_alert() while a record from an earlier SSL_write() is
 * still pending. The pending record must be written before the alert.
 * Test 0: TLSv1.3
 * Test 1: TLSv1.2
 */
static int test_send_fatal_alert_pending_write(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char buf[80];
    static const char *mess = "A test message";
    BIO *bretry = NULL, *tmp = NULL;

    if (fatal_alert_prot_skip(idx))
        return TEST_skip("Protocol version not usable");

    if (!TEST_ptr(bretry = BIO_new(bio_s_always_retry()))
        || !fatal_alert_setup(idx, 1, &sctx, &cctx, &serverssl, &clientssl))
        goto end;

    /* Swap the client's write BIO to force a retry */
    tmp = SSL_get_wbio(clientssl);
    if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(clientssl, bretry);
    bretry = NULL;

    if (!TEST_int_eq(SSL_write(clientssl, mess, (int)strlen(mess)), -1)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    /* The alert cannot be sent yet either */
    if (!TEST_int_eq(SSL_send_fatal_alert(clientssl, SSL_AD_INTERNAL_ERROR),
            -1)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    /* A different alert cannot be substituted while retrying */
    if (!TEST_int_eq(SSL_send_fatal_alert(clientssl, SSL_AD_ACCESS_DENIED),
            -1)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_PROTOCOL_IS_SHUTDOWN))
        goto end;
    ERR_clear_error();

    /* Reinstate the original write BIO and retry */
    SSL_set0_wbio(clientssl, tmp);
    tmp = NULL;
    if (!TEST_int_eq(SSL_send_fatal_alert(clientssl, SSL_AD_INTERNAL_ERROR),
            1))
        goto end;

    /* The server reads the pending data, then the alert */
    if (!TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)), (int)strlen(mess))
        || !TEST_mem_eq(buf, strlen(mess), mess, strlen(mess))
        || !TEST_int_le(SSL_read(serverssl, buf, sizeof(buf)), 0)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_TLSV1_ALERT_INTERNAL_ERROR))
        goto end;

    testresult = 1;

end:
    ERR_clear_error();
    BIO_free(bretry);
    BIO_free(tmp);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test SSL_send_fatal_alert() on a connection that has failed internally
 * while the write BIO was blocked, so that libssl's own alert is still queued.
 * The call must fail and must not write that alert or its own alert.
 * Test 0: TLSv1.3
 * Test 1: TLSv1.2
 */
static int test_send_fatal_alert_internal_blocked(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char buf[80];
    /* An application data record that cannot be decrypted */
    static const unsigned char badrec[] = {
        0x17, 0x03, 0x03, 0x00, 0x20,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    BIO *bretry = NULL, *tmp = NULL;
    uint64_t written;

    if (fatal_alert_prot_skip(idx))
        return TEST_skip("Protocol version not usable");

    if (!TEST_ptr(bretry = BIO_new(bio_s_always_retry()))
        || !fatal_alert_setup(idx, 1, &sctx, &cctx, &serverssl, &clientssl))
        goto end;

    /* Swap the client's write BIO so that its alert write blocks */
    tmp = SSL_get_wbio(clientssl);
    if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(clientssl, bretry);
    bretry = NULL;

    /* The client fails internally with SSLfatal() and queues an alert */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(clientssl), badrec,
                         sizeof(badrec)),
            (int)sizeof(badrec))
        || !TEST_int_le(SSL_read(clientssl, buf, sizeof(buf)), 0)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_SSL))
        goto end;
    ERR_clear_error();

    /* Reinstate the original write BIO: the queued alert could now be sent */
    SSL_set0_wbio(clientssl, tmp);
    tmp = NULL;
    written = BIO_number_written(SSL_get_wbio(clientssl));

    /*
     * Neither our alert nor the internally queued one, even with the same
     * description, may be sent.
     */
    if (!TEST_int_eq(SSL_send_fatal_alert(clientssl, SSL_AD_ACCESS_DENIED),
            -1)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_PROTOCOL_IS_SHUTDOWN))
        goto end;
    ERR_clear_error();
    if (!TEST_int_eq(SSL_send_fatal_alert(clientssl, SSL_AD_BAD_RECORD_MAC),
            -1)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_PROTOCOL_IS_SHUTDOWN)
        || !TEST_uint64_t_eq(BIO_number_written(SSL_get_wbio(clientssl)),
            written))
        goto end;
    ERR_clear_error();

    /* The server has received nothing from the client */
    if (!TEST_int_le(SSL_read(serverssl, buf, sizeof(buf)), 0)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_WANT_READ))
        goto end;

    testresult = 1;

end:
    ERR_clear_error();
    BIO_free(bretry);
    BIO_free(tmp);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test SSL_send_fatal_alert() failure cases that leave the connection usable.
 * Test 0: close_notify is not a fatal alert
 * Test 1: a close_notify has already been sent
 * Test 2: user_canceled is not a fatal alert
 */
static int test_send_fatal_alert_errors(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char buf[80];
    static const char *mess = "A test message";
    int expected = SSL_R_INVALID_ALERT;
    uint8_t alert;

    switch (idx) {
    case 0:
        alert = SSL_AD_CLOSE_NOTIFY;
        break;
    case 1:
        alert = SSL_AD_INTERNAL_ERROR;
        expected = SSL_R_PROTOCOL_IS_SHUTDOWN;
        break;
    default:
        alert = SSL_AD_USER_CANCELLED;
        break;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, 0, &sctx, &cctx, cert,
            privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (idx == 1 && !TEST_int_eq(SSL_shutdown(clientssl), 0))
        goto end;

    ERR_clear_error();
    if (!TEST_int_eq(SSL_send_fatal_alert(clientssl, alert), -1)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()), expected))
        goto end;
    ERR_clear_error();

    if (idx != 1) {
        /* Nothing was sent: the connection still works */
        if (!TEST_int_eq(SSL_write(clientssl, mess, (int)strlen(mess)),
                (int)strlen(mess))
            || !TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)),
                (int)strlen(mess)))
            goto end;
    } else {
        /* The server sees a normal close_notify, not an alert */
        if (!TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)), 0)
            || !TEST_int_eq(SSL_get_error(serverssl, 0),
                SSL_ERROR_ZERO_RETURN))
            goto end;
    }

    testresult = 1;

end:
    ERR_clear_error();
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test SSL_send_fatal_alert() by a server during the handshake, between calls
 * to SSL_accept(), after it has sent its first flight.
 * Test 0: TLSv1.3
 * Test 1: TLSv1.2
 * Test 2: DTLSv1.2
 * Test 3: DTLSv1.3
 * Test 4-7: As 0-3, but the alert write blocks first and is retried
 */
static int test_send_fatal_alert_in_handshake(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, ret;
    int prot = idx % 4, blocked = idx >= 4;
    char buf[80];
    BIO *bretry = NULL, *tmp = NULL;

    if (fatal_alert_prot_skip(prot))
        return TEST_skip("Protocol version not usable");

    if (!TEST_ptr(bretry = BIO_new(bio_s_always_retry()))
        || !fatal_alert_setup(prot, 0, &sctx, &cctx, &serverssl, &clientssl))
        goto end;

    /* Send the ClientHello and the server's first flight */
    if (!TEST_int_le(SSL_connect(clientssl), 0)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_WANT_READ)
        || !TEST_int_le(SSL_accept(serverssl), 0)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_WANT_READ))
        goto end;

    ERR_clear_error();
    if (blocked) {
        /* Swap the server's write BIO so that the alert cannot be sent */
        tmp = SSL_get_wbio(serverssl);
        if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
            tmp = NULL;
            goto end;
        }
        SSL_set0_wbio(serverssl, bretry);
        bretry = NULL;

        if (!TEST_int_eq(SSL_send_fatal_alert(serverssl,
                             SSL_AD_HANDSHAKE_FAILURE),
                -1)
            || !TEST_int_eq(SSL_get_error(serverssl, -1),
                SSL_ERROR_WANT_WRITE))
            goto end;

        /* Reinstate the original write BIO and retry */
        SSL_set0_wbio(serverssl, tmp);
        tmp = NULL;
    }
    if (!TEST_int_eq(SSL_send_fatal_alert(serverssl, SSL_AD_HANDSHAKE_FAILURE),
            1))
        goto end;

    /* The server cannot continue the handshake */
    if (!TEST_int_le(SSL_accept(serverssl), 0)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_SSL))
        goto end;
    ERR_clear_error();

    /*
     * The client fails once it reads the alert. In (D)TLSv1.3 the client
     * completes its side of the handshake before it reads the alert.
     */
    ret = SSL_connect(clientssl);
    if (ret == 1)
        ret = SSL_read(clientssl, buf, sizeof(buf));
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_TLS_ALERT_HANDSHAKE_FAILURE))
        goto end;

    testresult = 1;

end:
    ERR_clear_error();
    BIO_free(bretry);
    BIO_free(tmp);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#ifndef OPENSSL_NO_DTLS
/*
 * Test that DTLSv1_handle_timeout() does not retransmit the handshake flight
 * after SSL_send_fatal_alert().
 * Test 0: DTLSv1.2
 * Test 1: DTLSv1.3
 */
static int test_send_fatal_alert_dtls_timer(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    int prot = idx + 2;
    struct timeval timeout;
    uint64_t written;

    if (fatal_alert_prot_skip(prot))
        return TEST_skip("Protocol version not usable");

    if (!fatal_alert_setup(prot, 0, &sctx, &cctx, &serverssl, &clientssl))
        goto end;

    /* Send the ClientHello, which starts the retransmission timer */
    if (!TEST_int_le(SSL_connect(clientssl), 0)
        || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_WANT_READ))
        goto end;

    ERR_clear_error();
    if (!TEST_int_eq(SSL_send_fatal_alert(clientssl, SSL_AD_ACCESS_DENIED), 1))
        goto end;

    /* The timer is stopped, so nothing is retransmitted */
    written = BIO_number_written(SSL_get_wbio(clientssl));
    if (!TEST_false(DTLSv1_get_timeout(clientssl, &timeout))
        || !TEST_int_le(DTLSv1_handle_timeout(clientssl), 0)
        || !TEST_uint64_t_eq(BIO_number_written(SSL_get_wbio(clientssl)),
            written))
        goto end;

    testresult = 1;

end:
    ERR_clear_error();
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif

/*
 * Test bi-directional shutdown.
 * Test 0: TLSv1.2
 * Test 1: TLSv1.2, server continues to read/write after client shutdown
 * Test 2: TLSv1.3, no pending NewSessionTicket messages
 * Test 3: TLSv1.3, pending NewSessionTicket messages
 * Test 4: TLSv1.3, server continues to read/write after client shutdown, server
 *                  sends key update, client reads it
 * Test 5: TLSv1.3, server continues to read/write after client shutdown, server
 *                  sends CertificateRequest, client reads and ignores it
 * Test 6: TLSv1.3, server continues to read/write after client shutdown, client
 *                  doesn't read it
 */
static int test_shutdown(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char msg[] = "A test message";
    char buf[80];
    size_t written, readbytes;
    SSL_SESSION *sess;

#ifdef OPENSSL_NO_TLS1_2
    if (tst <= 1)
        return 1;
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (tst >= 2)
        return 1;
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION,
            (tst <= 1) ? TLS1_2_VERSION
                       : TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (tst == 5)
        SSL_CTX_set_post_handshake_auth(cctx, 1);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (tst == 3) {
        if (!TEST_true(create_bare_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE, 1, 0))
            || !TEST_ptr_ne(sess = SSL_get_session(clientssl), NULL)
            || !TEST_false(SSL_SESSION_is_resumable(sess)))
            goto end;
    } else if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                   SSL_ERROR_NONE))
        || !TEST_ptr_ne(sess = SSL_get_session(clientssl), NULL)
        || !TEST_true(SSL_SESSION_is_resumable(sess))) {
        goto end;
    }

    if (!TEST_int_eq(SSL_shutdown(clientssl), 0))
        goto end;

    if (tst >= 4) {
        /*
         * Reading on the server after the client has sent close_notify should
         * fail and provide SSL_ERROR_ZERO_RETURN
         */
        if (!TEST_false(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
            || !TEST_int_eq(SSL_get_error(serverssl, 0),
                SSL_ERROR_ZERO_RETURN)
            || !TEST_int_eq(SSL_get_shutdown(serverssl),
                SSL_RECEIVED_SHUTDOWN)
            /*
             * Even though we're shutdown on receive we should still be
             * able to write.
             */
            || !TEST_true(SSL_write(serverssl, msg, sizeof(msg))))
            goto end;
        if (tst == 4
            && !TEST_true(SSL_key_update(serverssl,
                SSL_KEY_UPDATE_REQUESTED)))
            goto end;
        if (tst == 5) {
            SSL_set_verify(serverssl, SSL_VERIFY_PEER, NULL);
            if (!TEST_true(SSL_verify_client_post_handshake(serverssl)))
                goto end;
        }
        if ((tst == 4 || tst == 5)
            && !TEST_true(SSL_write(serverssl, msg, sizeof(msg))))
            goto end;
        if (!TEST_int_eq(SSL_shutdown(serverssl), 1))
            goto end;
        if (tst == 4 || tst == 5) {
            /* Should still be able to read data from server */
            if (!TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf),
                    &readbytes))
                || !TEST_size_t_eq(readbytes, sizeof(msg))
                || !TEST_int_eq(memcmp(msg, buf, readbytes), 0)
                || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf),
                    &readbytes))
                || !TEST_size_t_eq(readbytes, sizeof(msg))
                || !TEST_int_eq(memcmp(msg, buf, readbytes), 0))
                goto end;
        }
    }

    /* Writing on the client after sending close_notify shouldn't be possible */
    if (!TEST_false(SSL_write_ex(clientssl, msg, sizeof(msg), &written)))
        goto end;

    if (tst < 4) {
        /*
         * For these tests the client has sent close_notify but it has not yet
         * been received by the server. The server has not sent close_notify
         * yet.
         */
        if (!TEST_int_eq(SSL_shutdown(serverssl), 0)
            /*
             * Writing on the server after sending close_notify shouldn't
             * be possible.
             */
            || !TEST_false(SSL_write_ex(serverssl, msg, sizeof(msg), &written))
            || !TEST_int_eq(SSL_shutdown(clientssl), 1)
            || !TEST_ptr_ne(sess = SSL_get_session(clientssl), NULL)
            || !TEST_true(SSL_SESSION_is_resumable(sess))
            || !TEST_int_eq(SSL_shutdown(serverssl), 1))
            goto end;
    } else if (tst == 4 || tst == 5) {
        /*
         * In this test the client has sent close_notify and it has been
         * received by the server which has responded with a close_notify. The
         * client needs to read the close_notify sent by the server.
         */
        if (!TEST_int_eq(SSL_shutdown(clientssl), 1)
            || !TEST_ptr_ne(sess = SSL_get_session(clientssl), NULL)
            || !TEST_true(SSL_SESSION_is_resumable(sess)))
            goto end;
        /*
         * The client must not have written anything after its close_notify:
         * a KeyUpdate or CertificateRequest received after that is ignored.
         */
        if (!TEST_int_eq(BIO_pending(SSL_get_rbio(serverssl)), 0))
            goto end;
    } else {
        /*
         * tst == 6
         *
         * The client has sent close_notify and is expecting a close_notify
         * back, but instead there is application data first. The shutdown
         * should fail with a fatal error.
         */
        if (!TEST_int_eq(SSL_shutdown(clientssl), -1)
            || !TEST_int_eq(SSL_get_error(clientssl, -1), SSL_ERROR_SSL))
            goto end;
    }

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test that sending close_notify alerts works correctly in the case of a
 * retryable write failure.
 */
static int test_async_shutdown(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    BIO *bretry = BIO_new(bio_s_always_retry()), *tmp = NULL;

    if (!TEST_ptr(bretry))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Close write side of clientssl */
    if (!TEST_int_eq(SSL_shutdown(clientssl), 0))
        goto end;

    tmp = SSL_get_wbio(serverssl);
    if (!TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(serverssl, bretry);
    bretry = NULL;

    /* First server shutdown should fail because of a retrable write failure */
    if (!TEST_int_eq(SSL_shutdown(serverssl), -1)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    /* Second server shutdown should fail for the same reason */
    if (!TEST_int_eq(SSL_shutdown(serverssl), -1)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    SSL_set0_wbio(serverssl, tmp);
    tmp = NULL;

    /* Third server shutdown should send close_notify */
    if (!TEST_int_eq(SSL_shutdown(serverssl), 0))
        goto end;

    /* Fourth server shutdown should read close_notify from client and finish */
    if (!TEST_int_eq(SSL_shutdown(serverssl), 1))
        goto end;

    /* Client should also successfully fully shutdown */
    if (!TEST_int_eq(SSL_shutdown(clientssl), 1))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free(bretry);
    BIO_free(tmp);

    return testresult;
}

/*
 * Test that SSL BIO reports EOF correctly
 * Test 0: EOF after peer close_notify has been received
 * Test 1: EOF after the underlying BIO reports EOF
 */
static int test_ssl_bio_eof(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    BIO *clientbio = BIO_new(BIO_f_ssl());
    char buf[1];
    size_t nbytes = 0;

    if (!TEST_ptr(clientbio))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_int_eq(BIO_set_ssl(clientbio, clientssl, BIO_NOCLOSE), 1))
        goto end;

    /* Check we don't receive EOF in normal flow */
    if (!TEST_true(SSL_write_ex(serverssl, "1", 1, &nbytes)))
        goto end;
    if (!TEST_true(BIO_read_ex(clientbio, buf, 1, &nbytes))
        || !TEST_false(BIO_eof(clientbio)))
        goto end;
    /* Absence of data doesn't cause the EOF state */
    if (!TEST_false(BIO_read_ex(clientbio, buf, 1, &nbytes))
        || !TEST_false(BIO_eof(clientbio)))
        goto end;

    /* In test 0 send close_notify from the server */
    if (tst == 0)
        SSL_shutdown(serverssl);

    /* In test 1 force the underlying BIO_s_mem to report EOF at end of data */
    if (tst == 1) {
        BIO *rbio = SSL_get_rbio(clientssl);
        if (!TEST_ptr(rbio)
            || !TEST_int_eq(BIO_method_type(rbio), BIO_TYPE_MEM))
            goto end;
        if (!TEST_true(BIO_set_mem_eof_return(rbio, 0)))
            goto end;
    }

    /* Now client should observe EOF on the SSL BIO */
    if (!TEST_int_eq(BIO_read_ex(clientbio, buf, 1, &nbytes), 0)
        || !TEST_true(BIO_eof(clientbio)))
        goto end;

    testresult = 1;
end:
    BIO_free_all(clientbio);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
static int cert_cb_cnt;

static int load_chain(const char *file, EVP_PKEY **pkey, X509 **x509,
    STACK_OF(X509) *chain)
{
    char *path = test_mk_file_path(certsdir, file);
    BIO *in = NULL;
    X509 *x = NULL;
    int ok = 0;

    if (path == NULL)
        return 0;
    if ((in = BIO_new(BIO_s_file())) == NULL
        || BIO_read_filename(in, path) <= 0)
        goto out;
    if (pkey == NULL) {
        if ((x = X509_new_ex(libctx, NULL)) == NULL
            || PEM_read_bio_X509(in, &x, NULL, NULL) == NULL)
            goto out;
        if (chain == NULL)
            *x509 = x;
        else if (!sk_X509_push(chain, x))
            goto out;
    } else if (PEM_read_bio_PrivateKey_ex(in, pkey, NULL, NULL,
                   libctx, NULL)
        == NULL) {
        goto out;
    }

    x = NULL;
    ok = 1;
out:
    X509_free(x);
    BIO_free(in);
    OPENSSL_free(path);
    return ok;
}

static int cert_cb(SSL *s, void *arg)
{
    SSL_CTX *ctx = (SSL_CTX *)arg;
    EVP_PKEY *pkey = NULL;
    X509 *x509 = NULL, *x = NULL;
    STACK_OF(X509) *chain = NULL;
    int ret = 0;

    if (cert_cb_cnt == 0) {
        /* Suspend the handshake */
        cert_cb_cnt++;
        return -1;
    } else if (cert_cb_cnt == 1) {
        /*
         * Update the SSL_CTX, set the certificate and private key and then
         * continue the handshake normally.
         */
        if (ctx != NULL && !TEST_ptr(SSL_set_SSL_CTX(s, ctx)))
            return 0;

        if (!TEST_true(SSL_use_certificate_file(s, cert, SSL_FILETYPE_PEM))
            || !TEST_true(SSL_use_PrivateKey_file(s, privkey,
                SSL_FILETYPE_PEM))
            || !TEST_true(SSL_check_private_key(s)))
            return 0;
        cert_cb_cnt++;
        return 1;
    } else if (cert_cb_cnt == 3) {
        int rv;

        chain = sk_X509_new_null();
#ifndef OPENSSL_NO_ML_DSA
        if (SSL_version(s) >= TLS1_3_VERSION
            && fips_provider_version_ge(libctx, 3, 5, 0)) {
            if (!TEST_ptr(chain)
                || !TEST_true(load_chain("root-ml-dsa-44-cert.pem", NULL, NULL, chain))
                || !TEST_true(load_chain("server-ml-dsa-44-cert.pem", NULL, &x509, NULL))
                || !TEST_true(load_chain("server-ml-dsa-44-key.pem", &pkey, NULL, NULL)))
                goto out;
            goto check;
        }
#endif
        if (!TEST_ptr(chain)
            || !TEST_true(load_chain("ca-cert.pem", NULL, NULL, chain))
            || !TEST_true(load_chain("root-cert.pem", NULL, NULL, chain))
            || !TEST_true(load_chain("p256-ee-rsa-ca-cert.pem", NULL,
                &x509, NULL))
            || !TEST_true(load_chain("p256-ee-rsa-ca-key.pem", &pkey,
                NULL, NULL)))
            goto out;

#ifndef OPENSSL_NO_ML_DSA
    check:
#endif
        rv = SSL_check_chain(s, x509, pkey, chain);
        /*
         * If the cert doesn't show as valid here (e.g., because we don't
         * have any shared sigalgs), then we will not set it, and there will
         * be no certificate at all on the SSL or SSL_CTX.  This, in turn,
         * will cause tls_choose_sigalgs() to fail the connection.
         */
        if ((rv & (CERT_PKEY_VALID | CERT_PKEY_CA_SIGNATURE))
            == (CERT_PKEY_VALID | CERT_PKEY_CA_SIGNATURE)) {
            if (!SSL_use_cert_and_key(s, x509, pkey, NULL, 1))
                goto out;
        }

        ret = 1;
    }

    /* Abort the handshake */
out:
    EVP_PKEY_free(pkey);
    X509_free(x509);
    X509_free(x);
    OSSL_STACK_OF_X509_free(chain);
    return ret;
}

/*
 * Test the certificate callback.
 * Test 0: Callback fails
 * Test 1: Success - no SSL_set_SSL_CTX() in the callback
 * Test 2: Success - SSL_set_SSL_CTX() in the callback
 * Test 3: Success - Call SSL_check_chain from the callback
 * Test 4: Failure - SSL_check_chain fails from callback due to bad cert in the
 *                   chain
 * Test 5: Failure - SSL_check_chain fails from callback due to bad ee cert
 */
static int test_cert_cb_int(int prot, int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL, *snictx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, ret;

#ifdef OPENSSL_NO_EC
    /* We use an EC cert in these tests with TLS 1.2 or absent ML-DSA */
    if (tst >= 3)
        return 1;
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            prot,
            prot,
            &sctx, &cctx, NULL, NULL)))
        goto end;

    if (tst == 0)
        cert_cb_cnt = -1;
    else if (tst >= 3)
        cert_cb_cnt = 3;
    else
        cert_cb_cnt = 0;

    if (tst == 2) {
        snictx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
        if (!TEST_ptr(snictx))
            goto end;
    }

    SSL_CTX_set_cert_cb(sctx, cert_cb, snictx);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (tst == 3) {
        if (!TEST_true(SSL_set1_sigalgs_list(clientssl,
                "rsa_pss_rsae_sha256:rsa_pkcs1_sha256:"
                "?ecdsa_secp256r1_sha256:?mldsa44"))
            || !TEST_true(SSL_set1_sigalgs_list(serverssl,
                "rsa_pss_rsae_sha256:rsa_pkcs1_sha256:"
                "?ecdsa_secp256r1_sha256:?mldsa44")))
            goto end;
    } else if (tst == 4) {
        /*
         * We cause SSL_check_chain() to fail by specifying sig_algs that
         * the chain doesn't meet (root either RSA or ML-DSA).
         */
        if (!TEST_true(SSL_set1_sigalgs_list(clientssl,
                "ecdsa_secp256r1_sha256"))
            || !TEST_true(SSL_set1_sigalgs_list(serverssl,
                "?ecdsa_secp256r1_sha256:?mldsa44")))
            goto end;
    } else if (tst == 5) {
        /*
         * We cause SSL_check_chain() to fail by specifying sig_algs that
         * the ee cert doesn't meet (the ee uses an ECDSA or ML-DSA cert)
         */
        if (!TEST_true(SSL_set1_sigalgs_list(clientssl,
                "rsa_pss_rsae_sha256:rsa_pkcs1_sha256"))
            || !TEST_true(SSL_set1_sigalgs_list(serverssl,
                "rsa_pss_rsae_sha256:rsa_pkcs1_sha256:"
                "?ecdsa_secp256r1_sha256:?mldsa44")))
            goto end;
    }

    ret = create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE);
    if (!TEST_true(tst == 0 || tst == 4 || tst == 5 ? !ret : ret)
        || (tst > 0
            && !TEST_int_eq((cert_cb_cnt - 2) * (cert_cb_cnt - 3), 0))) {
        goto end;
    }

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_CTX_free(snictx);

    return testresult;
}

/* The value SSL_check_chain() returned in check_chain_pss_cb(). */
static int check_chain_pss_flags;

/*
 * Server certificate callback: records SSL_check_chain() for a chain whose
 * leaf and intermediate are RSASSA-PSS signed, then serves that chain.
 */
static int check_chain_pss_cb(SSL *s, void *arg)
{
    EVP_PKEY *pkey = NULL;
    X509 *x509 = NULL;
    STACK_OF(X509) *chain = NULL;
    int ret = 0;

    if (!TEST_ptr(chain = sk_X509_new_null())
        || !TEST_true(load_chain("ca-pss-cert.pem", NULL, NULL, chain))
        || !TEST_true(load_chain("ee-pss-cert.pem", NULL, &x509, NULL))
        || !TEST_true(load_chain("ee-key.pem", &pkey, NULL, NULL)))
        goto out;

    check_chain_pss_flags = SSL_check_chain(s, x509, pkey, chain);
    if (!TEST_true(SSL_use_cert_and_key(s, x509, pkey, chain, 1)))
        goto out;

    ret = 1;
out:
    EVP_PKEY_free(pkey);
    X509_free(x509);
    OSSL_STACK_OF_X509_free(chain);
    return ret;
}

/*
 * SSL_check_chain() on a chain whose leaf and intermediate are RSASSA-PSS
 * signed, with the client offering RSA-PSS and RSA PKCS#1 signature schemes.
 * Test 0: TLS 1.2
 * Test 1: TLS 1.3
 */
static int test_check_chain_pss(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int prot = tst == 0 ? TLS1_2_VERSION : TLS1_3_VERSION;
    int testresult = 0;

#if defined(OPENSSL_NO_TLS1_2)
    if (tst == 0)
        return TEST_skip("TLS 1.2 is disabled");
#endif /* defined(OPENSSL_NO_TLS1_2) */
#if defined(OSSL_NO_USABLE_TLS1_3)
    if (tst == 1)
        return TEST_skip("TLS 1.3 is disabled");
#endif /* defined(OSSL_NO_USABLE_TLS1_3) */

    check_chain_pss_flags = 0;
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), prot, prot, &sctx, &cctx, NULL, NULL)))
        goto end;
    SSL_CTX_set_cert_cb(sctx, check_chain_pss_cb, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set1_sigalgs_list(clientssl,
            "rsa_pss_pss_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256"))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    testresult = TEST_true((check_chain_pss_flags & CERT_PKEY_VALID) != 0);
    testresult &= TEST_true((check_chain_pss_flags & CERT_PKEY_EE_SIGNATURE) != 0);
    testresult &= TEST_true((check_chain_pss_flags & CERT_PKEY_CA_SIGNATURE) != 0);
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

static int test_cert_cb(int tst)
{
    int testresult = 1;

#ifndef OPENSSL_NO_TLS1_2
    testresult &= test_cert_cb_int(TLS1_2_VERSION, tst);
#endif
#ifndef OSSL_NO_USABLE_TLS1_3
    testresult &= test_cert_cb_int(TLS1_3_VERSION, tst);
#endif

    return testresult;
}

static int client_cert_cb(SSL *ssl, X509 **x509, EVP_PKEY **pkey)
{
    X509 *xcert;
    EVP_PKEY *privpkey;
    BIO *in = NULL;
    BIO *priv_in = NULL;

    /* Check that SSL_get0_peer_certificate() returns something sensible */
    if (!TEST_ptr(SSL_get0_peer_certificate(ssl)))
        return 0;

    in = BIO_new_file(cert, "r");
    if (!TEST_ptr(in))
        return 0;

    if (!TEST_ptr(xcert = X509_new_ex(libctx, NULL))
        || !TEST_ptr(PEM_read_bio_X509(in, &xcert, NULL, NULL))
        || !TEST_ptr(priv_in = BIO_new_file(privkey, "r"))
        || !TEST_ptr(privpkey = PEM_read_bio_PrivateKey_ex(priv_in, NULL,
                         NULL, NULL,
                         libctx, NULL)))
        goto err;

    *x509 = xcert;
    *pkey = privpkey;

    BIO_free(in);
    BIO_free(priv_in);
    return 1;
err:
    X509_free(xcert);
    BIO_free(in);
    BIO_free(priv_in);
    return 0;
}

static int test_client_cert_cb(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

#ifdef OPENSSL_NO_TLS1_2
    if (tst == 0)
        return 1;
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (tst == 1)
        return 1;
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION,
            tst == 0 ? TLS1_2_VERSION
                     : TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * Test that setting a client_cert_cb results in a client certificate being
     * sent.
     */
    SSL_CTX_set_client_cert_cb(cctx, client_cert_cb);
    SSL_CTX_set_verify(sctx,
        SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        verify_cb);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * Test setting certificate authorities on both client and server.
 *
 * Test 0: SSL_CTX_set0_CA_list() only
 * Test 1: Both SSL_CTX_set0_CA_list() and SSL_CTX_set_client_CA_list()
 * Test 2: Only SSL_CTX_set_client_CA_list()
 */
static int test_ca_names_int(int prot, int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    size_t i;
    X509_NAME *name[] = { NULL, NULL, NULL, NULL };
    char *strnames[] = { "Jack", "Jill", "John", "Joanne" };
    STACK_OF(X509_NAME) *sk1 = NULL, *sk2 = NULL;
    const STACK_OF(X509_NAME) *sktmp = NULL;

    for (i = 0; i < OSSL_NELEM(name); i++) {
        name[i] = X509_NAME_new();
        if (!TEST_ptr(name[i])
            || !TEST_true(X509_NAME_add_entry_by_txt(name[i], "CN",
                MBSTRING_ASC,
                (unsigned char *)
                    strnames[i],
                -1, -1, 0)))
            goto end;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION,
            prot,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);

    if (tst == 0 || tst == 1) {
        if (!TEST_ptr(sk1 = sk_X509_NAME_new_null())
            || !TEST_true(sk_X509_NAME_push(sk1, X509_NAME_dup(name[0])))
            || !TEST_true(sk_X509_NAME_push(sk1, X509_NAME_dup(name[1])))
            || !TEST_ptr(sk2 = sk_X509_NAME_new_null())
            || !TEST_true(sk_X509_NAME_push(sk2, X509_NAME_dup(name[0])))
            || !TEST_true(sk_X509_NAME_push(sk2, X509_NAME_dup(name[1]))))
            goto end;

        SSL_CTX_set0_CA_list(sctx, sk1);
        SSL_CTX_set0_CA_list(cctx, sk2);
        sk1 = sk2 = NULL;
    }
    if (tst == 1 || tst == 2) {
        if (!TEST_ptr(sk1 = sk_X509_NAME_new_null())
            || !TEST_true(sk_X509_NAME_push(sk1, X509_NAME_dup(name[2])))
            || !TEST_true(sk_X509_NAME_push(sk1, X509_NAME_dup(name[3])))
            || !TEST_ptr(sk2 = sk_X509_NAME_new_null())
            || !TEST_true(sk_X509_NAME_push(sk2, X509_NAME_dup(name[2])))
            || !TEST_true(sk_X509_NAME_push(sk2, X509_NAME_dup(name[3]))))
            goto end;

        SSL_CTX_set_client_CA_list(sctx, sk1);
        SSL_CTX_set_client_CA_list(cctx, sk2);
        sk1 = sk2 = NULL;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /*
     * We only expect certificate authorities to have been sent to the server
     * if we are using TLSv1.3 and SSL_set0_CA_list() was used
     */
    sktmp = SSL_get0_peer_CA_list(serverssl);
    if (prot == TLS1_3_VERSION
        && (tst == 0 || tst == 1)) {
        if (!TEST_ptr(sktmp)
            || !TEST_int_eq(sk_X509_NAME_num(sktmp), 2)
            || !TEST_int_eq(X509_NAME_cmp(sk_X509_NAME_value(sktmp, 0),
                                name[0]),
                0)
            || !TEST_int_eq(X509_NAME_cmp(sk_X509_NAME_value(sktmp, 1),
                                name[1]),
                0))
            goto end;
    } else if (!TEST_ptr_null(sktmp)) {
        goto end;
    }

    /*
     * In all tests we expect certificate authorities to have been sent to the
     * client. However, SSL_set_client_CA_list() should override
     * SSL_set0_CA_list()
     */
    sktmp = SSL_get0_peer_CA_list(clientssl);
    if (!TEST_ptr(sktmp)
        || !TEST_int_eq(sk_X509_NAME_num(sktmp), 2)
        || !TEST_int_eq(X509_NAME_cmp(sk_X509_NAME_value(sktmp, 0),
                            name[tst == 0 ? 0 : 2]),
            0)
        || !TEST_int_eq(X509_NAME_cmp(sk_X509_NAME_value(sktmp, 1),
                            name[tst == 0 ? 1 : 3]),
            0))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    for (i = 0; i < OSSL_NELEM(name); i++)
        X509_NAME_free(name[i]);
    sk_X509_NAME_pop_free(sk1, X509_NAME_free);
    sk_X509_NAME_pop_free(sk2, X509_NAME_free);

    return testresult;
}
#endif

static int test_ca_names(int tst)
{
    int testresult = 1;

#ifndef OPENSSL_NO_TLS1_2
    testresult &= test_ca_names_int(TLS1_2_VERSION, tst);
#endif
#ifndef OSSL_NO_USABLE_TLS1_3
    testresult &= test_ca_names_int(TLS1_3_VERSION, tst);
#endif

    return testresult;
}

#ifndef OPENSSL_NO_TLS1_2
static const char *multiblock_cipherlist_data[] = {
    "AES128-SHA",
    "AES128-SHA256",
    "AES256-SHA",
    "AES256-SHA256",
};

/* Reduce the fragment size - so the multiblock test buffer can be small */
#define MULTIBLOCK_FRAGSIZE 512

static int test_multiblock_write(int test_index)
{
    static const char *fetchable_ciphers[] = {
        "AES-128-CBC-HMAC-SHA1",
        "AES-128-CBC-HMAC-SHA256",
        "AES-256-CBC-HMAC-SHA1",
        "AES-256-CBC-HMAC-SHA256"
    };
    const char *cipherlist = multiblock_cipherlist_data[test_index];
    const SSL_METHOD *smeth = TLS_server_method();
    const SSL_METHOD *cmeth = TLS_client_method();
    int min_version = TLS1_VERSION;
    int max_version = TLS1_2_VERSION; /* Don't select TLS1_3 */
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;

    /*
     * Choose a buffer large enough to perform a multi-block operation
     * i.e: write_len >= 4 * frag_size
     * 9 * is chosen so that multiple multiblocks are used + some leftover.
     */
    unsigned char msg[MULTIBLOCK_FRAGSIZE * 9] = { 0 };
    unsigned char buf[sizeof(msg)] = { 0 }, *p = buf;
    size_t readbytes, written, len;
    EVP_CIPHER *ciph = NULL;

    /*
     * Check if the cipher exists before attempting to use it since it only has
     * a hardware specific implementation.
     */
    ciph = EVP_CIPHER_fetch(libctx, fetchable_ciphers[test_index], "");
    if (ciph == NULL) {
        TEST_skip("Multiblock cipher is not available for %s", cipherlist);
        return 1;
    }
    EVP_CIPHER_free(ciph);

    /* Set up a buffer with some data that will be sent to the client */
    RAND_bytes(msg, sizeof(msg));

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, min_version,
            max_version, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_max_send_fragment(sctx, MULTIBLOCK_FRAGSIZE)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /* settings to force it to use AES-CBC-HMAC_SHA */
    SSL_set_options(serverssl, SSL_OP_NO_ENCRYPT_THEN_MAC);
    if (!TEST_true(SSL_CTX_set_cipher_list(cctx, cipherlist)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_true(SSL_write_ex(serverssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg)))
        goto end;

    len = written;
    while (len > 0) {
        if (!TEST_true(SSL_read_ex(clientssl, p, MULTIBLOCK_FRAGSIZE, &readbytes)))
            goto end;
        p += readbytes;
        len -= readbytes;
    }
    if (!TEST_mem_eq(msg, sizeof(msg), buf, sizeof(buf)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* OPENSSL_NO_TLS1_2 */

static int test_session_timeout(int test)
{
    /*
     * Test session ordering and timeout
     * Can't explicitly test performance of the new code,
     * but can test to see if the ordering of the sessions
     * are correct, and they are removed as expected
     */
    SSL_SESSION *early = NULL;
    SSL_SESSION *middle = NULL;
    SSL_SESSION *late = NULL;
    SSL_CTX *ctx;
    int testresult = 0;
    time_t now = time(NULL);
#define TIMEOUT 10

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_method()))
        || !TEST_ptr(early = SSL_SESSION_new())
        || !TEST_ptr(middle = SSL_SESSION_new())
        || !TEST_ptr(late = SSL_SESSION_new()))
        goto end;

    /* assign unique session ids */
    early->session_id_length = SSL3_SSL_SESSION_ID_LENGTH;
    memset(early->session_id, 1, SSL3_SSL_SESSION_ID_LENGTH);
    middle->session_id_length = SSL3_SSL_SESSION_ID_LENGTH;
    memset(middle->session_id, 2, SSL3_SSL_SESSION_ID_LENGTH);
    late->session_id_length = SSL3_SSL_SESSION_ID_LENGTH;
    memset(late->session_id, 3, SSL3_SSL_SESSION_ID_LENGTH);

    if (!TEST_int_eq(SSL_CTX_add_session(ctx, early), 1)
        || !TEST_int_eq(SSL_CTX_add_session(ctx, middle), 1)
        || !TEST_int_eq(SSL_CTX_add_session(ctx, late), 1))
        goto end;

    /* Make sure they are all added */
    if (!TEST_ptr(early->prev)
        || !TEST_ptr(middle->prev)
        || !TEST_ptr(late->prev))
        goto end;

    if (!TEST_time_t_ne(SSL_SESSION_set_time_ex(early, now - 10), 0)
        || !TEST_time_t_ne(SSL_SESSION_set_time_ex(middle, now), 0)
        || !TEST_time_t_ne(SSL_SESSION_set_time_ex(late, now + 10), 0))
        goto end;

    if (!TEST_int_ne(SSL_SESSION_set_timeout(early, TIMEOUT), 0)
        || !TEST_int_ne(SSL_SESSION_set_timeout(middle, TIMEOUT), 0)
        || !TEST_int_ne(SSL_SESSION_set_timeout(late, TIMEOUT), 0))
        goto end;

    /* Make sure they are all still there */
    if (!TEST_ptr(early->prev)
        || !TEST_ptr(middle->prev)
        || !TEST_ptr(late->prev))
        goto end;

    /* Make sure they are in the expected order */
    if (!TEST_ptr_eq(late->next, middle)
        || !TEST_ptr_eq(middle->next, early)
        || !TEST_ptr_eq(early->prev, middle)
        || !TEST_ptr_eq(middle->prev, late))
        goto end;

    /* This should remove "early" */
    SSL_CTX_flush_sessions_ex(ctx, now + TIMEOUT - 1);
    if (!TEST_ptr_null(early->prev)
        || !TEST_ptr(middle->prev)
        || !TEST_ptr(late->prev))
        goto end;

    /* This should remove "middle" */
    SSL_CTX_flush_sessions_ex(ctx, now + TIMEOUT + 1);
    if (!TEST_ptr_null(early->prev)
        || !TEST_ptr_null(middle->prev)
        || !TEST_ptr(late->prev))
        goto end;

    /* This should remove "late" */
    SSL_CTX_flush_sessions_ex(ctx, now + TIMEOUT + 11);
    if (!TEST_ptr_null(early->prev)
        || !TEST_ptr_null(middle->prev)
        || !TEST_ptr_null(late->prev))
        goto end;

    /* Add them back in again */
    if (!TEST_int_eq(SSL_CTX_add_session(ctx, early), 1)
        || !TEST_int_eq(SSL_CTX_add_session(ctx, middle), 1)
        || !TEST_int_eq(SSL_CTX_add_session(ctx, late), 1))
        goto end;

    /* Make sure they are all added */
    if (!TEST_ptr(early->prev)
        || !TEST_ptr(middle->prev)
        || !TEST_ptr(late->prev))
        goto end;

    /* This should remove all of them */
    SSL_CTX_flush_sessions_ex(ctx, 0);
    if (!TEST_ptr_null(early->prev)
        || !TEST_ptr_null(middle->prev)
        || !TEST_ptr_null(late->prev))
        goto end;

    (void)SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_UPDATE_TIME | SSL_CTX_get_session_cache_mode(ctx));

    /* make sure |now| is NOT  equal to the current time */
    now -= 10;
    if (!TEST_time_t_ne(SSL_SESSION_set_time_ex(early, now), 0)
        || !TEST_int_eq(SSL_CTX_add_session(ctx, early), 1)
        || !TEST_time_t_ne(SSL_SESSION_get_time_ex(early), now))
        goto end;

    testresult = 1;
end:
    SSL_CTX_free(ctx);
    SSL_SESSION_free(early);
    SSL_SESSION_free(middle);
    SSL_SESSION_free(late);
    return testresult;
}

/*
 * Test that a session cache overflow works as expected
 * Test 0: TLSv1.3, timeout on new session later than old session
 * Test 1: TLSv1.2, timeout on new session later than old session
 * Test 2: TLSv1.3, timeout on new session earlier than old session
 * Test 3: TLSv1.2, timeout on new session earlier than old session
 * Test 4: DTLSv1.3, timeout on new session later than old session
 * Test 5: DTLSv1.2, timeout on new session later than old session
 * Test 6: DTLSv1.3, timeout on new session earlier than old session
 * Test 7: DTLSv1.2, timeout on new session earlier than old session
 */
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2) \
    || !defined(OSSL_NO_USABLE_DTLS1_3) || !defined(OPENSSL_NO_DTLS1_2)
static int test_session_cache_overflow(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 4;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
        idx -= 4;
        vermax = (idx % 2 == 0) ? DTLS1_3_VERSION : DTLS1_2_VERSION;

#if defined(OSSL_NO_USABLE_DTLS1_3) && defined(OPENSSL_NO_DTLS1_2)
        testresult = TEST_skip("DTLSv1.3 and DTLSv1.2 are disabled");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;
        vermax = (idx % 2 == 0) ? TLS1_3_VERSION : TLS1_2_VERSION;

#if defined(OSSL_NO_USABLE_TLS1_3) && defined(OPENSSL_NO_TLS1_2)
        testresult = TEST_skip("TLSv1.3 and TLSv1.2 are disabled");
        goto end;
#endif
    }

    get_sess_val = NULL;

#ifdef OSSL_NO_USABLE_TLS1_3
    /* If no TLSv1.3 available then do nothing in this case */
    if (idx % 2 == 0 && !testdtls) {
        testresult = TEST_skip("No TLSv1.3 available");
        goto end;
    }
#endif
#ifdef OPENSSL_NO_TLS1_2
    /* If no TLSv1.2 available then do nothing in this case */
    if (idx % 2 == 1 && !testdtls) {
        testresult = TEST_skip("No TLSv1.2 available");
        goto end;
    }
#endif
#ifdef OSSL_NO_USABLE_DTLS1_3
    /* If no DTLSv1.3 available then do nothing in this case */
    if (idx % 2 == 0 && testdtls) {
        testresult = TEST_skip("No DTLSv1.3 available");
        goto end;
    }
#endif
#ifdef OPENSSL_NO_DTLS1_2
    /* If no DTLSv1.2 available then do nothing in this case */
    if (idx % 2 == 1 && testdtls) {
        testresult = TEST_skip("No DTLSv1.2 available");
        goto end;
    }
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET)))
        goto end;

    SSL_CTX_sess_set_get_cb(sctx, get_session_cb);
    get_sess_val = NULL;

    SSL_CTX_sess_set_cache_size(sctx, 1);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (idx > 1) {
        sess = SSL_get_session(serverssl);
        if (!TEST_ptr(sess))
            goto end;

        /*
         * Cause this session to have a longer timeout than the next session to
         * be added.
         */
        if (!TEST_true(SSL_SESSION_set_timeout(sess, LONG_MAX))) {
            sess = NULL;
            goto end;
        }
        sess = NULL;
    }

    SSL_shutdown(serverssl);
    SSL_shutdown(clientssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /*
     * Session cache size is 1 and we already populated the cache with a session
     * so the next connection should cause an overflow.
     */

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * The session we just negotiated may have been already removed from the
     * internal cache - but we will return it anyway from our external cache.
     */
    get_sess_val = SSL_get1_session(serverssl);
    if (!TEST_ptr(get_sess_val))
        goto end;
    sess = SSL_get1_session(clientssl);
    if (!TEST_ptr(sess))
        goto end;

    SSL_shutdown(serverssl);
    SSL_shutdown(clientssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_session(clientssl, sess)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(get_sess_val);
    get_sess_val = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_SESSION_free(sess);

    return testresult;
}
#endif /*                                                                     \
        * !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2)      \
        * || !defined(OSSL_NO_USABLE_DTLS1_3) || !defined(OPENSSL_NO_DTLS1_2) \
        */

/*
 * Test 0: Client sets servername and server acknowledges it (TLSv1.2)
 * Test 1: Client sets servername and server does not acknowledge it (TLSv1.2)
 * Test 2: Client sets inconsistent servername on resumption (TLSv1.2)
 * Test 3: Client does not set servername on initial handshake (TLSv1.2)
 * Test 4: Client does not set servername on resumption handshake (TLSv1.2)
 * Test 5: Client sets servername and server acknowledges it (TLSv1.3)
 * Test 6: Client sets servername and server does not acknowledge it (TLSv1.3)
 * Test 7: Client sets inconsistent servername on resumption (TLSv1.3)
 * Test 8: Client does not set servername on initial handshake(TLSv1.3)
 * Test 9: Client does not set servername on resumption handshake (TLSv1.3)
 */
static int test_servername(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    const char *sexpectedhost = NULL, *cexpectedhost = NULL;

#ifdef OPENSSL_NO_TLS1_2
    if (tst <= 4)
        return 1;
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (tst >= 5)
        return 1;
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_VERSION,
            (tst <= 4) ? TLS1_2_VERSION
                       : TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (tst != 1 && tst != 6) {
        if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx,
                hostname_cb)))
            goto end;
    }

    if (tst != 3 && tst != 8) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "goodhost")))
            goto end;
        sexpectedhost = cexpectedhost = "goodhost";
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_str_eq(SSL_get_servername(clientssl, TLSEXT_NAMETYPE_host_name),
            cexpectedhost)
        || !TEST_str_eq(SSL_get_servername(serverssl,
                            TLSEXT_NAMETYPE_host_name),
            sexpectedhost))
        goto end;

    /* Now repeat with a resumption handshake */

    if (!TEST_int_eq(SSL_shutdown(clientssl), 0)
        || !TEST_ptr_ne(sess = SSL_get1_session(clientssl), NULL)
        || !TEST_true(SSL_SESSION_is_resumable(sess))
        || !TEST_int_eq(SSL_shutdown(serverssl), 0))
        goto end;

    SSL_free(clientssl);
    SSL_free(serverssl);
    clientssl = serverssl = NULL;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(SSL_set_session(clientssl, sess)))
        goto end;

    sexpectedhost = cexpectedhost = "goodhost";
    if (tst == 2 || tst == 7) {
        /* Set an inconsistent hostname */
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "altgoodhost")))
            goto end;
        /*
         * In TLSv1.2 we expect the hostname from the original handshake, in
         * TLSv1.3 we expect the hostname from this handshake
         */
        if (tst == 7)
            sexpectedhost = cexpectedhost = "altgoodhost";

        if (!TEST_str_eq(SSL_get_servername(clientssl,
                             TLSEXT_NAMETYPE_host_name),
                "altgoodhost"))
            goto end;
    } else if (tst == 4 || tst == 9) {
        /*
         * A TLSv1.3 session does not associate a session with a servername,
         * but a TLSv1.2 session does.
         */
        if (tst == 9)
            sexpectedhost = cexpectedhost = NULL;

        if (!TEST_str_eq(SSL_get_servername(clientssl,
                             TLSEXT_NAMETYPE_host_name),
                cexpectedhost))
            goto end;
    } else {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "goodhost")))
            goto end;
        /*
         * In a TLSv1.2 resumption where the hostname was not acknowledged
         * we expect the hostname on the server to be empty. On the client we
         * return what was requested in this case.
         *
         * Similarly if the client didn't set a hostname on an original TLSv1.2
         * session but is now, the server hostname will be empty, but the client
         * is as we set it.
         */
        if (tst == 1 || tst == 3)
            sexpectedhost = NULL;

        if (!TEST_str_eq(SSL_get_servername(clientssl,
                             TLSEXT_NAMETYPE_host_name),
                "goodhost"))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl))
        || !TEST_str_eq(SSL_get_servername(clientssl,
                            TLSEXT_NAMETYPE_host_name),
            cexpectedhost)
        || !TEST_str_eq(SSL_get_servername(serverssl,
                            TLSEXT_NAMETYPE_host_name),
            sexpectedhost))
        goto end;

    testresult = 1;

end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int test_unknown_sigalgs_groups(void)
{
    int ret = 0;
    SSL_CTX *ctx = NULL;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method())))
        goto end;

    if (!TEST_int_gt(SSL_CTX_set1_sigalgs_list(ctx,
                         "RSA+SHA256:?nonexistent:?RSA+SHA512"),
            0))
        goto end;
    if (!TEST_size_t_eq(ctx->cert->conf_sigalgslen, 2)
        || !TEST_int_eq(ctx->cert->conf_sigalgs[0], TLSEXT_SIGALG_rsa_pkcs1_sha256)
        || !TEST_int_eq(ctx->cert->conf_sigalgs[1], TLSEXT_SIGALG_rsa_pkcs1_sha512))
        goto end;

    if (!TEST_int_gt(SSL_CTX_set1_client_sigalgs_list(ctx,
                         "RSA+SHA256:?nonexistent:?RSA+SHA512"),
            0))
        goto end;
    if (!TEST_size_t_eq(ctx->cert->client_sigalgslen, 2)
        || !TEST_int_eq(ctx->cert->client_sigalgs[0], TLSEXT_SIGALG_rsa_pkcs1_sha256)
        || !TEST_int_eq(ctx->cert->client_sigalgs[1], TLSEXT_SIGALG_rsa_pkcs1_sha512))
        goto end;

    if (!TEST_int_le(SSL_CTX_set1_groups_list(ctx,
                         "nonexistent"),
            0))
        goto end;

    if (!TEST_int_gt(SSL_CTX_set1_groups_list(ctx,
                         "?nonexistent1:?nonexistent2:?nonexistent3"),
            0))
        goto end;

#ifndef OPENSSL_NO_EC
    if (!TEST_int_le(SSL_CTX_set1_groups_list(ctx,
                         "P-256:nonexistent"),
            0))
        goto end;

    if (!TEST_int_gt(SSL_CTX_set1_groups_list(ctx,
                         "P-384:?nonexistent:?P-521"),
            0))
        goto end;
    if (!TEST_size_t_eq(ctx->ext.supportedgroups_len, 2)
        || !TEST_int_eq(ctx->ext.supportedgroups[0], OSSL_TLS_GROUP_ID_secp384r1)
        || !TEST_int_eq(ctx->ext.supportedgroups[1], OSSL_TLS_GROUP_ID_secp521r1))
        goto end;
#endif

    ret = 1;
end:
    SSL_CTX_free(ctx);
    return ret;
}

#if (!defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_DH)) || !defined(OPENSSL_NO_ML_KEM)
static int test_configuration_of_groups(void)
{
    int ret = 0;
    SSL_CTX *ctx = NULL;
    size_t groups_len;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method())))
        goto end;
    groups_len = ctx->ext.supportedgroups_len;

    if (!TEST_size_t_gt(groups_len, 0)
        || !TEST_int_gt(SSL_CTX_set1_groups_list(ctx, "DEFAULT"), 0)
        || !TEST_size_t_eq(ctx->ext.supportedgroups_len, groups_len))
        goto end;

    if (!TEST_int_gt(SSL_CTX_set1_groups_list(ctx, "DEFAULT:-?P-256"), 0)
#if !defined(OPENSSL_NO_EC)
        || !TEST_size_t_eq(ctx->ext.supportedgroups_len, groups_len - 1)
#else
        || !TEST_size_t_eq(ctx->ext.supportedgroups_len, groups_len)
#endif
    )
        goto end;

#if !defined(OPENSSL_NO_EC)
    if (!TEST_int_gt(SSL_CTX_set1_groups_list(ctx, "?P-256:?P-521:-?P-256"), 0)
        || !TEST_size_t_eq(ctx->ext.supportedgroups_len, 1)
        || !TEST_int_eq(ctx->ext.supportedgroups[0], OSSL_TLS_GROUP_ID_secp521r1))
        goto end;
#endif

    ret = 1;

end:
    SSL_CTX_free(ctx);
    return ret;
}
#endif

#if !defined(OPENSSL_NO_TLS1_3) \
    && !defined(OPENSSL_NO_INTEGRITY_ONLY_CIPHERS)
static int cipher_list_has_name(const SSL_CTX *ctx, const char *name)
{
    STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(ctx);
    int i;

    for (i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
        const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(ciphers, i);

        if (strcmp(SSL_CIPHER_get_name(cipher), name) == 0)
            return 1;
    }
    return 0;
}

/*
 * Test 0: NULL is available, so eNULL and the integrity-only ciphersuites
 *         are available.
 * Test 1: NULL is unavailable, so eNULL and the integrity-only ciphersuites
 *         are unavailable, while an ordinary AES ciphersuite remains usable.
 */
static int test_null_cipher_availability(int idx)
{
    /*
     * SSL_CTX needs AES-256-CBC for ticket encryption. The forwarded
     * CTR-DRBG also needs AES-256-CTR and AES-256-ECB.
     */
    static const char *cipher_filters[] = {
        "AES-256-CBC:AES-256-CTR:AES-256-ECB:AES-128-GCM:NULL",
        "AES-256-CBC:AES-256-CTR:AES-256-ECB:AES-128-GCM"
    };
    OSSL_LIB_CTX *tmpctx = NULL;
    OSSL_PROVIDER *filterprov = NULL;
    SSL_CTX *ctx = NULL;
    int null_available = idx == 0;
    int testresult = 0;

    ERR_clear_error();

    /* Check that the test index is valid */
    if (!TEST_int_ge(idx, 0)
        || !TEST_int_lt(idx, (int)OSSL_NELEM(cipher_filters)))
        goto end;

    /* Load the filter provider to simulate availability of the "NULL" cipher */
    if (!TEST_ptr(tmpctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(tmpctx, "filter",
            filter_provider_init))
        || !TEST_ptr(filterprov = OSSL_PROVIDER_load(tmpctx, "filter"))
        || !TEST_true(filter_provider_set_filter(OSSL_OP_CIPHER,
            cipher_filters[idx]))
        || !TEST_ptr(ctx = SSL_CTX_new_ex(tmpctx, NULL, TLS_method()))
        || !TEST_ulong_eq(ERR_peek_error(), 0)
        || !TEST_int_eq(SSL_CTX_set_cipher_list(ctx, "eNULL"),
            null_available))
        goto end;

    if (!null_available)
        ERR_clear_error();

    /*
     * Even though the NULL cipher is not available the ciphersuites exists,
     * hence SSL_CTX_set_ciphersuites() will succeed.
     * However when the cipher suite list is loaded integrity only ciphersuites
     * will not appear in the list.
     */
    if (!TEST_true(SSL_CTX_set_ciphersuites(ctx,
            "TLS_SHA256_SHA256:TLS_SHA384_SHA384:TLS_AES_128_GCM_SHA256"))
        || !TEST_int_eq(cipher_list_has_name(ctx, "TLS_SHA256_SHA256"),
            null_available)
        || !TEST_int_eq(cipher_list_has_name(ctx, "TLS_SHA384_SHA384"),
            null_available)
        || !TEST_true(cipher_list_has_name(ctx, "TLS_AES_128_GCM_SHA256")))
        goto end;

    testresult = filter_provider_check_clean_finish();

end:
    SSL_CTX_free(ctx);
    OSSL_PROVIDER_unload(filterprov);
    OSSL_LIB_CTX_free(tmpctx);
    return testresult;
}
#endif

#if !defined(OPENSSL_NO_EC)                                            \
    && (!defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2) \
        || !defined(OSSL_NO_USABLE_DTLS1_3) || !defined(OPENSSL_NO_DTLS1_2))
/*
 * Test that if signature algorithms are not available, then we do not offer or
 * accept them.
 * Test 0: Two RSA sig algs available: both RSA sig algs shared
 * Test 1: The client only has SHA2-256: only SHA2-256 algorithms shared
 * Test 2: The server only has SHA2-256: only SHA2-256 algorithms shared
 * Test 3: An RSA and an ECDSA sig alg available: both sig algs shared
 * Test 4: The client only has an ECDSA sig alg: only ECDSA algorithms shared
 * Test 5: The server only has an ECDSA sig alg: only ECDSA algorithms shared
 * Test >5: Tests are repeated for DTLS
 */
static int test_sigalgs_available(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    OSSL_LIB_CTX *tmpctx = OSSL_LIB_CTX_new();
    OSSL_LIB_CTX *clientctx = libctx, *serverctx = libctx;
    OSSL_PROVIDER *filterprov = NULL;
    int sig, hash, numshared, numshared_expected, hash_expected, sig_expected;
    unsigned char rsig, rhash;
    unsigned int sigalg, csigalg_expected;
    const char *sigalg_name, *signame_expected, *csigname_expected;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 6;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_VERSION;
        idx -= 6;

#if defined(OSSL_NO_USABLE_DTLS1_3) && defined(OPENSSL_NO_DTLS1_2)
        testresult = TEST_skip("EC or DTLSv1.3 and DTLSv1.2 are disabled");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_VERSION;

#if defined(OSSL_NO_USABLE_TLS1_3) && defined(OPENSSL_NO_TLS1_2)
        testresult = TEST_skip("EC or TLSv1.3 and TLSv1.2 are disabled");
        goto end;
#endif
    }

    if (!TEST_ptr(tmpctx))
        goto end;

    if (idx != 0 && idx != 3) {
        if (!TEST_true(OSSL_PROVIDER_add_builtin(tmpctx, "filter",
                filter_provider_init)))
            goto end;

        filterprov = OSSL_PROVIDER_load(tmpctx, "filter");
        if (!TEST_ptr(filterprov))
            goto end;

        if (idx < 3) {
            /*
             * Only enable SHA2-256 so rsa_pss_rsae_sha384 should not be offered
             * or accepted for the peer that uses this libctx. Note that libssl
             * *requires* SHA2-256 to be available so we cannot disable that. We
             * also need SHA1 for our certificate.
             */
            if (!TEST_true(filter_provider_set_filter(OSSL_OP_DIGEST,
                    "SHA2-256:SHA1")))
                goto end;
        } else {
            if (!TEST_true(filter_provider_set_filter(OSSL_OP_SIGNATURE,
                    "ECDSA"))
#ifdef OPENSSL_NO_ECX
                || !TEST_true(filter_provider_set_filter(OSSL_OP_KEYMGMT, "EC"))
#else
                || !TEST_true(filter_provider_set_filter(OSSL_OP_KEYMGMT,
                    "EC:X25519:X448"))
#endif
            )
                goto end;
        }

        if (idx == 1 || idx == 4)
            clientctx = tmpctx;
        else
            serverctx = tmpctx;
    }

    cctx = SSL_CTX_new_ex(clientctx, NULL, cmeth);
    sctx = SSL_CTX_new_ex(serverctx, NULL, smeth);
    if (!TEST_ptr(cctx) || !TEST_ptr(sctx))
        goto end;

    /* Avoid MLKEM groups that depend on possibly filtered-out digests */
    if (!TEST_true(SSL_CTX_set1_groups_list(cctx,
            "?X25519:?secp256r1:?ffdhe2048:?ffdhe3072"))
        || !TEST_true(SSL_CTX_set1_groups_list(sctx,
            "?X25519:?secp256r1:?ffdhe2048:?ffdhe3072")))
        goto end;

    if (idx != 5) {
        /* RSA first server key */
        if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
                &sctx, &cctx, cert, privkey)))
            goto end;
    } else {
        /* ECDSA P-256 first server key */
        if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
                &sctx, &cctx, cert2, privkey2)))
            goto end;
    }

    /* Ensure we only use (D)TLSv1.2 ciphersuites based on SHA256 */
    if (idx < 4) {
        if (!TEST_true(SSL_CTX_set_cipher_list(cctx,
                "ECDHE-RSA-AES128-GCM-SHA256")))
            goto end;
    } else {
        if (!TEST_true(SSL_CTX_set_cipher_list(cctx,
                "ECDHE-ECDSA-AES128-GCM-SHA256")))
            goto end;
    }

    if (idx < 3) {
        if (!SSL_CTX_set1_sigalgs_list(cctx,
                "rsa_pss_rsae_sha384"
                ":rsa_pss_rsae_sha256")
            || !SSL_CTX_set1_sigalgs_list(sctx,
                "rsa_pss_rsae_sha384"
                ":rsa_pss_rsae_sha256"))
            goto end;
    } else {
        if (!SSL_CTX_set1_sigalgs_list(cctx, "rsa_pss_rsae_sha256:ECDSA+SHA256")
            || !SSL_CTX_set1_sigalgs_list(sctx,
                "rsa_pss_rsae_sha256:ECDSA+SHA256"))
            goto end;
    }

    /* ECDSA P-256 second server key, unless already first */
    if (idx != 5
        && (!TEST_int_eq(SSL_CTX_use_certificate_file(sctx, cert2,
                             SSL_FILETYPE_PEM),
                1)
            || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx,
                                privkey2,
                                SSL_FILETYPE_PEM),
                1)
            || !TEST_int_eq(SSL_CTX_check_private_key(sctx), 1)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* For tests 0 and 3 we expect 2 shared sigalgs, otherwise exactly 1 */
    numshared = SSL_get_shared_sigalgs(serverssl, 0, &sig, &hash,
        NULL, &rsig, &rhash);
    numshared_expected = 1;
    hash_expected = NID_sha256;
    sig_expected = NID_rsassaPss;
    signame_expected = "rsa_pss_rsae_sha256";
    csigname_expected = "rsa_pss_rsae_sha256";
    csigalg_expected = 0x0804;
    switch (idx) {
    case 0:
        signame_expected = "rsa_pss_rsae_sha384";
        hash_expected = NID_sha384;
        numshared_expected = 2;
        /* FALLTHROUGH */
    case 2:
        csigname_expected = "rsa_pss_rsae_sha384";
        csigalg_expected = 0x0805;
        break;
    case 3:
        numshared_expected = 2;
        break;
    case 4:
        csigname_expected = "ecdsa_secp256r1_sha256";
        csigalg_expected = 0x0403;
        /* FALLTHROUGH */
    case 5:
        sig_expected = EVP_PKEY_EC;
        signame_expected = "ecdsa_secp256r1_sha256";
        break;
    }
    if (!TEST_int_eq(numshared, numshared_expected)
        || !TEST_int_eq(hash, hash_expected)
        || !TEST_int_eq(sig, sig_expected)
        || !TEST_true(SSL_get0_peer_signature_name(clientssl, &sigalg_name))
        || !TEST_ptr(sigalg_name)
        || !TEST_str_eq(sigalg_name, signame_expected)
        || !TEST_int_gt(SSL_get0_shared_sigalg(serverssl, 0, &sigalg, &sigalg_name), 0)
        || !TEST_int_eq(sigalg, (((int)rhash) << 8) | rsig)
        || !TEST_str_eq(sigalg_name, signame_expected)
        || !TEST_int_gt(SSL_get0_sigalg(serverssl, 0, &sigalg, &sigalg_name), 0)
        || !TEST_int_eq(sigalg, csigalg_expected)
        || !TEST_str_eq(sigalg_name, csigname_expected))
        goto end;

    testresult = filter_provider_check_clean_finish();

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OSSL_PROVIDER_unload(filterprov);
    OSSL_LIB_CTX_free(tmpctx);

    return testresult;
}
#endif

#if !defined(OPENSSL_NO_TLS1_3) || !defined(OPENSSL_NO_DTLS1_3)
static int test_pluggable_group(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int testresult = 0;
    OSSL_PROVIDER *tlsprov = OSSL_PROVIDER_load(libctx, "tls-provider");
    /* Check that we are not impacted by a provider without any groups */
    OSSL_PROVIDER *legacyprov = OSSL_PROVIDER_load(libctx, "legacy");
    char *group_name;
    int vermin, vermax;
    int testdtls = idx >= 2;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = vermax = DTLS1_3_VERSION;
        idx -= 2;

/* This test can run in DTLSv1.3 even if ec and dh are disabled */
#if defined(OPENSSL_NO_DTLS1_3)
        testresult = TEST_skip("DTLSv1.3 is disabled");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = vermax = TLS1_3_VERSION;

/* This test can run in TLSv1.3 even if ec and dh are disabled */
#if defined(OPENSSL_NO_TLS1_3)
        testresult = TEST_skip("TLSv1.3 is disabled");
        goto end;
#endif
    }

    if (idx == 0)
        group_name = "xorkemgroup";
    else
        group_name = "xorgroup";

    if (!TEST_ptr(tlsprov))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /* ensure GROUPLIST_INCREMENT (=40) logic triggers: */
    if (!TEST_true(SSL_set1_groups_list(serverssl,
            "xorgroup:xorkemgroup:dummy1:dummy2:dummy3"
            ":dummy4:dummy5:dummy6:dummy7:dummy8:dummy9"
            ":dummy10:dummy11:dummy12:dummy13:dummy14"
            ":dummy15:dummy16:dummy17:dummy18:dummy19"
            ":dummy20:dummy21:dummy22:dummy23:dummy24"
            ":dummy25:dummy26:dummy27:dummy28:dummy29"
            ":dummy30:dummy31:dummy32:dummy33:dummy34"
            ":dummy35:dummy36:dummy37:dummy38:dummy39"
            ":dummy40:dummy41:dummy42:dummy43"))
        /* removing a single algorithm from the list makes the test pass */
        || !TEST_true(SSL_set1_groups_list(clientssl, group_name)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_str_eq(group_name,
            SSL_group_to_name(serverssl, SSL_get_shared_group(serverssl, 0))))
        goto end;

    if (!TEST_str_eq(group_name, SSL_get0_group_name(serverssl))
        || !TEST_str_eq(group_name, SSL_get0_group_name(clientssl)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OSSL_PROVIDER_unload(tlsprov);
    OSSL_PROVIDER_unload(legacyprov);

    return testresult;
}

/*
 * A TLS group registered by a provider with mintls/maxtls == -1 must not be
 * used for handshakes and must therefore not be reported by
 * SSL_CTX_get0_implemented_groups(). The tls-provider registers such a group
 * ("xordisabledgroup") for this test.
 */
static int test_disabled_group_not_implemented(void)
{
    SSL_CTX *ctx = NULL;
    STACK_OF(OPENSSL_CSTRING) *groups = NULL;
    OSSL_PROVIDER *tlsprov = OSSL_PROVIDER_load(libctx, "tls-provider");
    int i, num, testresult = 0;
    int found_disabled = 0;

    if (!TEST_ptr(tlsprov))
        goto end;

    if (!TEST_ptr(groups = sk_OPENSSL_CSTRING_new_null())
        || !TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_method())))
        goto end;

    if (!TEST_true(SSL_CTX_get0_implemented_groups(ctx, 1, groups)))
        goto end;

    num = sk_OPENSSL_CSTRING_num(groups);
    for (i = 0; i < num; ++i) {
        const char *name = sk_OPENSSL_CSTRING_value(groups, i);

        if (strcmp(name, "xordisabledgroup") == 0)
            found_disabled = 1;
    }

    if (!TEST_false(found_disabled))
        goto end;

    testresult = 1;

end:
    sk_OPENSSL_CSTRING_free(groups);
    SSL_CTX_free(ctx);
    OSSL_PROVIDER_unload(tlsprov);
    return testresult;
}

/*
 * This function triggers encode, decode and sign functions
 * of the artificial "xorhmacsig" algorithm implemented in tls-provider
 * creating private key and certificate files for use in TLS testing.
 */
static int create_cert_key(int idx, char *certfilename, char *privkeyfilename)
{
    EVP_PKEY_CTX *evpctx = EVP_PKEY_CTX_new_from_name(libctx,
        (idx == 0) ? "xorhmacsig" : "xorhmacsha2sig", NULL);
    EVP_PKEY *pkey = NULL;
    X509 *x509 = X509_new();
    X509_NAME *name = NULL;
    BIO *keybio = NULL, *certbio = NULL;
    int ret = 1;

    if (!TEST_ptr(evpctx)
        || !TEST_int_gt(EVP_PKEY_keygen_init(evpctx), 0)
        || !TEST_true(EVP_PKEY_generate(evpctx, &pkey))
        || !TEST_ptr(pkey)
        || !TEST_ptr(x509)
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(x509), 1))
        || !TEST_true(X509_gmtime_adj(X509_getm_notBefore(x509), 0))
        || !TEST_true(X509_gmtime_adj(X509_getm_notAfter(x509), 31536000L))
        || !TEST_true(X509_set_pubkey(x509, pkey))
        || !TEST_ptr(name = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC,
            (unsigned char *)"CH", -1, -1, 0))
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
            (unsigned char *)"test.org", -1, -1, 0))
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (unsigned char *)"localhost", -1, -1, 0))
        || !TEST_true(X509_set_subject_name(x509, name))
        || !TEST_true(X509_set_issuer_name(x509, name))
        || !TEST_true(X509_sign(x509, pkey, EVP_sha1()))
        || !TEST_ptr(keybio = BIO_new_file(privkeyfilename, "wb"))
        || !TEST_true(PEM_write_bio_PrivateKey(keybio, pkey, NULL, NULL, 0, NULL, NULL))
        || !TEST_ptr(certbio = BIO_new_file(certfilename, "wb"))
        || !TEST_true(PEM_write_bio_X509(certbio, x509)))
        ret = 0;

    EVP_PKEY_free(pkey);
    X509_free(x509);
    X509_NAME_free(name);
    EVP_PKEY_CTX_free(evpctx);
    BIO_free(keybio);
    BIO_free(certbio);
    return ret;
}

/*
 * Test that signature algorithms loaded via the provider interface can
 * correctly establish a (D)TLSv1.3 connection.
 * Test 0: Signature algorithm with built-in hashing functionality: "xorhmacsig"
 * Test 1: Signature algorithm using external SHA2 hashing: "xorhmacsha2sig"
 * Test 2: Signature algorithm with built-in hashing configured via SSL_CONF_cmd
 * Test 3: Test 0 using RPK
 * Test 4: Test 1 using RPK
 * Test 5: Test 2 using RPK
 * Test >5: Tests repeated for DTLS
 */
static int test_pluggable_signature(int idx)
{
    static const unsigned char cert_type_rpk[] = { TLSEXT_cert_type_rpk, TLSEXT_cert_type_x509 };
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    const SSL_METHOD *smeth, *cmeth;
    int testresult = 0;
    OSSL_PROVIDER *tlsprov = OSSL_PROVIDER_load(libctx, "tls-provider");
    OSSL_PROVIDER *defaultprov = OSSL_PROVIDER_load(libctx, "default");
    char *certfilename = "tls-prov-cert.pem";
    char *privkeyfilename = "tls-prov-key.pem";
    const char *sigalg_name = NULL, *expected_sigalg_name;
    int sigidx = idx % 3;
    int rpkidx = idx / 3;
    int do_conf_cmd = 0;
    int vermin, vermax;

    if (sigidx == 2) {
        sigidx = 0;
        do_conf_cmd = 1;
    }

    if (idx < 4) {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = vermax = TLS1_3_VERSION;

#ifdef OSSL_NO_USABLE_TLS1_3
        testresult = TEST_skip("TLS1.3 is disabled");
        goto end;
#endif
    } else {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = vermax = DTLS1_3_VERSION;

#ifdef OSSL_NO_USABLE_DTLS1_3
        testresult = TEST_skip("DTLS1.3 is disabled");
        goto end;
#endif
    }

    /* See create_cert_key() above */
    expected_sigalg_name = (sigidx == 0) ? "xorhmacsig" : "xorhmacsha2sig";

    /* create key and certificate for the different algorithm types */
    if (!TEST_ptr(tlsprov)
        || !TEST_true(create_cert_key(sigidx, certfilename, privkeyfilename)))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, NULL, NULL)))
        goto end;

    if (do_conf_cmd) {
        SSL_CONF_CTX *confctx = SSL_CONF_CTX_new();

        if (!TEST_ptr(confctx))
            goto end;
        SSL_CONF_CTX_set_flags(confctx, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER | SSL_CONF_FLAG_CERTIFICATE | SSL_CONF_FLAG_REQUIRE_PRIVATE | SSL_CONF_FLAG_SHOW_ERRORS);
        SSL_CONF_CTX_set_ssl_ctx(confctx, sctx);
        if (!TEST_int_gt(SSL_CONF_cmd(confctx, "Certificate", certfilename), 0)
            || !TEST_int_gt(SSL_CONF_cmd(confctx, "PrivateKey", privkeyfilename), 0)
            || !TEST_true(SSL_CONF_CTX_finish(confctx))) {
            SSL_CONF_CTX_free(confctx);
            goto end;
        }
        SSL_CONF_CTX_free(confctx);
    } else {
        if (!TEST_int_eq(SSL_CTX_use_certificate_file(sctx, certfilename,
                             SSL_FILETYPE_PEM),
                1)
            || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx,
                                privkeyfilename,
                                SSL_FILETYPE_PEM),
                1))
            goto end;
    }
    if (!TEST_int_eq(SSL_CTX_check_private_key(sctx), 1))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /* Enable RPK for server cert */
    if (rpkidx) {
        if (!TEST_true(SSL_set1_server_cert_type(serverssl, cert_type_rpk, sizeof(cert_type_rpk)))
            || !TEST_true(SSL_set1_server_cert_type(clientssl, cert_type_rpk, sizeof(cert_type_rpk))))
            goto end;
    }

    /* This is necessary to pass minimal setup w/o other groups configured */
    if (!TEST_true(SSL_set1_groups_list(serverssl, "xorgroup"))
        || !TEST_true(SSL_set1_groups_list(clientssl, "xorgroup")))
        goto end;

    /*
     * If this connection gets established, it must have been completed
     * via the tls-provider-implemented "hmacsig" algorithm, testing
     * both sign and verify functions during handshake.
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* If using RPK, make sure we got one */
    if (rpkidx && !TEST_long_eq(SSL_get_verify_result(clientssl), X509_V_ERR_RPK_UNTRUSTED))
        goto end;

    if (!TEST_true(SSL_get0_peer_signature_name(clientssl, &sigalg_name))
        || !TEST_str_eq(sigalg_name, expected_sigalg_name)
        || !TEST_ptr(sigalg_name))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OSSL_PROVIDER_unload(tlsprov);
    OSSL_PROVIDER_unload(defaultprov);

    return testresult;
}
#endif

#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * Regression tests for CVE-2026-72897: SSL_set_SSL_CTX() must refresh the
 * connection's signature algorithm state to describe the context it installs.
 *
 * |ssl_pkey_num| sizes |s3.tmp.valid_flags| and bounds the loops over
 * |cert->pkeys|, while a provider sigalg's |sig_idx| is its position in the
 * list of whichever context a peer codepoint is resolved against, so the two
 * must describe the same one. The test provider is what makes them differ: a
 * context created before it is loaded lacks the two slots it adds.
 */

struct sigalg_ctx_switch_st {
    SSL_CTX *newctx;
    int switches; /* Number of times the callback switched context */
    int err; /* Set if SSL_set_SSL_CTX() itself failed */
    uint32_t preflags; /* valid_flags[SSL_PKEY_RSA] before the switch */
    uint32_t postflags; /* ...and after it */
};

static int sigalg_switch_ctx(SSL *s, struct sigalg_ctx_switch_st *data)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(s);

    if (sc == NULL)
        return 0;

    if (sc->s3.tmp.valid_flags != NULL)
        data->preflags = sc->s3.tmp.valid_flags[SSL_PKEY_RSA];
    if (SSL_set_SSL_CTX(s, data->newctx) == NULL)
        return 0;
    if (sc->s3.tmp.valid_flags != NULL)
        data->postflags = sc->s3.tmp.valid_flags[SSL_PKEY_RSA];

    data->switches++;
    return 1;
}

static int sigalg_switch_sni_cb(SSL *s, int *al, void *arg)
{
    struct sigalg_ctx_switch_st *data = arg;

    if (SSL_get_SSL_CTX(s) != data->newctx && !sigalg_switch_ctx(s, data)) {
        data->err = 1;
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

static int sigalg_switch_clienthello_cb(SSL *s, int *al, void *arg)
{
    struct sigalg_ctx_switch_st *data = arg;

    if (SSL_get_SSL_CTX(s) != data->newctx && !sigalg_switch_ctx(s, data)) {
        data->err = 1;
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

static int sigalg_switch_cert_cb(SSL *s, void *arg)
{
    struct sigalg_ctx_switch_st *data = arg;

    if (SSL_get_SSL_CTX(s) != data->newctx && !sigalg_switch_ctx(s, data)) {
        data->err = 1;
        return 0;
    }
    return 1;
}

/*
 * Build the three contexts these tests need. An SSL_CTX takes its snapshot of
 * the provider sigalgs when it is created, so |*sctx| is created while the test
 * provider is not loaded and does not have its sigalgs, and |*newsctx| and
 * |*cctx| are created after it is loaded and do have them. The client needs
 * them too, so that it actually offers the codepoints which resolve to the
 * slots the original context does not have.
 */
static int sigalg_ctx_switch_setup(OSSL_PROVIDER **tlsprov, int version,
    SSL_CTX **sctx, SSL_CTX **newsctx, SSL_CTX **cctx)
{
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            version, version, sctx, NULL, cert, privkey)))
        return 0;

    if (!TEST_ptr(*tlsprov = OSSL_PROVIDER_load(libctx, "tls-provider")))
        return 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), version, version, newsctx, cctx, cert,
            privkey)))
        return 0;

    /*
     * The premise of the test is that the replacement context describes more
     * signature algorithm slots than the original. Check that, rather than let
     * the test quietly become vacuous if that ever stops being true.
     */
    if (!TEST_size_t_lt((*sctx)->cert->ssl_pkey_num,
            (*newsctx)->cert->ssl_pkey_num))
        return 0;

    return 1;
}

/*
 * |ssl_pkey_num| bounds the loops which index |cert->pkeys| and sizes
 * |valid_flags|, so it must describe the CERT the connection is actually
 * using, not the one it was created from.
 */
static int sigalg_ctx_switch_check(SSL *serverssl)
{
    SSL_CONNECTION *sc;

    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl)))
        return 0;

    return TEST_size_t_eq(sc->ssl_pkey_num, sc->cert->ssl_pkey_num);
}

/*
 * Switch SSL_CTX from a callback which runs *before* tls1_set_server_sigalgs()
 * allocates |valid_flags|. This is the route CVE-2026-72897 describes: the
 * stale |ssl_pkey_num| undersizes that allocation, and tls1_process_sigalgs()
 * reads and writes past its end for each peer codepoint occupying one of the
 * replacement context's excess slots. The peer chooses how many such accesses
 * happen, and where, by choosing which codepoints to offer.
 *
 * Both callbacks tested here run before that allocation, but not at the same
 * point: the client_hello callback runs before the ClientHello extensions have
 * been parsed at all, whereas the servername callback runs from the "final"
 * pass over them, after the sigalgs extension has been saved and after session
 * resumption has been decided. They are therefore checked separately.
 *
 * The two slots the test provider adds are TLSv1.3 only, so only the TLSv1.3
 * cases can index past the end of the buffer; the TLSv1.2 cases pin the
 * invariant for a version which processes signature algorithms identically.
 *
 * Test 0: servername callback, TLSv1.3
 * Test 1: client_hello callback, TLSv1.3
 * Test 2: servername callback, TLSv1.2
 * Test 3: client_hello callback, TLSv1.2
 */
static int test_sigalg_ctx_switch(int idx)
{
    OSSL_PROVIDER *tlsprov = NULL;
    SSL_CTX *sctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    struct sigalg_ctx_switch_st cbdata;
    int tls13 = idx < 2;
    int ver, testresult = 0;

#ifdef OSSL_NO_USABLE_TLS1_3
    if (tls13)
        return TEST_skip("TLSv1.3 is not available");
#endif
#ifdef OPENSSL_NO_TLS1_2
    if (!tls13)
        return TEST_skip("TLSv1.2 is not available");
#endif
    ver = tls13 ? TLS1_3_VERSION : TLS1_2_VERSION;

    memset(&cbdata, 0, sizeof(cbdata));

    if (!sigalg_ctx_switch_setup(&tlsprov, ver, &sctx, &newsctx, &cctx))
        goto end;

    cbdata.newctx = newsctx;

    if ((idx & 1) == 0) {
        if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx,
                sigalg_switch_sni_cb))
            || !TEST_true(SSL_CTX_set_tlsext_servername_arg(sctx, &cbdata)))
            goto end;
    } else {
        SSL_CTX_set_client_hello_cb(sctx, sigalg_switch_clienthello_cb,
            &cbdata);
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_int_eq(cbdata.err, 0)
        || !TEST_int_eq(cbdata.switches, 1)
        || !sigalg_ctx_switch_check(serverssl))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
    OSSL_PROVIDER_unload(tlsprov);

    return testresult;
}

/*
 * Switch SSL_CTX from the certificate callback. Nothing prevents an
 * application doing this, so it has to keep working, and unlike the
 * servername and client_hello callbacks it runs *after*
 * tls1_set_server_sigalgs() has sized and filled in |valid_flags| for the
 * original context. Nothing recomputes the shared signature algorithms later
 * in the same handshake, so what this checks is that the switch leaves both
 * the slot count and the flags already derived from the peer consistent with
 * the context now installed.
 *
 * Test 0: TLSv1.3
 * Test 1: TLSv1.2
 */
static int test_sigalg_ctx_switch_cert_cb(int idx)
{
    OSSL_PROVIDER *tlsprov = NULL;
    SSL_CTX *sctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    struct sigalg_ctx_switch_st cbdata;
    int tls13 = idx == 0;
    int ver, testresult = 0;

#ifdef OSSL_NO_USABLE_TLS1_3
    if (tls13)
        return TEST_skip("TLSv1.3 is not available");
#endif
#ifdef OPENSSL_NO_TLS1_2
    if (!tls13)
        return TEST_skip("TLSv1.2 is not available");
#endif
    ver = tls13 ? TLS1_3_VERSION : TLS1_2_VERSION;

    memset(&cbdata, 0, sizeof(cbdata));

    if (!sigalg_ctx_switch_setup(&tlsprov, ver, &sctx, &newsctx, &cctx))
        goto end;

    cbdata.newctx = newsctx;
    SSL_CTX_set_cert_cb(sctx, sigalg_switch_cert_cb, &cbdata);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (!TEST_int_eq(cbdata.err, 0)
        || !TEST_int_eq(cbdata.switches, 1)
        || !sigalg_ctx_switch_check(serverssl))
        goto end;

    /*
     * The switch happened after |valid_flags| had been populated, so the
     * built-in slots must have survived it. Nothing recomputes them after a
     * context switch, and at TLSv1.2 and above ssl_set_masks() needs them to
     * enable ECDSA, Ed25519 and Ed448.
     */
    if (!TEST_uint_ne(cbdata.preflags, 0)
        || !TEST_uint_eq(cbdata.postflags, cbdata.preflags))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
    OSSL_PROVIDER_unload(tlsprov);

    return testresult;
}

#ifndef OPENSSL_NO_TLS1_2
#define SIGALG_SWITCH_SNI1 "first.example"
#define SIGALG_SWITCH_SNI2 "second.example"

static int sigalg_switch_reneg_sni_cb(SSL *s, int *al, void *arg)
{
    const char *name = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);

    /* Model an application which picks its SSL_CTX from the name offered */
    if (name == NULL || strcmp(name, SIGALG_SWITCH_SNI2) != 0)
        return SSL_TLSEXT_ERR_OK;

    return sigalg_switch_sni_cb(s, al, arg);
}

/*
 * Switch SSL_CTX from the servername callback during a *renegotiation*
 * handshake, the client having offered a different name the second time round.
 * |valid_flags| is allocated during the initial handshake and is not freed in
 * between, so this is the case where SSL_set_SSL_CTX() has to replace an
 * existing buffer rather than merely correct the count a later allocation will
 * use. Renegotiation is TLSv1.2 and below only.
 *
 * The slot count is the only signal here: the two slots the test provider adds
 * are TLSv1.3 only, so nothing indexes past the end of the reused buffer.
 * Under a sanitiser this also catches replacing that buffer wrongly -
 * refreshing |ssl_pkey_num| while keeping the old allocation would make the
 * memset() in tls1_set_server_sigalgs() overrun it on the renegotiation.
 */
static int test_sigalg_ctx_switch_reneg(void)
{
    OSSL_PROVIDER *tlsprov = NULL;
    SSL_CTX *sctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_CONNECTION *sc;
    struct sigalg_ctx_switch_st cbdata;
    size_t readbytes;
    char buf[80];
    int i, testresult = 0;

    memset(&cbdata, 0, sizeof(cbdata));

    if (!sigalg_ctx_switch_setup(&tlsprov, TLS1_2_VERSION, &sctx, &newsctx,
            &cctx))
        goto end;

    cbdata.newctx = newsctx;

    if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx,
            sigalg_switch_reneg_sni_cb))
        || !TEST_true(SSL_CTX_set_tlsext_servername_arg(sctx, &cbdata)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /*
     * The first handshake must not switch, so that |valid_flags| is allocated
     * and populated for the original context.
     */
    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, SIGALG_SWITCH_SNI1))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(cbdata.switches, 0))
        goto end;

    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(sc->s3.tmp.valid_flags))
        goto end;

    /* Now renegotiate, offering the name which does select the other context */
    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, SIGALG_SWITCH_SNI2))
        || !TEST_true(SSL_renegotiate(clientssl))
        || !TEST_true(SSL_renegotiate_pending(clientssl)))
        goto end;

    for (i = 0; i < 3; i++) {
        if (SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes) > 0) {
            if (!TEST_size_t_eq(readbytes, 0))
                goto end;
        } else if (!TEST_int_eq(SSL_get_error(clientssl, 0),
                       SSL_ERROR_WANT_READ)) {
            goto end;
        }
        if (SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes) > 0) {
            if (!TEST_size_t_eq(readbytes, 0))
                goto end;
        } else if (!TEST_int_eq(SSL_get_error(serverssl, 0),
                       SSL_ERROR_WANT_READ)) {
            goto end;
        }
    }

    /*
     * A resumed renegotiation would skip tls1_set_server_sigalgs() altogether,
     * so check the renegotiation really was a full handshake.
     */
    if (!TEST_false(SSL_renegotiate_pending(clientssl))
        || !TEST_false(SSL_session_reused(serverssl))
        || !TEST_int_eq(cbdata.err, 0)
        || !TEST_int_eq(cbdata.switches, 1)
        || !sigalg_ctx_switch_check(serverssl))
        goto end;

    /* The built-in slots must survive the buffer being replaced */
    if (!TEST_uint_ne(cbdata.preflags, 0)
        || !TEST_uint_eq(cbdata.postflags, cbdata.preflags))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
    OSSL_PROVIDER_unload(tlsprov);

    return testresult;
}
#endif /* OPENSSL_NO_TLS1_2 */

#ifndef OPENSSL_NO_DEPRECATED_4_2
/*
 * SSL_copy_session_id() makes |t| share |f|'s CERT, but |t| keeps its own
 * SSL_CTX. It must refuse a CERT sized for a different number of provider
 * sigalgs, and leave |t| unchanged when it does.
 */
static int test_copy_session_id_ctx_mismatch(void)
{
    OSSL_PROVIDER *tlsprov = NULL;
    SSL_CTX *sctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *from = NULL, *same = NULL, *to = NULL;
    SSL_CONNECTION *tosc;
    CERT *tocert;
    int testresult = 0;

    if (!sigalg_ctx_switch_setup(&tlsprov, 0, &sctx, &newsctx, &cctx))
        goto end;

    if (!TEST_ptr(from = SSL_new(sctx))
        || !TEST_ptr(same = SSL_new(sctx))
        || !TEST_ptr(to = SSL_new(newsctx))
        || !TEST_ptr(tosc = SSL_CONNECTION_FROM_SSL_ONLY(to)))
        goto end;
    tocert = tosc->cert;

    if (!TEST_false(SSL_copy_session_id(to, from))
        || !TEST_ptr_eq(tosc->cert, tocert)
        || !TEST_true(SSL_copy_session_id(same, from)))
        goto end;

    testresult = 1;
end:
    SSL_free(from);
    SSL_free(same);
    SSL_free(to);
    SSL_CTX_free(sctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
    OSSL_PROVIDER_unload(tlsprov);

    return testresult;
}
#endif

/*
 * The ClientHello raw extension array is sized when the ClientHello is
 * collected. Switching to an SSL_CTX with more custom extensions from the
 * ClientHello callback must not make the later parse walk past its end, and
 * the new SSL_CTX must get the custom extension the client sent, which is the
 * last of its own.
 */
struct cust_ext_switch_st {
    SSL_CTX *newctx;
    int retry;
    int parsed; /* Times the new SSL_CTX parsed the client's extension */
};

static int cust_ext_switch_parse_cb(SSL *s, unsigned int ext_type,
    unsigned int context, const unsigned char *in, size_t inlen, X509 *x,
    size_t chainidx, int *al, void *parse_arg)
{
    int *parsed = parse_arg;

    if (ext_type == 0xff4f)
        (*parsed)++;
    return 1;
}

static int cust_ext_switch_ch_cb(SSL *s, int *al, void *arg)
{
    struct cust_ext_switch_st *data = arg;

    if (SSL_get_SSL_CTX(s) == data->newctx)
        return SSL_CLIENT_HELLO_SUCCESS;
    if (SSL_set_SSL_CTX(s, data->newctx) == NULL) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return data->retry ? SSL_CLIENT_HELLO_RETRY : SSL_CLIENT_HELLO_SUCCESS;
}

/*
 * Test 0: The callback switches the SSL_CTX and returns success
 * Test 1: The callback switches the SSL_CTX and returns retry, so the
 *         handshake goes on with the new SSL_CTX, which has no callback
 */
static int test_ctx_switch_more_custom_exts(int idx)
{
    SSL_CTX *sctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    struct cust_ext_switch_st cbdata;
    unsigned int i;
    int testresult = 0;

    memset(&cbdata, 0, sizeof(cbdata));

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            0, 0, &newsctx, NULL, cert, privkey)))
        goto end;

    for (i = 0; i < 64; i++)
        if (!TEST_true(SSL_CTX_add_custom_ext(newsctx, 0xff10 + i,
                SSL_EXT_CLIENT_HELLO, NULL, NULL, NULL,
                cust_ext_switch_parse_cb, &cbdata.parsed)))
            goto end;

    /* The client sends 0xff4f empty */
    if (!TEST_true(SSL_CTX_add_custom_ext(cctx, 0xff4f, SSL_EXT_CLIENT_HELLO,
            NULL, NULL, NULL, NULL, NULL)))
        goto end;

    cbdata.newctx = newsctx;
    cbdata.retry = idx == 1;
    SSL_CTX_set_client_hello_cb(sctx, cust_ext_switch_ch_cb, &cbdata);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (cbdata.retry
        && (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_WANT_CLIENT_HELLO_CB))
            || !TEST_int_eq(SSL_get_error(serverssl, -1),
                SSL_ERROR_WANT_CLIENT_HELLO_CB)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr_eq(SSL_get_SSL_CTX(serverssl), newsctx)
        || !TEST_int_eq(cbdata.parsed, 1))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#if !defined(OPENSSL_NO_DEPRECATED_4_2)
/*
 * SSL_copy_session_id() replaces the connection's CERT, and with it the custom
 * extensions, but the connection keeps its own SSL_CTX.  When the ClientHello
 * callback calls it, the ClientHello extensions must be collected again for
 * the new CERT, as they are after SSL_set_SSL_CTX(), and the copied CERT must
 * get the custom extension the client sent.
 */
struct copy_session_id_cust_ext_st {
    SSL *src; /* Its CERT has the custom extension the client sends */
    int retry;
    int copied;
};

static int copy_session_id_ch_cb(SSL *s, int *al, void *arg)
{
    struct copy_session_id_cust_ext_st *data = arg;

    if (data->copied)
        return SSL_CLIENT_HELLO_SUCCESS;
    data->copied = 1;
    if (!SSL_copy_session_id(s, data->src)) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return data->retry ? SSL_CLIENT_HELLO_RETRY : SSL_CLIENT_HELLO_SUCCESS;
}

/*
 * Test 0: The copied CERT has 64 custom extensions and the original none, and
 *         the callback returns success
 * Test 1: As test 0, but the callback returns retry, so the handshake goes on
 *         in a later call of the callback
 * Test 2: Both CERTs have one custom extension, but not the same one
 */
static int test_copy_session_id_custom_exts(int idx)
{
    SSL_CTX *sctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL, *src = NULL;
    struct copy_session_id_cust_ext_st cbdata;
    int parsed = 0; /* Times the copied CERT parsed the client's extension */
    unsigned int i, first = idx == 2 ? 0x3f : 0;
    int testresult = 0;

    memset(&cbdata, 0, sizeof(cbdata));

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            0, 0, &newsctx, NULL, cert, privkey)))
        goto end;

    /* newsctx has 0xff10 to 0xff4f, or just 0xff4f in test 2 */
    for (i = first; i < 0x40; i++)
        if (!TEST_true(SSL_CTX_add_custom_ext(newsctx, 0xff10 + i,
                SSL_EXT_CLIENT_HELLO, NULL, NULL, NULL,
                cust_ext_switch_parse_cb, &parsed)))
            goto end;

    /* In test 2 sctx has 0xff10, which the client does not send */
    if (idx == 2
        && !TEST_true(SSL_CTX_add_custom_ext(sctx, 0xff10,
            SSL_EXT_CLIENT_HELLO, NULL, NULL, NULL, NULL, NULL)))
        goto end;

    /* The client sends 0xff4f empty */
    if (!TEST_true(SSL_CTX_add_custom_ext(cctx, 0xff4f, SSL_EXT_CLIENT_HELLO,
            NULL, NULL, NULL, NULL, NULL)))
        goto end;

    if (!TEST_ptr(src = SSL_new(newsctx)))
        goto end;
    cbdata.src = src;
    cbdata.retry = idx == 1;
    SSL_CTX_set_client_hello_cb(sctx, copy_session_id_ch_cb, &cbdata);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (cbdata.retry
        && (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_WANT_CLIENT_HELLO_CB))
            || !TEST_int_eq(SSL_get_error(serverssl, -1),
                SSL_ERROR_WANT_CLIENT_HELLO_CB)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr_eq(SSL_get_SSL_CTX(serverssl), sctx)
        || !TEST_int_eq(parsed, 1))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(src);
    SSL_CTX_free(sctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* !defined(OPENSSL_NO_DEPRECATED_4_2) */

/*
 * A callback run during the handshake may switch the connection to another
 * SSL_CTX with SSL_set_SSL_CTX(). Subsequent accesses to the current context
 * must use the replacement: the switch drops the connection's reference to
 * the old context, and frees it when that was the last one. These tests cover
 * the current-context lookups in SNI, PSK and ticket processing.
 */
static SSL_CTX *ctx_switch_target;
static int ctx_switch_count;
static int ctx_switch_ex_index = -1;

static void ctx_switch_free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
    int idx, long argl, void *argp)
{
    if (ptr != NULL)
        (*(int *)ptr)++;
}

static int ctx_switch_to_target(SSL *s)
{
    if (ctx_switch_target == NULL || SSL_get_SSL_CTX(s) == ctx_switch_target)
        return 1;
    if (SSL_set_SSL_CTX(s, ctx_switch_target) == NULL)
        return 0;
    ctx_switch_count++;
    return 1;
}

static int ctx_switch_sni_cb(SSL *s, int *al, void *arg)
{
    if (!ctx_switch_to_target(s)) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

static int ctx_switch_tick_key_evp_cb(SSL *s, unsigned char key_name[16],
    unsigned char iv[EVP_MAX_IV_LENGTH], EVP_CIPHER_CTX *ctx,
    EVP_MAC_CTX *hctx, int enc)
{
    /* Switch while decrypting a ticket */
    if (!enc && !ctx_switch_to_target(s))
        return -1;
    return tick_key_evp_cb(s, key_name, iv, ctx, hctx, enc);
}

#ifndef OSSL_NO_USABLE_TLS1_3
static const unsigned char ctx_switch_psk_key[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

static int ctx_switch_find_session_cb(SSL *ssl, const unsigned char *identity,
    size_t identity_len, SSL_SESSION **sess)
{
    if (!ctx_switch_to_target(ssl))
        return 0;
    return find_session_cb(ssl, identity, identity_len, sess);
}
#endif

/*
 * After a servername callback switches context, the handshake counts as
 * accepted by the new server context rather than by the session context.
 * A client context switch must leave the accept counts at zero and keep
 * the connect counts on the session context.
 * Test 0: TLSv1.2, server switches in the servername callback
 * Test 1: TLSv1.3, server switches in the servername callback
 * Test 2: TLSv1.2, client switches in the servername callback
 * Test 3: TLSv1.3, client switches in the servername callback
 * Test 4: TLSv1.2, client switches before the handshake
 * Test 5: TLSv1.3, client switches before the handshake
 */
static int test_ctx_switch_accept_stats(int idx)
{
    SSL_CTX *sctx = NULL, *newctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int prot = idx % 2 == 0 ? TLS1_2_VERSION : TLS1_3_VERSION;
    int server = idx < 2;
    int before_handshake = idx >= 4;
    int testresult = 0;

#ifdef OPENSSL_NO_TLS1_2
    if (prot == TLS1_2_VERSION)
        return TEST_skip("TLSv1.2 is disabled");
#endif
#ifdef OSSL_NO_USABLE_TLS1_3
    if (prot == TLS1_3_VERSION)
        return TEST_skip("No usable TLSv1.3");
#endif

    ctx_switch_count = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), prot, prot, &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), prot, prot,
            server ? &newctx : NULL, server ? NULL : &newctx, cert, privkey))
        || (!before_handshake
            && !TEST_true(SSL_CTX_set_tlsext_servername_callback(server ? sctx : cctx,
                ctx_switch_sni_cb))))
        goto end;

    ctx_switch_target = newctx;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "localhost"))
        || (before_handshake && !TEST_true(ctx_switch_to_target(clientssl)))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(ctx_switch_count, 1)
        || !TEST_ptr_eq(SSL_get_SSL_CTX(server ? serverssl : clientssl), newctx)
        || !TEST_long_eq(SSL_CTX_sess_accept(sctx), server ? 0 : 1)
        || !TEST_long_eq(SSL_CTX_sess_accept_good(sctx), server ? 0 : 1)
        || !TEST_long_eq(SSL_CTX_sess_accept(newctx), server ? 1 : 0)
        || !TEST_long_eq(SSL_CTX_sess_accept_good(newctx), server ? 1 : 0)
        || !TEST_long_eq(SSL_CTX_sess_accept(cctx), 0)
        || !TEST_long_eq(SSL_CTX_sess_accept_good(cctx), 0)
        || !TEST_long_eq(SSL_CTX_sess_connect(cctx), 1)
        || !TEST_long_eq(SSL_CTX_sess_connect_good(cctx), 1)
        || !TEST_long_eq(SSL_CTX_sess_connect(newctx), 0)
        || !TEST_long_eq(SSL_CTX_sess_connect_good(newctx), 0))
        goto end;

    testresult = 1;
end:
    ctx_switch_target = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(newctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The connection holds the only reference to its current SSL_CTX when a
 * callback switches it to another one, so the switch frees the old context
 * while the handshake is still running.
 * Test 0: TLSv1.3, the servername callback switches
 * Test 1: TLSv1.3, the PSK find session callback switches
 * Test 2: TLSv1.3, the ticket key callback switches while decrypting
 * Test 3: TLSv1.2, the ticket key callback switches while decrypting
 * Test 4: TLSv1.2, the servername callback switches
 */
static int test_ctx_switch_frees_old_ctx(int idx)
{
    SSL_CTX *sctx = NULL, *oldsctx = NULL, *newsctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    int prot = idx >= 3 ? TLS1_2_VERSION : TLS1_3_VERSION;
    int sni = idx == 0 || idx == 4;
    int oldctx_freed = 0;
    int testresult = 0;

#ifdef OSSL_NO_USABLE_TLS1_3
    if (prot == TLS1_3_VERSION)
        return TEST_skip("No usable TLSv1.3");
#endif
#ifdef OPENSSL_NO_TLS1_2
    if (prot == TLS1_2_VERSION)
        return TEST_skip("TLSv1.2 is disabled");
#endif

    ctx_switch_target = NULL;
    ctx_switch_count = 0;

    if (ctx_switch_ex_index == -1
        && !TEST_int_ge(ctx_switch_ex_index = SSL_CTX_get_ex_new_index(0, NULL,
                            NULL, NULL, ctx_switch_free_cb),
            0))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), prot, prot, &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            prot, prot, &oldsctx, NULL, cert, privkey))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
            prot, prot, &newsctx, NULL, cert, privkey))
        || !TEST_true(SSL_CTX_set_ex_data(oldsctx, ctx_switch_ex_index,
            &oldctx_freed)))
        goto end;

    if (sni) {
        /* The callback of the current context runs, and that is oldsctx */
        if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(oldsctx,
                ctx_switch_sni_cb)))
            goto end;
    } else if (idx == 1) {
#ifndef OSSL_NO_USABLE_TLS1_3
        /* The PSK uses a SHA256 ciphersuite, so make sure we negotiate one */
        if (!TEST_true(SSL_CTX_set_ciphersuites(cctx,
                "TLS_AES_128_GCM_SHA256")))
            goto end;
        SSL_CTX_set_psk_use_session_callback(cctx, use_session_cb);
        SSL_CTX_set_psk_find_session_callback(sctx,
            ctx_switch_find_session_cb);
        srvid = pskid;
        use_session_cb_cnt = 0;
        find_session_cb_cnt = 0;
#endif
    } else {
        /* Tickets use the keys of the session context, so set them there */
        tick_key_renew = 0;
        if (!TEST_true(SSL_CTX_set_tlsext_ticket_key_evp_cb(sctx,
                ctx_switch_tick_key_evp_cb))
            || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
                &clientssl, NULL, NULL))
            || !TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE))
            || !TEST_ptr(sess = SSL_get1_session(clientssl)))
            goto end;
        shutdown_ssl_connection(serverssl, clientssl);
        serverssl = clientssl = NULL;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || (sni && !TEST_true(SSL_set_tlsext_host_name(clientssl, "localhost")))
        || (sess != NULL && !TEST_true(SSL_set_session(clientssl, sess)))
        || !TEST_ptr(SSL_set_SSL_CTX(serverssl, oldsctx)))
        goto end;

#ifndef OSSL_NO_USABLE_TLS1_3
    if (idx == 1) {
        const SSL_CIPHER *cipher;

        cipher = SSL_CIPHER_find(clientssl, TLS13_AES_128_GCM_SHA256_BYTES);
        clientpsk = SSL_SESSION_new();
        if (!TEST_ptr(clientpsk)
            || !TEST_ptr(cipher)
            || !TEST_true(SSL_SESSION_set1_master_key(clientpsk,
                ctx_switch_psk_key, sizeof(ctx_switch_psk_key)))
            || !TEST_true(SSL_SESSION_set_cipher(clientpsk, cipher))
            || !TEST_true(SSL_SESSION_set_protocol_version(clientpsk,
                TLS1_3_VERSION))
            || !TEST_true(SSL_SESSION_up_ref(clientpsk)))
            goto end;
        serverpsk = clientpsk;
    }
#endif

    /* Leave the connection holding the only reference to oldsctx */
    SSL_CTX_free(oldsctx);
    oldsctx = NULL;
    if (!TEST_int_eq(oldctx_freed, 0))
        goto end;

    ctx_switch_target = newsctx;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(ctx_switch_count, 1)
        || !TEST_int_eq(oldctx_freed, 1)
        || !TEST_ptr_eq(SSL_get_SSL_CTX(serverssl), newsctx)
        || (sni && !TEST_str_eq(SSL_get_servername(serverssl, TLSEXT_NAMETYPE_host_name), "localhost"))
        || (!sni && !TEST_true(SSL_session_reused(clientssl))))
        goto end;

    testresult = 1;
end:
    ctx_switch_target = NULL;
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(oldsctx);
    SSL_CTX_free(newsctx);
    SSL_CTX_free(cctx);
#ifndef OSSL_NO_USABLE_TLS1_3
    if (idx == 1) {
        SSL_SESSION_free(clientpsk);
        SSL_SESSION_free(serverpsk);
        clientpsk = serverpsk = NULL;
    }
#endif
    return testresult;
}
#endif

#ifndef OPENSSL_NO_TLS1_2

#define CERT_TYPE_C "\x0" /* TLSEXT_cert_type_x509 */
#define CERT_TYPE_S "\x2\x0" /* TLSEXT_cert_type_rpk, TLSEXT_cert_type_x509 */

#ifndef OPENSSL_NO_CT
#define CB_ARG "callback arg"

/* ARGSUSED */
static int validation_cbk(const CT_POLICY_EVAL_CTX *ctx,
    const STACK_OF(SCT) *scts, void *arg)
{
    return 1;
}
#endif

static int test_ssl_dup(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL, *client2ssl = NULL;
    int testresult = 0;
    BIO *rbio = NULL, *wbio = NULL;
    unsigned char *ctype;
    size_t ctype_len;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            0,
            0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_min_proto_version(clientssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_max_proto_version(clientssl, TLS1_2_VERSION)))
        goto end;

    if (!TEST_true(
            SSL_set1_client_cert_type(clientssl,
                (const unsigned char *)CERT_TYPE_C, sizeof(CERT_TYPE_C) - 1)))
        goto end;

    if (!TEST_true(
            SSL_set1_server_cert_type(clientssl,
                (const unsigned char *)CERT_TYPE_S, sizeof(CERT_TYPE_S) - 1)))
        goto end;

#ifndef OPENSSL_NO_CT
    if (!TEST_true(SSL_set_ct_validation_callback(clientssl, validation_cbk, CB_ARG)))
        goto end;
#endif

#ifndef OPENSSL_NO_OCSP
    if (!TEST_true(
            SSL_set_tlsext_status_type(clientssl, TLSEXT_STATUSTYPE_ocsp)))
        goto end;
#endif

    client2ssl = SSL_dup(clientssl);
    rbio = SSL_get_rbio(clientssl);
    if (!TEST_ptr(rbio)
        || !TEST_true(BIO_up_ref(rbio))
        || !TEST_ptr(client2ssl))
        goto end;
    SSL_set0_rbio(client2ssl, rbio);
    rbio = NULL;

    wbio = SSL_get_wbio(clientssl);
    if (!TEST_ptr(wbio) || !TEST_true(BIO_up_ref(wbio)))
        goto end;
    SSL_set0_wbio(client2ssl, wbio);
    rbio = NULL;

    if (!TEST_ptr(client2ssl)
        /* Handshake not started so pointers should be different */
        || !TEST_ptr_ne(clientssl, client2ssl))
        goto end;

    if (!TEST_int_eq(SSL_get_min_proto_version(client2ssl), TLS1_2_VERSION)
        || !TEST_int_eq(SSL_get_max_proto_version(client2ssl), TLS1_2_VERSION))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, client2ssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_true(SSL_get0_client_cert_type(client2ssl, &ctype, &ctype_len)))
        goto end;

    if (!TEST_mem_eq(ctype, ctype_len, CERT_TYPE_C, sizeof(CERT_TYPE_C) - 1))
        goto end;

    if (!TEST_true(SSL_get0_server_cert_type(client2ssl, &ctype, &ctype_len)))
        goto end;

    if (!TEST_mem_eq(ctype, ctype_len, CERT_TYPE_S, sizeof(CERT_TYPE_S) - 1))
        goto end;

#ifndef OPENSSL_NO_CT
    if (!TEST_true(SSL_ct_is_enabled(client2ssl)))
        goto end;
#endif

#ifndef OPENSSL_NO_OCSP
    if (!TEST_long_eq(SSL_get_tlsext_status_type(client2ssl), TLSEXT_STATUSTYPE_ocsp))
        goto end;
#endif

    SSL_free(clientssl);
    clientssl = SSL_dup(client2ssl);
    if (!TEST_ptr(clientssl)
        /* Handshake has finished so pointers should be the same */
        || !TEST_ptr_eq(clientssl, client2ssl))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(client2ssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int secret_cb(SSL *s, void *secretin, int *secret_len,
    STACK_OF(SSL_CIPHER) *peer_ciphers,
    const SSL_CIPHER **cipher, void *arg)
{
    int i;
    unsigned char *secret = secretin;
    unsigned char zeros[SSL3_RANDOM_SIZE] = { 0 };
    unsigned char snonce[SSL3_RANDOM_SIZE];

    /* The server random must already be available on both sides */
    if (!TEST_size_t_eq(SSL_get_server_random(s, snonce, sizeof(snonce)),
            SSL3_RANDOM_SIZE)
        || !TEST_mem_ne(snonce, sizeof(snonce), zeros, sizeof(zeros)))
        return 0;

    /* Just use a fixed master secret */
    for (i = 0; i < *secret_len; i++)
        secret[i] = 0xff;

    /* We don't set a preferred cipher */

    return 1;
}

/*
 * Test the session_secret_cb which is designed for use with EAP-FAST
 */
static int test_session_secret_cb(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *secret_sess = NULL, *server_sess = NULL;
    unsigned int sess_len;
    const unsigned char *sessid;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            0,
            0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* Create an initial connection and save the session */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /* session_secret_cb does not support TLSv1.3 */
    if (!TEST_true(SSL_set_min_proto_version(clientssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_max_proto_version(serverssl, TLS1_2_VERSION)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_ptr(secret_sess = SSL_get1_session(clientssl)))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;

    /* Resume the earlier session */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (idx == 0) {
        /*
         * Normal case: no session id
         */
        if (!TEST_true(SSL_SESSION_set1_id(secret_sess, NULL, 0)))
            goto end;
    } else {
        /*
         * Set an explicit session id. Normally we don't support this, but we
         * can get away with it if we reset the session id later
         */
        if (!TEST_true(SSL_SESSION_set1_id(secret_sess, (unsigned char *)"sessionid", 9)))
            goto end;
    }

    if (!TEST_true(SSL_set_min_proto_version(clientssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_max_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_session_secret_cb(serverssl, secret_cb,
            NULL))
        || !TEST_true(SSL_set_session_secret_cb(clientssl, secret_cb,
            NULL))
        || !TEST_true(SSL_set_session(clientssl, secret_sess)))
        goto end;

    if (idx == 1) {
        /*
         * We just send the ClientHello here. We expect this to fail with
         * SSL_ERROR_WANT_READ
         */
        if (!TEST_int_le(SSL_connect(clientssl), 0))
            goto end;
        /* Reset the session id to avoid confusing the state machine */
        if (!TEST_true(SSL_SESSION_set1_id(secret_sess, NULL, 0)))
            goto end;
    }
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Check that session resumption was successful */
    if (!TEST_true(SSL_session_reused(clientssl))
        || !TEST_true(SSL_session_reused(serverssl)))
        goto end;

    if (idx == 1) {
        server_sess = SSL_get1_session(serverssl);
        if (!TEST_ptr(server_sess))
            goto end;
        sessid = SSL_SESSION_get_id(server_sess, &sess_len);

        if (!TEST_mem_eq(sessid, sess_len, "sessionid", 9))
            goto end;
    }
    testresult = 1;

end:
    SSL_SESSION_free(secret_sess);
    SSL_SESSION_free(server_sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#ifndef OPENSSL_NO_DH

static EVP_PKEY *tmp_dh_params = NULL;

/* Helper function for the test_set_tmp_dh() tests */
static EVP_PKEY *get_tmp_dh_params(void)
{
    if (tmp_dh_params == NULL) {
        BIGNUM *p = NULL;
        OSSL_PARAM_BLD *tmpl = NULL;
        EVP_PKEY_CTX *pctx = NULL;
        OSSL_PARAM *params = NULL;
        EVP_PKEY *dhpkey = NULL;

        p = BN_get_rfc3526_prime_2048(NULL);
        if (!TEST_ptr(p))
            goto end;

        pctx = EVP_PKEY_CTX_new_from_name(libctx, "DH", NULL);
        if (!TEST_ptr(pctx)
            || !TEST_int_eq(EVP_PKEY_fromdata_init(pctx), 1))
            goto end;

        tmpl = OSSL_PARAM_BLD_new();
        if (!TEST_ptr(tmpl)
            || !TEST_true(OSSL_PARAM_BLD_push_BN(tmpl,
                OSSL_PKEY_PARAM_FFC_P,
                p))
            || !TEST_true(OSSL_PARAM_BLD_push_uint(tmpl,
                OSSL_PKEY_PARAM_FFC_G,
                2)))
            goto end;

        params = OSSL_PARAM_BLD_to_param(tmpl);
        if (!TEST_ptr(params)
            || !TEST_int_eq(EVP_PKEY_fromdata(pctx, &dhpkey,
                                EVP_PKEY_KEY_PARAMETERS,
                                params),
                1))
            goto end;

        tmp_dh_params = dhpkey;
    end:
        BN_free(p);
        EVP_PKEY_CTX_free(pctx);
        OSSL_PARAM_BLD_free(tmpl);
        OSSL_PARAM_free(params);
    }

    if (tmp_dh_params != NULL && !EVP_PKEY_up_ref(tmp_dh_params))
        return NULL;

    return tmp_dh_params;
}

#ifndef OPENSSL_NO_DEPRECATED_3_0
/* Callback used by test_set_tmp_dh() */
static DH *tmp_dh_callback(SSL *s, int is_export, int keylen)
{
    EVP_PKEY *dhpkey = get_tmp_dh_params();
    DH *ret = NULL;

    if (!TEST_ptr(dhpkey))
        return NULL;

    /*
     * libssl does not free the returned DH, so we free it now knowing that even
     * after we free dhpkey, there will still be a reference to the owning
     * EVP_PKEY in tmp_dh_params, and so the DH object will live for the length
     * of time we need it for.
     */
    ret = EVP_PKEY_get1_DH(dhpkey);
    DH_free(ret);

    EVP_PKEY_free(dhpkey);

    return ret;
}
#endif

/*
 * Test the various methods for setting temporary DH parameters
 *
 * Test  0: Default (no auto) setting
 * Test  1: Explicit SSL_CTX auto off
 * Test  2: Explicit SSL auto off
 * Test  3: Explicit SSL_CTX auto on
 * Test  4: Explicit SSL auto on
 * Test  5: Explicit SSL_CTX auto off, custom DH params via EVP_PKEY
 * Test  6: Explicit SSL auto off, custom DH params via EVP_PKEY
 *
 * The following are testing deprecated APIs, so we only run them if available
 * Test  7: Explicit SSL_CTX auto off, custom DH params via DH
 * Test  8: Explicit SSL auto off, custom DH params via DH
 * Test  9: Explicit SSL_CTX auto off, custom DH params via callback
 * Test 10: Explicit SSL auto off, custom DH params via callback
 */
static int test_set_tmp_dh(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    int dhauto = (idx == 3 || idx == 4) ? 1 : 0;
    int expected = (idx <= 2) ? 0 : 1;
    EVP_PKEY *dhpkey = NULL;
#ifndef OPENSSL_NO_DEPRECATED_3_0
    DH *dh = NULL;
#else

    if (idx >= 7)
        return 1;
#endif

    OSSL_PROVIDER *tlsprov = OSSL_PROVIDER_load(libctx, "tls-provider");

    if (!TEST_ptr(tlsprov))
        goto end;

    if (idx >= 5 && idx <= 8) {
        dhpkey = get_tmp_dh_params();
        if (!TEST_ptr(dhpkey))
            goto end;
    }
#ifndef OPENSSL_NO_DEPRECATED_3_0
    if (idx == 7 || idx == 8) {
        dh = EVP_PKEY_get1_DH(dhpkey);
        if (!TEST_ptr(dh))
            goto end;
    }
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            0,
            0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if ((idx & 1) == 1) {
        if (!TEST_true(SSL_CTX_set_dh_auto(sctx, dhauto)))
            goto end;
    }

    if (idx == 5) {
        if (!TEST_true(SSL_CTX_set0_tmp_dh_pkey(sctx, dhpkey)))
            goto end;
        dhpkey = NULL;
    }
#ifndef OPENSSL_NO_DEPRECATED_3_0
    else if (idx == 7) {
        if (!TEST_true(SSL_CTX_set_tmp_dh(sctx, dh)))
            goto end;
    } else if (idx == 9) {
        SSL_CTX_set_tmp_dh_callback(sctx, tmp_dh_callback);
    }
#endif

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if ((idx & 1) == 0 && idx != 0) {
        if (!TEST_true(SSL_set_dh_auto(serverssl, dhauto)))
            goto end;
    }
    if (idx == 6) {
        if (!TEST_true(SSL_set0_tmp_dh_pkey(serverssl, dhpkey)))
            goto end;
        dhpkey = NULL;
    }
#ifndef OPENSSL_NO_DEPRECATED_3_0
    else if (idx == 8) {
        if (!TEST_true(SSL_set_tmp_dh(serverssl, dh)))
            goto end;
    } else if (idx == 10) {
        SSL_set_tmp_dh_callback(serverssl, tmp_dh_callback);
    }
#endif

    if (!TEST_true(SSL_set_min_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_max_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_cipher_list(serverssl, "DHE-RSA-AES128-SHA"))
        /* This is required so the server does not use RFC7919 groups */
        || !TEST_true(SSL_set1_groups_list(clientssl, "xorgroup")))
        goto end;

    /*
     * If autoon then we should succeed. Otherwise we expect failure because
     * there are no parameters
     */
    if (!TEST_int_eq(create_ssl_connection(serverssl, clientssl,
                         SSL_ERROR_NONE),
            expected))
        goto end;

    testresult = 1;

end:
#ifndef OPENSSL_NO_DEPRECATED_3_0
    DH_free(dh);
#endif
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    EVP_PKEY_free(dhpkey);
    OSSL_PROVIDER_unload(tlsprov);

    return testresult;
}

/*
 * Test the auto DH keys are appropriately sized
 */
static int test_dh_auto(int idx)
{
    OSSL_PROVIDER *tlsprov = OSSL_PROVIDER_load(libctx, "tls-provider");
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    EVP_PKEY *tmpkey = NULL;
    char *thiscert = NULL, *thiskey = NULL;
    size_t expdhsize = 0;
    const char *ciphersuite = "dhe-rsa-aes128-sha";

    if (!TEST_ptr(tlsprov))
        goto end;

    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto end;

    switch (idx) {
    case 0:
        /* The FIPS provider doesn't support this DH size - so we ignore it */
        if (is_fips) {
            testresult = 1;
            goto end;
        }
        thiscert = cert1024;
        thiskey = privkey1024;
        expdhsize = 1024;
        SSL_CTX_set_security_level(sctx, 1);
        SSL_CTX_set_security_level(cctx, 1);
        break;
    case 1:
        /* 2048 bit prime */
        thiscert = cert;
        thiskey = privkey;
        expdhsize = 2048;
        break;
    case 2:
        thiscert = cert3072;
        thiskey = privkey3072;
        expdhsize = 3072;
        break;
    case 3:
        thiscert = cert4096;
        thiskey = privkey4096;
        expdhsize = 4096;
        break;
    case 4:
        thiscert = cert8192;
        thiskey = privkey8192;
        expdhsize = 8192;
        break;
    /* No certificate cases */
    case 5:
        /* The FIPS provider doesn't support this DH size - so we ignore it */
        if (is_fips) {
            testresult = 1;
            goto end;
        }
        ciphersuite = "adh-aes128-sha256:@seclevel=0";
        expdhsize = 1024;
        break;
    case 6:
        ciphersuite = "adh-aes256-sha256:@seclevel=0";
        expdhsize = 3072;
        break;
    default:
        TEST_error("Invalid text index");
        goto end;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, NULL,
            NULL,
            0,
            0,
            &sctx, &cctx, thiscert, thiskey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_dh_auto(serverssl, 1))
        || !TEST_true(SSL_set_min_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_max_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_cipher_list(serverssl, ciphersuite))
        || !TEST_true(SSL_set_cipher_list(clientssl, ciphersuite))
        /* This is required so the server does not use RFC7919 groups */
        || !TEST_true(SSL_set1_groups_list(clientssl, "xorgroup")))
        goto end;

    /*
     * Send the server's first flight. At this point the server has created the
     * temporary DH key but hasn't finished using it yet. Once used it is
     * removed, so we cannot test it.
     */
    if (!TEST_int_le(SSL_connect(clientssl), 0)
        || !TEST_int_le(SSL_accept(serverssl), 0))
        goto end;

    if (!TEST_int_gt(SSL_get_tmp_key(serverssl, &tmpkey), 0))
        goto end;
    if (!TEST_size_t_eq(EVP_PKEY_get_bits(tmpkey), expdhsize))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    EVP_PKEY_free(tmpkey);
    OSSL_PROVIDER_unload(tlsprov);

    return testresult;
}

/*
 * Test the server will reject FFDHE ciphersuites if no supported FFDHE group is
 * advertised by the client.
 */
static int test_no_shared_ffdhe_group(int idx)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, ret, expected = 1;
    char *clientgroup = NULL, *servergroup = NULL, *ciphersuite = NULL;
    int want_error = SSL_ERROR_NONE;

    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto end;

    switch (idx) {
    case 0:
        clientgroup = "ffdhe2048";
        servergroup = "ffdhe3072";
        ciphersuite = "dhe-rsa-aes128-sha256:aes128-sha256";
        break;
    case 1:
        clientgroup = "ffdhe3072";
        servergroup = "ffdhe4096";
        ciphersuite = "dhe-rsa-aes128-sha256:aes128-sha256";
        break;
    case 2:
        clientgroup = "ffdhe4096";
        servergroup = "ffdhe6144";
        ciphersuite = "dhe-rsa-aes128-sha256:aes128-sha256";
        break;
    case 3:
        clientgroup = "ffdhe6144";
        servergroup = "ffdhe8192";
        ciphersuite = "dhe-rsa-aes128-sha256:aes128-sha256";
        break;
    case 4:
        clientgroup = "ffdhe8192";
        servergroup = "ffdhe2048";
        ciphersuite = "dhe-rsa-aes128-sha256:aes128-sha256";
        break;
    case 5:
        clientgroup = "ffdhe2048";
        servergroup = "ffdhe3072";
        ciphersuite = "dhe-rsa-aes128-sha256";
        expected = 0;
        want_error = SSL_ERROR_SSL;
        break;
    case 6:
        clientgroup = "ffdhe3072";
        servergroup = "ffdhe4096";
        ciphersuite = "dhe-rsa-aes128-sha256";
        expected = 0;
        want_error = SSL_ERROR_SSL;
        break;
    case 7:
        clientgroup = "ffdhe4096";
        servergroup = "ffdhe6144";
        ciphersuite = "dhe-rsa-aes128-sha256";
        expected = 0;
        want_error = SSL_ERROR_SSL;
        break;
    case 8:
        clientgroup = "ffdhe6144";
        servergroup = "ffdhe8192";
        ciphersuite = "dhe-rsa-aes128-sha256";
        expected = 0;
        want_error = SSL_ERROR_SSL;
        break;
    case 9:
        clientgroup = "ffdhe8192";
        servergroup = "ffdhe2048";
        ciphersuite = "dhe-rsa-aes128-sha256";
        expected = 0;
        want_error = SSL_ERROR_SSL;
        break;
    default:
        TEST_error("Invalid text index");
        goto end;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, NULL,
            NULL,
            0,
            0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_dh_auto(serverssl, 1))
        || !TEST_true(SSL_set_min_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_max_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_cipher_list(serverssl, ciphersuite))
        || !TEST_true(SSL_set_cipher_list(clientssl, ciphersuite))
        || !TEST_true(SSL_set1_groups_list(serverssl, servergroup))
        || !TEST_true(SSL_set1_groups_list(clientssl, clientgroup)))
        goto end;

    ret = create_ssl_connection(serverssl, clientssl, want_error);
    if (!TEST_int_eq(expected, ret))
        goto end;

    if (expected <= 0) {
        testresult = 1;
        goto end;
    }

    /*
     * Note that the server should not select the DHE ciphersuite if there are
     * no shared FFDHE groups, so if it was selected, that is an error.
     */
    if (!TEST_int_ne(TLS1_CK_DHE_RSA_WITH_AES_128_SHA256,
            SSL_CIPHER_get_id(SSL_get_current_cipher(clientssl))))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * Test the server will use the supported FFDHE group advertised by the client.
 */
static int test_shared_ffdhe_group(int idx)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    EVP_PKEY *tmpkey = NULL;
    char *servergroups = "ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192";
    char *clientgroup = NULL;
    const char *ciphersuite = "DHE-RSA-AES128-SHA256";
    char gname[10];
    size_t gname_len;

    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto end;

    switch (idx) {
    case 0:
        clientgroup = "ffdhe2048";
        break;
    case 1:
        clientgroup = "ffdhe3072";
        break;
    case 2:
        clientgroup = "ffdhe4096";
        break;
    case 3:
        clientgroup = "ffdhe6144";
        break;
    case 4:
        clientgroup = "ffdhe8192";
        break;
    default:
        TEST_error("Invalid text index");
        goto end;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, NULL,
            NULL,
            0,
            0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(SSL_set_dh_auto(serverssl, 1))
        || !TEST_true(SSL_set_min_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_max_proto_version(serverssl, TLS1_2_VERSION))
        || !TEST_true(SSL_set_cipher_list(serverssl, ciphersuite))
        || !TEST_true(SSL_set_cipher_list(clientssl, ciphersuite))
        || !TEST_true(SSL_set1_groups_list(serverssl, servergroups))
        || !TEST_true(SSL_set1_groups_list(clientssl, clientgroup)))
        goto end;

    /*
     * Send the server's first flight. At this point the server has created the
     * temporary DH key but hasn't finished using it yet. Once used it is
     * removed, so we cannot test it.
     */
    if (!TEST_int_le(SSL_connect(clientssl), 0)
        || !TEST_int_le(SSL_accept(serverssl), 0))
        goto end;

    if (!TEST_int_gt(SSL_get_tmp_key(serverssl, &tmpkey), 0))
        goto end;
    if (!TEST_true(EVP_PKEY_get_group_name(tmpkey, gname, sizeof(gname), &gname_len))
        || !TEST_str_eq(gname, clientgroup))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    EVP_PKEY_free(tmpkey);

    return testresult;
}

#endif /* OPENSSL_NO_DH */
#endif /* OPENSSL_NO_TLS1_2 */

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
/*
 * Test that setting an SNI callback works with (D)TLSv1.3. Specifically we check
 * that it works even without a certificate configured for the original
 * SSL_CTX
 * Test 0: Test with TLS
 * Test 1: Test with DTLS
 */
static int test_sni_tls13(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL, *sctx2 = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 1;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_3_VERSION;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("DTLS 1.3 is disabled.");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_3_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("TLS 1.3 is disabled.");
        goto end;
#endif
    }

    /* Reset callback counter */
    snicb = 0;

    /* Create an initial SSL_CTX with no certificate configured */
    sctx = SSL_CTX_new_ex(libctx, NULL, smeth);
    if (!TEST_ptr(sctx))
        goto end;
    /* Require TLSv1.3 as a minimum */
    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx2, &cctx, cert, privkey)))
        goto end;

    /* Set up SNI */
    if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx, sni_cb))
        || !TEST_true(SSL_CTX_set_tlsext_servername_arg(sctx, sctx2)))
        goto end;

    /*
     * Connection should still succeed because the final SSL_CTX has the right
     * certificates configured.
     */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /* We should have had the SNI callback called exactly once */
    if (!TEST_int_eq(snicb, 1))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx2);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that the lifetime hint of a TLSv1.3 ticket is no more than 1 week
 * 0 = TLSv1.2
 * 1 = TLSv1.3
 * 2 = DTLSv1.2
 * 3 = DTLSv1.3
 */
static int test_ticket_lifetime(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    int version;
    const SSL_METHOD *smeth, *cmeth;
    int testdtls = idx >= 2;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        idx -= 2;
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
    }

#define ONE_WEEK_SEC (7 * 24 * 60 * 60)
#define TWO_WEEK_SEC (2 * ONE_WEEK_SEC)

    if (idx == 0) {
#ifdef OPENSSL_NO_TLS1_2
        if (!testdtls) {
            testresult = TEST_skip("TLS 1.2 is disabled.");
            goto end;
        }
#endif
#ifdef OPENSSL_NO_DTLS1_2
        if (testdtls) {
            testresult = TEST_skip("DTLS 1.2 is disabled.");
            goto end;
        }
#endif
        version = testdtls ? DTLS1_2_VERSION : TLS1_2_VERSION;
    } else {
#ifdef OSSL_NO_USABLE_TLS1_3
        if (!testdtls) {
            testresult = TEST_skip("TLS 1.3 is disabled.");
            goto end;
        }
#endif
#ifdef OSSL_NO_USABLE_DTLS1_3
        if (testdtls) {
            testresult = TEST_skip("DTLS 1.3 is disabled.");
            goto end;
        }
#endif
        version = testdtls ? DTLS1_3_VERSION : TLS1_3_VERSION;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, version, version,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    /*
     * Set the timeout to be more than 1 week
     * make sure the returned value is the default
     */
    if (!TEST_long_eq(SSL_CTX_set_timeout(sctx, TWO_WEEK_SEC),
            SSL_get_default_timeout(serverssl)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (idx == 0) {
        /* TLSv1.2 uses the set value */
        if (!TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(SSL_get_session(clientssl)), TWO_WEEK_SEC))
            goto end;
    } else {
        /* TLSv1.3 uses the limited value */
        if (!TEST_ulong_le(SSL_SESSION_get_ticket_lifetime_hint(SSL_get_session(clientssl)), ONE_WEEK_SEC))
            goto end;
    }
    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif
/*
 * Test that setting an ALPN does not violate RFC
 */
static int test_set_alpn(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int testresult = 0;

    unsigned char bad0[] = { 0x00, 'b', 'a', 'd' };
    unsigned char good[] = { 0x04, 'g', 'o', 'o', 'd' };
    unsigned char bad1[] = { 0x01, 'b', 'a', 'd' };
    unsigned char bad2[] = { 0x03, 'b', 'a', 'd', 0x00 };
    unsigned char bad3[] = { 0x03, 'b', 'a', 'd', 0x01, 'b', 'a', 'd' };
    unsigned char bad4[] = { 0x03, 'b', 'a', 'd', 0x06, 'b', 'a', 'd' };

    /* Create an initial SSL_CTX with no certificate configured */
    ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    if (!TEST_ptr(ctx))
        goto end;

    /* the set_alpn functions return 0 (false) on success, non-zero (true) on failure */
    if (!TEST_false(SSL_CTX_set_alpn_protos(ctx, NULL, 2)))
        goto end;
    if (!TEST_false(SSL_CTX_set_alpn_protos(ctx, good, 0)))
        goto end;
    if (!TEST_false(SSL_CTX_set_alpn_protos(ctx, good, sizeof(good))))
        goto end;
    if (!TEST_true(SSL_CTX_set_alpn_protos(ctx, good, 1)))
        goto end;
    if (!TEST_true(SSL_CTX_set_alpn_protos(ctx, bad0, sizeof(bad0))))
        goto end;
    if (!TEST_true(SSL_CTX_set_alpn_protos(ctx, bad1, sizeof(bad1))))
        goto end;
    if (!TEST_true(SSL_CTX_set_alpn_protos(ctx, bad2, sizeof(bad2))))
        goto end;
    if (!TEST_true(SSL_CTX_set_alpn_protos(ctx, bad3, sizeof(bad3))))
        goto end;
    if (!TEST_true(SSL_CTX_set_alpn_protos(ctx, bad4, sizeof(bad4))))
        goto end;

    ssl = SSL_new(ctx);
    if (!TEST_ptr(ssl))
        goto end;

    if (!TEST_false(SSL_set_alpn_protos(ssl, NULL, 2)))
        goto end;
    if (!TEST_false(SSL_set_alpn_protos(ssl, good, 0)))
        goto end;
    if (!TEST_false(SSL_set_alpn_protos(ssl, good, sizeof(good))))
        goto end;
    if (!TEST_true(SSL_set_alpn_protos(ssl, good, 1)))
        goto end;
    if (!TEST_true(SSL_set_alpn_protos(ssl, bad0, sizeof(bad0))))
        goto end;
    if (!TEST_true(SSL_set_alpn_protos(ssl, bad1, sizeof(bad1))))
        goto end;
    if (!TEST_true(SSL_set_alpn_protos(ssl, bad2, sizeof(bad2))))
        goto end;
    if (!TEST_true(SSL_set_alpn_protos(ssl, bad3, sizeof(bad3))))
        goto end;
    if (!TEST_true(SSL_set_alpn_protos(ssl, bad4, sizeof(bad4))))
        goto end;

    testresult = 1;

end:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return testresult;
}

static int test_get_alpn(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int testresult = 0;
    unsigned char good[] = { 0x04, 'g', 'o', 'o', 'd' };
    const unsigned char *expect;
    unsigned int expect_len;

    /* Create an initial SSL_CTX with no certificate configured */
    ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    if (!TEST_ptr(ctx))
        goto end;

    SSL_CTX_get0_alpn_protos(NULL, &expect, &expect_len);
    if (!TEST_ptr_null(expect))
        goto end;
    if (!TEST_int_eq(expect_len, 0))
        goto end;
    if (!TEST_false(SSL_CTX_set_alpn_protos(ctx, good, sizeof(good))))
        goto end;

    SSL_CTX_get0_alpn_protos(ctx, &expect, &expect_len);
    if (!TEST_mem_eq(expect, expect_len, good, sizeof(good)))
        goto end;

    ssl = SSL_new(ctx);
    if (!TEST_ptr(ssl))
        goto end;

    SSL_get0_alpn_protos(NULL, &expect, &expect_len);
    if (!TEST_ptr_null(expect))
        goto end;
    if (!TEST_int_eq(expect_len, 0))
        goto end;

    if (!TEST_false(SSL_set_alpn_protos(ssl, good, sizeof(good))))
        goto end;

    SSL_get0_alpn_protos(ssl, &expect, &expect_len);
    if (!TEST_mem_eq(expect, expect_len, good, sizeof(good)))
        goto end;

    testresult = 1;

end:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return testresult;
}

#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_TLS1_2)
/*
 * Complete a connection with legacy EC point format configuration
 */
static int test_legacy_ec_point_formats(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    const unsigned char *pformats = NULL;
    int nformats;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), TLS_client_method(),
            TLS1_2_VERSION, TLS1_2_VERSION, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_options(sctx, SSL_OP_LEGACY_EC_POINT_FORMATS)))
        goto end;

    if (!TEST_true(SSL_CTX_set_options(cctx, SSL_OP_LEGACY_EC_POINT_FORMATS)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Check server received all 3 point formats */
    nformats = SSL_get0_ec_point_formats(serverssl, &pformats);
    if (!TEST_int_eq(nformats, 3))
        goto end;
    if (!TEST_int_eq(pformats[0], TLSEXT_ECPOINTFORMAT_uncompressed) || !TEST_int_eq(pformats[1], TLSEXT_ECPOINTFORMAT_ansiX962_compressed_prime) || !TEST_int_eq(pformats[2], TLSEXT_ECPOINTFORMAT_ansiX962_compressed_char2))
        goto end;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

/*
 * Test SSL_CTX_set1_verify/chain_cert_store and SSL_CTX_get_verify/chain_cert_store.
 */
static int test_set_verify_cert_store_ssl_ctx(void)
{
    SSL_CTX *ctx = NULL;
    int testresult = 0;
    X509_STORE *store = NULL, *new_store = NULL,
               *cstore = NULL, *new_cstore = NULL;

    /* Create an initial SSL_CTX. */
    ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    if (!TEST_ptr(ctx))
        goto end;

    /* Retrieve verify store pointer. */
    if (!TEST_true(SSL_CTX_get0_verify_cert_store(ctx, &store)))
        goto end;

    /* Retrieve chain store pointer. */
    if (!TEST_true(SSL_CTX_get0_chain_cert_store(ctx, &cstore)))
        goto end;

    /* We haven't set any yet, so this should be NULL. */
    if (!TEST_ptr_null(store) || !TEST_ptr_null(cstore))
        goto end;

    /* Create stores. We use separate stores so pointers are different. */
    new_store = X509_STORE_new();
    if (!TEST_ptr(new_store))
        goto end;

    new_cstore = X509_STORE_new();
    if (!TEST_ptr(new_cstore))
        goto end;

    /* Set stores. */
    if (!TEST_true(SSL_CTX_set1_verify_cert_store(ctx, new_store)))
        goto end;

    if (!TEST_true(SSL_CTX_set1_chain_cert_store(ctx, new_cstore)))
        goto end;

    /* Should be able to retrieve the same pointer. */
    if (!TEST_true(SSL_CTX_get0_verify_cert_store(ctx, &store)))
        goto end;

    if (!TEST_true(SSL_CTX_get0_chain_cert_store(ctx, &cstore)))
        goto end;

    if (!TEST_ptr_eq(store, new_store) || !TEST_ptr_eq(cstore, new_cstore))
        goto end;

    /* Should be able to unset again. */
    if (!TEST_true(SSL_CTX_set1_verify_cert_store(ctx, NULL)))
        goto end;

    if (!TEST_true(SSL_CTX_set1_chain_cert_store(ctx, NULL)))
        goto end;

    /* Should now be NULL. */
    if (!TEST_true(SSL_CTX_get0_verify_cert_store(ctx, &store)))
        goto end;

    if (!TEST_true(SSL_CTX_get0_chain_cert_store(ctx, &cstore)))
        goto end;

    if (!TEST_ptr_null(store) || !TEST_ptr_null(cstore))
        goto end;

    testresult = 1;

end:
    X509_STORE_free(new_store);
    X509_STORE_free(new_cstore);
    SSL_CTX_free(ctx);
    return testresult;
}

/*
 * Test SSL_set1_verify/chain_cert_store and SSL_get_verify/chain_cert_store.
 */
static int test_set_verify_cert_store_ssl(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int testresult = 0;
    X509_STORE *store = NULL, *new_store = NULL,
               *cstore = NULL, *new_cstore = NULL;

    /* Create an initial SSL_CTX. */
    ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    if (!TEST_ptr(ctx))
        goto end;

    /* Create an SSL object. */
    ssl = SSL_new(ctx);
    if (!TEST_ptr(ssl))
        goto end;

    /* Retrieve verify store pointer. */
    if (!TEST_true(SSL_get0_verify_cert_store(ssl, &store)))
        goto end;

    /* Retrieve chain store pointer. */
    if (!TEST_true(SSL_get0_chain_cert_store(ssl, &cstore)))
        goto end;

    /* We haven't set any yet, so this should be NULL. */
    if (!TEST_ptr_null(store) || !TEST_ptr_null(cstore))
        goto end;

    /* Create stores. We use separate stores so pointers are different. */
    new_store = X509_STORE_new();
    if (!TEST_ptr(new_store))
        goto end;

    new_cstore = X509_STORE_new();
    if (!TEST_ptr(new_cstore))
        goto end;

    /* Set stores. */
    if (!TEST_true(SSL_set1_verify_cert_store(ssl, new_store)))
        goto end;

    if (!TEST_true(SSL_set1_chain_cert_store(ssl, new_cstore)))
        goto end;

    /* Should be able to retrieve the same pointer. */
    if (!TEST_true(SSL_get0_verify_cert_store(ssl, &store)))
        goto end;

    if (!TEST_true(SSL_get0_chain_cert_store(ssl, &cstore)))
        goto end;

    if (!TEST_ptr_eq(store, new_store) || !TEST_ptr_eq(cstore, new_cstore))
        goto end;

    /* Should be able to unset again. */
    if (!TEST_true(SSL_set1_verify_cert_store(ssl, NULL)))
        goto end;

    if (!TEST_true(SSL_set1_chain_cert_store(ssl, NULL)))
        goto end;

    /* Should now be NULL. */
    if (!TEST_true(SSL_get0_verify_cert_store(ssl, &store)))
        goto end;

    if (!TEST_true(SSL_get0_chain_cert_store(ssl, &cstore)))
        goto end;

    if (!TEST_ptr_null(store) || !TEST_ptr_null(cstore))
        goto end;

    testresult = 1;

end:
    X509_STORE_free(new_store);
    X509_STORE_free(new_cstore);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return testresult;
}

static int test_inherit_verify_param(void)
{
    int testresult = 0;

    SSL_CTX *ctx = NULL;
    X509_VERIFY_PARAM *cp = NULL;
    SSL *ssl = NULL;
    X509_VERIFY_PARAM *sp = NULL;
    int hostflags = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;

    ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    if (!TEST_ptr(ctx))
        goto end;

    cp = SSL_CTX_get0_param(ctx);
    if (!TEST_ptr(cp))
        goto end;
    if (!TEST_int_eq(X509_VERIFY_PARAM_get_hostflags(cp), 0))
        goto end;

    X509_VERIFY_PARAM_set_hostflags(cp, hostflags);

    ssl = SSL_new(ctx);
    if (!TEST_ptr(ssl))
        goto end;

    sp = SSL_get0_param(ssl);
    if (!TEST_ptr(sp))
        goto end;
    if (!TEST_int_eq(X509_VERIFY_PARAM_get_hostflags(sp), hostflags))
        goto end;

    testresult = 1;

end:
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    return testresult;
}

static int test_load_dhfile(void)
{
#ifndef OPENSSL_NO_DH
    int testresult = 0;

    SSL_CTX *ctx = NULL;
    SSL_CONF_CTX *cctx = NULL;

    if (dhfile == NULL)
        return 1;

    if (!TEST_ptr(ctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method()))
        || !TEST_ptr(cctx = SSL_CONF_CTX_new()))
        goto end;

    SSL_CONF_CTX_set_ssl_ctx(cctx, ctx);
    SSL_CONF_CTX_set_flags(cctx,
        SSL_CONF_FLAG_CERTIFICATE
            | SSL_CONF_FLAG_SERVER
            | SSL_CONF_FLAG_FILE);

    if (!TEST_int_eq(SSL_CONF_cmd(cctx, "DHParameters", dhfile), 2))
        goto end;

    testresult = 1;
end:
    SSL_CONF_CTX_free(cctx);
    SSL_CTX_free(ctx);

    return testresult;
#else
    return TEST_skip("DH not supported by this build");
#endif
}

#if !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * Test that read_ahead works across a key change
 * Test 0: Test with TLS
 * Test 1: Test with DTLS
 */
static int test_read_ahead_key_change(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char *msg = "Hello World";
    size_t written, readbytes;
    char buf[80];
    int i;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_read_ahead(sctx, 1);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Write some data, send a key update, write more data */
    if (!TEST_true(SSL_write_ex(clientssl, msg, strlen(msg), &written))
        || !TEST_size_t_eq(written, strlen(msg)))
        goto end;

    if (!TEST_true(SSL_key_update(clientssl, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;

    if (!TEST_true(SSL_write_ex(clientssl, msg, strlen(msg), &written))
        || !TEST_size_t_eq(written, strlen(msg)))
        goto end;

    /*
     * Since read_ahead is on the first read below should read the record with
     * the first app data, the second record with the key update message, and
     * the third record with the app data all in one go. We should be able to
     * still process the read_ahead data correctly even though it crosses
     * epochs
     */
    for (i = 0; i < 2; i++) {
        if (!TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf) - 1,
                &readbytes)))
            goto end;

        buf[readbytes] = '\0';
        if (!TEST_str_eq(buf, msg))
            goto end;
    }

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
static size_t record_pad_cb(SSL *s, int type, size_t len, void *arg)
{
    int *called = arg;

    switch ((*called)++) {
    case 0:
        /* Add some padding to first record */
        return 512;
    case 1:
        /* Maximally pad the second record */
        return SSL3_RT_MAX_PLAIN_LENGTH - len;
    case 2:
        /*
         * Exceeding the maximum padding should be fine. It should just pad to
         * the maximum anyway
         */
        return SSL3_RT_MAX_PLAIN_LENGTH + 1 - len;
    case 3:
        /*
         * Very large padding should also be ok. Should just pad to the maximum
         * allowed
         */
        return SIZE_MAX;
    default:
        return 0;
    }
}

/*
 * Test that setting record padding in TLSv1.3 works as expected
 * Test 0: Record padding callback on the SSL_CTX
 * Test 1: Record padding callback on the SSL
 * Test 2: Record block padding on the SSL_CTX
 * Test 3: Record block padding on the SSL
 * Test 4: Extended record block padding on the SSL_CTX
 * Test 5: Extended record block padding on the SSL
 * Test >5: Tests are repeated for DTLS
 */
static int test_tls13_record_padding(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    char *msg = "Hello World";
    size_t written, readbytes;
    char buf[80];
    int i;
    int called = 0;
    const SSL_METHOD *smeth, *cmeth;
    int vermin, vermax = 0;
    int testdtls = idx >= 6;

    if (testdtls) {
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        vermin = DTLS1_3_VERSION;
        idx -= 6;
#if defined(OSSL_NO_USABLE_DTLS1_3)
        testresult = TEST_skip("No usable DTLS 1.3");
        goto end;
#endif
    } else {
        smeth = TLS_server_method();
        cmeth = TLS_client_method();
        vermin = TLS1_3_VERSION;
#if defined(OSSL_NO_USABLE_TLS1_3)
        testresult = TEST_skip("No usable TLS 1.3");
        goto end;
#endif
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, vermin, vermax,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (idx == 0) {
        SSL_CTX_set_record_padding_callback(cctx, record_pad_cb);
        SSL_CTX_set_record_padding_callback_arg(cctx, &called);
        if (!TEST_ptr_eq(SSL_CTX_get_record_padding_callback_arg(cctx), &called))
            goto end;
    } else if (idx == 2) {
        /* Exceeding the max plain length should fail */
        if (!TEST_false(SSL_CTX_set_block_padding(cctx,
                SSL3_RT_MAX_PLAIN_LENGTH + 1)))
            goto end;
        if (!TEST_true(SSL_CTX_set_block_padding(cctx, 512)))
            goto end;
    } else if (idx == 4) {
        /* pad only handshake/alert messages */
        if (!TEST_true(SSL_CTX_set_block_padding_ex(cctx, 0, 512)))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if (idx == 1) {
        SSL_set_record_padding_callback(clientssl, record_pad_cb);
        SSL_set_record_padding_callback_arg(clientssl, &called);
        if (!TEST_ptr_eq(SSL_get_record_padding_callback_arg(clientssl), &called))
            goto end;
    } else if (idx == 3) {
        /* Exceeding the max plain length should fail */
        if (!TEST_false(SSL_set_block_padding(clientssl,
                SSL3_RT_MAX_PLAIN_LENGTH + 1)))
            goto end;
        if (!TEST_true(SSL_set_block_padding(clientssl, 512)))
            goto end;
    } else if (idx == 5) {
        /* Exceeding the max plain length should fail */
        if (!TEST_false(SSL_set_block_padding_ex(clientssl, 0,
                SSL3_RT_MAX_PLAIN_LENGTH + 1)))
            goto end;
        /* pad server and client handshake only */
        if (!TEST_true(SSL_set_block_padding_ex(clientssl, 0, 512)))
            goto end;
        if (!TEST_true(SSL_set_block_padding_ex(serverssl, 0, 512)))
            goto end;
    }

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    called = 0;
    /*
     * Write some data, then check we can read it. Do this four times to check
     * we can continue to write and read padded data after the initial record
     * padding has been added. We don't actually check that the padding has
     * been applied to the record - just that we can continue to communicate
     * normally and that the callback has been called (if appropriate).
     */
    for (i = 0; i < 4; i++) {
        if (!TEST_true(SSL_write_ex(clientssl, msg, strlen(msg), &written))
            || !TEST_size_t_eq(written, strlen(msg)))
            goto end;

        if (!TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf) - 1,
                &readbytes))
            || !TEST_size_t_eq(written, readbytes))
            goto end;

        buf[readbytes] = '\0';
        if (!TEST_str_eq(buf, msg))
            goto end;
    }

    if ((idx == 0 || idx == 1) && !TEST_int_eq(called, 4))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* defined(OSSL_NO_USABLE_TLS1_3) && defined(OSSL_NO_USABLE_TLS1_3) */

#if !defined(OSSL_NO_USABLE_TLS1_3)
static int un_ext_add_cb(SSL *s, unsigned int ext_type,
    unsigned int context, const unsigned char **out, size_t *outlen, X509 *x,
    size_t chainidx, int *al, void *add_arg)
{
    static const unsigned char data[] = { 0xaa };
    *out = data;
    *outlen = sizeof(data);
    return 1;
}

static int un_ext_parse_cb(SSL *s, unsigned int ext_type,
    unsigned int context, const unsigned char *in, size_t inlen, X509 *x,
    size_t chainidx, int *al, void *parse_arg)
{
    return 1;
}

/*
 * Test that a handshake succeeds when the peer sends an extension type we do
 * not recognise. The client registers a custom extension in its ClientHello
 * that the server knows nothing about, so on the server tls_collect_extensions()
 * takes the "unknown extension" branch.
 */
static int test_tls13_unknown_extension(void)
{
    SSL_CTX *s = NULL, *c = NULL;
    SSL *s_ssl = NULL, *c_ssl = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
               TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, privkey))
        && TEST_true(SSL_CTX_add_custom_ext(c, 0xfefe, SSL_EXT_CLIENT_HELLO,
            un_ext_add_cb, NULL, NULL, un_ext_parse_cb, NULL))
        && TEST_true(create_ssl_objects(s, c, &s_ssl, &c_ssl, NULL, NULL))
        /* The server must tolerate the unknown extension and complete. */
        && TEST_true(create_ssl_connection(s_ssl, c_ssl, SSL_ERROR_NONE));

    SSL_free(s_ssl);
    SSL_free(c_ssl);
    SSL_CTX_free(s);
    SSL_CTX_free(c);
    return test;
}

#endif /* OSSL_NO_USABLE_TLS1_3 */

static int check_version_string(SSL *s, int version)
{
    const char *verstr = NULL;

    switch (version) {
    case TLS1_VERSION:
        verstr = "TLSv1";
        break;
    case TLS1_1_VERSION:
        verstr = "TLSv1.1";
        break;
    case TLS1_2_VERSION:
        verstr = "TLSv1.2";
        break;
    case TLS1_3_VERSION:
        verstr = "TLSv1.3";
        break;
    case DTLS1_VERSION:
        verstr = "DTLSv1";
        break;
    case DTLS1_2_VERSION:
        verstr = "DTLSv1.2";
        break;
    case DTLS1_3_VERSION:
        verstr = "DTLSv1.3";
    }

    return TEST_str_eq(verstr, SSL_get_version(s));
}

/*
 * Test that SSL_version, SSL_get_version, SSL_is_quic, SSL_is_tls and
 * SSL_is_dtls return the expected results for a (D)TLS connection. Compare with
 * test_version() in quicapitest.c which does the same thing for QUIC
 * connections.
 */
static int test_version(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, version;
    const SSL_METHOD *servmeth = TLS_server_method();
    const SSL_METHOD *clientmeth = TLS_client_method();

    switch (idx) {
#if !defined(OPENSSL_NO_TLS1)
    case 1:
        version = TLS1_VERSION;
        break;
#endif
#if !defined(OPENSSL_NO_TLS1_2)
    case 2:
        version = TLS1_2_VERSION;
        break;
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3)
    case 3:
        version = TLS1_3_VERSION;
        break;
#endif
#if !defined(OPENSSL_NO_DTLS1)
    case 4:
        version = DTLS1_VERSION;
        break;
#endif
#if !defined(OPENSSL_NO_DTLS1_2)
    case 5:
        version = DTLS1_2_VERSION;
        break;
#endif
    /*
     * NB we do not support QUIC in this test. That is covered by quicapitest.c
     * We also don't support DTLS1_BAD_VER since we have no server support for
     * that.
     */
    default:
        TEST_skip("Unsupported protocol version");
        return 1;
    }

    if (is_fips
        && (version == TLS1_VERSION
            || version == DTLS1_VERSION)) {
        TEST_skip("Protocol version not supported with FIPS");
        return 1;
    }

#if !defined(OPENSSL_NO_DTLS)
    if (version == DTLS1_VERSION || version == DTLS1_2_VERSION) {
        servmeth = DTLS_server_method();
        clientmeth = DTLS_client_method();
    }
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, servmeth, clientmeth, version,
            version, &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set_cipher_list(sctx, "default:@SECLEVEL=0"))
        || !TEST_true(SSL_CTX_set_cipher_list(cctx,
            "DEFAULT:@seclevel=0")))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_int_eq(SSL_version(serverssl), version)
        || !TEST_int_eq(SSL_version(clientssl), version)
        || !TEST_true(check_version_string(serverssl, version))
        || !TEST_true(check_version_string(clientssl, version)))
        goto end;

    if (version == DTLS1_VERSION || version == DTLS1_2_VERSION) {
        if (!TEST_true(SSL_is_dtls(serverssl))
            || !TEST_true(SSL_is_dtls(clientssl))
            || !TEST_false(SSL_is_tls(serverssl))
            || !TEST_false(SSL_is_tls(clientssl))
            || !TEST_false(SSL_is_quic(serverssl))
            || !TEST_false(SSL_is_quic(clientssl)))
            goto end;
    } else {
        if (!TEST_true(SSL_is_tls(serverssl))
            || !TEST_true(SSL_is_tls(clientssl))
            || !TEST_false(SSL_is_dtls(serverssl))
            || !TEST_false(SSL_is_dtls(clientssl))
            || !TEST_false(SSL_is_quic(serverssl))
            || !TEST_false(SSL_is_quic(clientssl)))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that SSL_CTX_is_server returns the expected results.
 */
static int test_ssl_ctx_is_server(void)
{
    int testresult = 0;
    SSL_CTX *cctx = NULL, *sctx = NULL, *gctx = NULL;

    cctx = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
    sctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    gctx = SSL_CTX_new_ex(libctx, NULL, TLS_method());

    if (!TEST_ptr(cctx) || !TEST_ptr(sctx) || !TEST_ptr(gctx))
        goto end;

    if (!TEST_false(SSL_CTX_is_server(cctx))
        || !TEST_true(SSL_CTX_is_server(sctx))
        || !TEST_true(SSL_CTX_is_server(gctx)))
        goto end;

    testresult = 1;
end:
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    SSL_CTX_free(gctx);
    return testresult;
}

/*
 * Test that the SSL_rstate_string*() APIs return sane results
 */
static int test_rstate_string(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0, version;
    const SSL_METHOD *servmeth = TLS_server_method();
    const SSL_METHOD *clientmeth = TLS_client_method();
    size_t written, readbytes;
    unsigned char buf[2];
    unsigned char dummyheader[SSL3_RT_HEADER_LENGTH] = {
        SSL3_RT_APPLICATION_DATA,
        TLS1_2_VERSION_MAJOR,
        0, /* To be filled in later */
        0,
        1
    };

    if (!TEST_true(create_ssl_ctx_pair(libctx, servmeth, clientmeth, 0,
            0, &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    if (!TEST_str_eq(SSL_rstate_string(serverssl), "RH")
        || !TEST_str_eq(SSL_rstate_string_long(serverssl), "read header"))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_str_eq(SSL_rstate_string(serverssl), "RH")
        || !TEST_str_eq(SSL_rstate_string_long(serverssl), "read header"))
        goto end;

    /* Fill in the correct version for the record header */
    version = SSL_version(serverssl);
    if (version == TLS1_3_VERSION)
        version = TLS1_2_VERSION;
    dummyheader[2] = version & 0xff;

    /*
     * Send a dummy header. If we continued to read the body as well this
     * would fail with a bad record mac, but we're not going to go that far.
     */
    if (!TEST_true(BIO_write_ex(SSL_get_rbio(serverssl), dummyheader,
            sizeof(dummyheader), &written))
        || !TEST_size_t_eq(written, SSL3_RT_HEADER_LENGTH))
        goto end;

    if (!TEST_false(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes)))
        goto end;

    if (!TEST_str_eq(SSL_rstate_string(serverssl), "RB")
        || !TEST_str_eq(SSL_rstate_string_long(serverssl), "read body"))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Force a write retry during handshaking. We test various combinations of
 * scenarios. We test a large certificate message which will fill the buffering
 * BIO used in the handshake. We try with client auth on and off. Finally we
 * also try a BIO that indicates retry via a 0 return. BIO_write() is documented
 * to indicate retry via -1 - but sometimes BIOs don't do that.
 *
 * Test 0: Standard certificate message
 * Test 1: Large certificate message
 * Test 2: Standard cert, verify peer
 * Test 3: Large cert, verify peer
 * Test 4: Standard cert, BIO returns 0 on retry
 * Test 5: Large cert, BIO returns 0 on retry
 * Test 6: Standard cert, verify peer, BIO returns 0 on retry
 * Test 7: Large cert, verify peer, BIO returns 0 on retry
 * Test 8-15: Repeat of above with TLSv1.2
 */
static int test_handshake_retry(int idx)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    BIO *tmp = NULL, *bretry = BIO_new(bio_s_always_retry());
    int maxversion = 0;

    if (!TEST_ptr(bretry))
        goto end;

#ifndef OPENSSL_NO_TLS1_2
    if ((idx & 8) == 8)
        maxversion = TLS1_2_VERSION;
#else
    if ((idx & 8) == 8)
        return TEST_skip("No TLSv1.2");
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, maxversion,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * Add a large amount of data to fill the buffering BIO used by the SSL
     * object
     */
    if ((idx & 1) == 1 && !ssl_ctx_add_large_cert_chain(libctx, sctx, cert))
        goto end;

    /*
     * We don't actually configure a client cert, but neither do we fail if one
     * isn't present.
     */
    if ((idx & 2) == 2)
        SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);

    if ((idx & 4) == 4)
        set_always_retry_err_val(0);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    tmp = SSL_get_wbio(serverssl);
    if (!TEST_ptr(tmp) || !TEST_true(BIO_up_ref(tmp))) {
        tmp = NULL;
        goto end;
    }
    SSL_set0_wbio(serverssl, bretry);
    bretry = NULL;

    if (!TEST_int_eq(SSL_connect(clientssl), -1))
        goto end;

    if (!TEST_int_eq(SSL_accept(serverssl), -1)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_WANT_WRITE))
        goto end;

    /* Restore a BIO that will let the write succeed */
    SSL_set0_wbio(serverssl, tmp);
    tmp = NULL;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free(bretry);
    BIO_free(tmp);
    set_always_retry_err_val(-1);
    return testresult;
}

/*
 * Test that receiving retries when writing application data works as expected
 */
static int test_data_retry(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int testresult = 0;
    unsigned char inbuf[1200], outbuf[1200];
    size_t i;
    BIO *tmp = NULL;
    BIO *bretry = BIO_new(bio_s_maybe_retry());
    size_t written, readbytes, totread = 0;

    if (!TEST_ptr(bretry))
        goto end;

    for (i = 0; i < sizeof(inbuf); i++)
        inbuf[i] = (unsigned char)(0xff & i);
    memset(outbuf, 0, sizeof(outbuf));

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, 0, &sctx, &cctx,
            cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Smallest possible max send fragment is 512 */
    if (!TEST_true(SSL_set_max_send_fragment(clientssl, 512)))
        goto end;

    tmp = SSL_get_wbio(clientssl);
    if (!TEST_ptr(tmp))
        goto end;
    if (!TEST_true(BIO_up_ref(tmp)))
        goto end;
    BIO_push(bretry, tmp);
    tmp = NULL;
    SSL_set0_wbio(clientssl, bretry);
    if (!BIO_up_ref(bretry)) {
        bretry = NULL;
        goto end;
    }

    for (i = 0; i < 3; i++) {
        /* We expect this call to make no progress and indicate retry */
        if (!TEST_false(SSL_write_ex(clientssl, inbuf, sizeof(inbuf), &written)))
            goto end;
        if (!TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_WRITE))
            goto end;

        /* Allow one write to progress, but the next one to signal retry */
        if (!TEST_true(BIO_ctrl(bretry, MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 1,
                NULL)))
            goto end;

        if (i == 2)
            break;

        /*
         * This call will hopefully make progress but will still indicate retry
         * because there is more data than will fit into a single record.
         */
        if (!TEST_false(SSL_write_ex(clientssl, inbuf, sizeof(inbuf), &written)))
            goto end;
        if (!TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_WRITE))
            goto end;
    }

    /* The final call should write the last chunk of data and succeed */
    if (!TEST_true(SSL_write_ex(clientssl, inbuf, sizeof(inbuf), &written)))
        goto end;
    /* Read all the data available */
    while (SSL_read_ex(serverssl, outbuf + totread, sizeof(outbuf) - totread,
        &readbytes))
        totread += readbytes;
    if (!TEST_mem_eq(inbuf, sizeof(inbuf), outbuf, totread))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free_all(bretry);
    BIO_free(tmp);
    return testresult;
}

/*
 * Test that a BIO returning 0 without a retry flag for a write with a positive
 * length is not treated as a successful write.
 */
static int test_data_write_zero_no_retry(int tst)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    BIO *bzero = BIO_new(bio_s_no_retry_zero());
    const SSL_METHOD *smeth = TLS_server_method();
    const SSL_METHOD *cmeth = TLS_client_method();
    unsigned char inbuf[1] = { 0 };
    size_t written;
    unsigned long errcode;
    int err, min_version = 0, max_version = 0, testresult = 0;

    if (tst == 1) {
#if !defined(OPENSSL_NO_DTLS) && !defined(OPENSSL_NO_DTLS1_2)
        smeth = DTLS_server_method();
        cmeth = DTLS_client_method();
        min_version = max_version = DTLS1_2_VERSION;
#else
        BIO_free(bzero);
        return TEST_skip("DTLS 1.2 not supported");
#endif
    }

    if (!TEST_ptr(bzero))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, smeth, cmeth, min_version,
            max_version, &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    SSL_set0_wbio(clientssl, bzero);
    bzero = NULL;

    ERR_clear_error();
    if (!TEST_false(SSL_write_ex(clientssl, inbuf, sizeof(inbuf), &written)))
        goto end;

    err = SSL_get_error(clientssl, 0);
    errcode = ERR_get_error();
    if (!TEST_int_eq(err, SSL_ERROR_SYSCALL)
        || !TEST_ulong_eq(errcode, 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_free_all(bzero);
    return testresult;
}

struct resume_servername_cb_data {
    int i;
    SSL_CTX *cctx;
    SSL_CTX *sctx;
    SSL_SESSION *sess;
    int recurse;
};

/*
 * Servername callback. We use it here to run another complete handshake using
 * the same session - and mark the session as not_resuamble at the end
 */
static int resume_servername_cb(SSL *s, int *ad, void *arg)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;
    struct resume_servername_cb_data *cbdata = arg;
    SSL *serverssl = NULL, *clientssl = NULL;
    int ret = SSL_TLSEXT_ERR_ALERT_FATAL;

    if (cbdata->recurse)
        return SSL_TLSEXT_ERR_ALERT_FATAL;

    if ((cbdata->i % 3) != 1)
        return SSL_TLSEXT_ERR_OK;

    cbdata->recurse = 1;

    if (!TEST_true(create_ssl_objects(cbdata->sctx, cbdata->cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, cbdata->sess)))
        goto end;

    ERR_HANDLE_set_mark(&hdl);
    /*
     * We expect this to fail - because the servername cb will fail. This will
     * mark the session as not_resumable.
     */
    if (!TEST_false(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))) {
        ERR_HANDLE_clear_last_mark(&hdl);
        goto end;
    }
    ERR_HANDLE_pop_to_mark(&hdl);

    ret = SSL_TLSEXT_ERR_OK;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    cbdata->recurse = 0;
    return ret;
}
/*
 * Test multiple resumptions and cache size handling
 * Test 0: TLSv1.3 (max_early_data set)
 * Test 1: TLSv1.3 (SSL_OP_NO_TICKET set)
 * Test 2: TLSv1.3 (max_early_data and SSL_OP_NO_TICKET set)
 * Test 3: TLSv1.3 (SSL_OP_NO_TICKET, simultaneous resumes)
 * Test 4: TLSv1.2
 */
static int test_multi_resume(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    int max_version = TLS1_3_VERSION;
    int i, testresult = 0;
    struct resume_servername_cb_data cbdata;

#if defined(OPENSSL_NO_TLS1_2)
    if (idx == 4)
        return TEST_skip("TLSv1.2 is disabled in this build");
#else
    if (idx == 4)
        max_version = TLS1_2_VERSION;
#endif
#if defined(OSSL_NO_USABLE_TLS1_3)
    if (idx != 4)
        return TEST_skip("No usable TLSv1.3 in this build");
#endif

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION,
            max_version, &sctx, &cctx, cert,
            privkey)))
        goto end;

    /*
     * TLSv1.3 only uses a session cache if either max_early_data > 0 (used for
     * replay protection), or if SSL_OP_NO_TICKET is in use
     */
    if (idx == 0 || idx == 2) {
        if (!TEST_true(SSL_CTX_set_max_early_data(sctx, 1024)))
            goto end;
    }
    if (idx == 1 || idx == 2 || idx == 3)
        SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);

    SSL_CTX_sess_set_cache_size(sctx, 5);

    if (idx == 3) {
        SSL_CTX_set_tlsext_servername_callback(sctx, resume_servername_cb);
        SSL_CTX_set_tlsext_servername_arg(sctx, &cbdata);
        cbdata.cctx = cctx;
        cbdata.sctx = sctx;
        cbdata.recurse = 0;
    }

    for (i = 0; i < 30; i++) {
        if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                NULL, NULL))
            || !TEST_true(SSL_set_session(clientssl, sess)))
            goto end;

        /*
         * Check simultaneous resumes. We pause the connection part way through
         * the handshake by (mis)using the servername_cb. The pause occurs after
         * session resumption has already occurred, but before any session
         * tickets have been issued. While paused we run another complete
         * handshake resuming the same session.
         */
        if (idx == 3) {
            cbdata.i = i;
            cbdata.sess = sess;
        }

        /*
         * Recreate a bug where dynamically changing the max_early_data value
         * can cause sessions in the session cache which cannot be deleted.
         */
        if ((idx == 0 || idx == 2) && (i % 3) == 2)
            SSL_set_max_early_data(serverssl, 0);

        if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
            goto end;

        if (sess == NULL || (idx == 0 && (i % 3) == 2)) {
            if (!TEST_false(SSL_session_reused(clientssl)))
                goto end;
        } else {
            if (!TEST_true(SSL_session_reused(clientssl)))
                goto end;
        }
        SSL_SESSION_free(sess);

        /* Do a full handshake, followed by two resumptions */
        if ((i % 3) == 2) {
            sess = NULL;
        } else {
            if (!TEST_ptr((sess = SSL_get1_session(clientssl))))
                goto end;
        }

        SSL_shutdown(clientssl);
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
        SSL_free(clientssl);
        serverssl = clientssl = NULL;
    }

    /* We should never exceed the session cache size limit */
    if (!TEST_long_le(SSL_CTX_sess_number(sctx), 5))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    SSL_SESSION_free(sess);
    return testresult;
}

static struct next_proto_st {
    int serverlen;
    unsigned char server[40];
    int clientlen;
    unsigned char client[40];
    int expected_ret;
    size_t selectedlen;
    unsigned char selected[40];
} next_proto_tests[] = {
    { 4, { 3, 'a', 'b', 'c' },
        4, { 3, 'a', 'b', 'c' },
        OPENSSL_NPN_NEGOTIATED,
        3, { 'a', 'b', 'c' } },
    { 7, { 3, 'a', 'b', 'c', 2, 'a', 'b' },
        4, { 3, 'a', 'b', 'c' },
        OPENSSL_NPN_NEGOTIATED,
        3, { 'a', 'b', 'c' } },
    { 7, {
             2,
             'a',
             'b',
             3,
             'a',
             'b',
             'c',
         },
        4, { 3, 'a', 'b', 'c' }, OPENSSL_NPN_NEGOTIATED, 3, { 'a', 'b', 'c' } },
    { 4, { 3, 'a', 'b', 'c' }, 7, {
                                      3,
                                      'a',
                                      'b',
                                      'c',
                                      2,
                                      'a',
                                      'b',
                                  },
        OPENSSL_NPN_NEGOTIATED, 3, { 'a', 'b', 'c' } },
    { 4, { 3, 'a', 'b', 'c' }, 7, { 2, 'a', 'b', 3, 'a', 'b', 'c' }, OPENSSL_NPN_NEGOTIATED, 3, { 'a', 'b', 'c' } }, { 7, { 2, 'b', 'c', 3, 'a', 'b', 'c' }, 7, { 2, 'a', 'b', 3, 'a', 'b', 'c' }, OPENSSL_NPN_NEGOTIATED, 3, { 'a', 'b', 'c' } }, { 10, { 2, 'b', 'c', 3, 'a', 'b', 'c', 2, 'a', 'b' }, 7, { 2, 'a', 'b', 3, 'a', 'b', 'c' }, OPENSSL_NPN_NEGOTIATED, 3, { 'a', 'b', 'c' } }, { 4, { 3, 'b', 'c', 'd' }, 4, { 3, 'a', 'b', 'c' }, OPENSSL_NPN_NO_OVERLAP, 3, { 'a', 'b', 'c' } }, { 0, { 0 }, 4, { 3, 'a', 'b', 'c' }, OPENSSL_NPN_NO_OVERLAP, 3, { 'a', 'b', 'c' } }, { -1, { 0 }, 4, { 3, 'a', 'b', 'c' }, OPENSSL_NPN_NO_OVERLAP, 3, { 'a', 'b', 'c' } }, { 4, { 3, 'a', 'b', 'c' }, 0, { 0 }, OPENSSL_NPN_NO_OVERLAP, 0, { 0 } }, { 4, { 3, 'a', 'b', 'c' }, -1, { 0 }, OPENSSL_NPN_NO_OVERLAP, 0, { 0 } }, { 3, { 3, 'a', 'b', 'c' }, 4, { 3, 'a', 'b', 'c' }, OPENSSL_NPN_NO_OVERLAP, 3, { 'a', 'b', 'c' } }, { 4, { 3, 'a', 'b', 'c' }, 3, { 3, 'a', 'b', 'c' }, OPENSSL_NPN_NO_OVERLAP, 0, { 0 } }
};

static int test_select_next_proto(int idx)
{
    struct next_proto_st *np = &next_proto_tests[idx];
    int ret = 0;
    unsigned char *out, *client, *server;
    unsigned char outlen;
    unsigned int clientlen, serverlen;

    if (np->clientlen == -1) {
        client = NULL;
        clientlen = 0;
    } else {
        client = np->client;
        clientlen = (unsigned int)np->clientlen;
    }
    if (np->serverlen == -1) {
        server = NULL;
        serverlen = 0;
    } else {
        server = np->server;
        serverlen = (unsigned int)np->serverlen;
    }

    if (!TEST_int_eq(SSL_select_next_proto(&out, &outlen, server, serverlen,
                         client, clientlen),
            np->expected_ret))
        goto err;

    if (np->selectedlen == 0) {
        if (!TEST_ptr_null(out) || !TEST_uchar_eq(outlen, 0))
            goto err;
    } else {
        if (!TEST_mem_eq(out, outlen, np->selected, np->selectedlen))
            goto err;
    }

    ret = 1;
err:
    return ret;
}

static const unsigned char fooprot[] = { 3, 'f', 'o', 'o' };
static const unsigned char barprot[] = { 3, 'b', 'a', 'r' };

#if !defined(OPENSSL_NO_TLS1_2) && !defined(OPENSSL_NO_NEXTPROTONEG)
static int npn_advert_cb(SSL *ssl, const unsigned char **out,
    unsigned int *outlen, void *arg)
{
    int *idx = (int *)arg;

    switch (*idx) {
    default:
    case 0:
        *out = fooprot;
        *outlen = sizeof(fooprot);
        return SSL_TLSEXT_ERR_OK;

    case 1:
        *out = NULL;
        *outlen = 0;
        return SSL_TLSEXT_ERR_OK;

    case 2:
        return SSL_TLSEXT_ERR_NOACK;
    }
}

static int npn_select_cb(SSL *s, unsigned char **out, unsigned char *outlen,
    const unsigned char *in, unsigned int inlen, void *arg)
{
    int *idx = (int *)arg;

    switch (*idx) {
    case 0:
    case 1:
        *out = (unsigned char *)(fooprot + 1);
        *outlen = *fooprot;
        return SSL_TLSEXT_ERR_OK;

    case 3:
        *out = (unsigned char *)(barprot + 1);
        *outlen = *barprot;
        return SSL_TLSEXT_ERR_OK;

    case 4:
        *outlen = 0;
        return SSL_TLSEXT_ERR_OK;

    default:
    case 2:
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
}

/*
 * Test the NPN callbacks
 * Test 0: advert = foo, select = foo
 * Test 1: advert = <empty>, select = foo
 * Test 2: no advert
 * Test 3: advert = foo, select = bar
 * Test 4: advert = foo, select = <empty> (should fail)
 */
static int test_npn(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, TLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_next_protos_advertised_cb(sctx, npn_advert_cb, &idx);
    SSL_CTX_set_next_proto_select_cb(cctx, npn_select_cb, &idx);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (idx == 4) {
        /* We don't allow empty selection of NPN, so this should fail */
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    } else {
        const unsigned char *prot;
        unsigned int protlen;

        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;

        SSL_get0_next_proto_negotiated(serverssl, &prot, &protlen);
        switch (idx) {
        case 0:
        case 1:
            if (!TEST_mem_eq(prot, protlen, fooprot + 1, *fooprot))
                goto end;
            break;
        case 2:
            if (!TEST_uint_eq(protlen, 0))
                goto end;
            break;
        case 3:
            if (!TEST_mem_eq(prot, protlen, barprot + 1, *barprot))
                goto end;
            break;
        default:
            TEST_error("Should not get here");
            goto end;
        }
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* !defined(OPENSSL_NO_TLS1_2) && !defined(OPENSSL_NO_NEXTPROTONEG) */

static int alpn_select_cb2(SSL *ssl, const unsigned char **out,
    unsigned char *outlen, const unsigned char *in,
    unsigned int inlen, void *arg)
{
    int *idx = (int *)arg;

    switch (*idx) {
    case 0:
        *out = (unsigned char *)(fooprot + 1);
        *outlen = *fooprot;
        return SSL_TLSEXT_ERR_OK;

    case 2:
        *out = (unsigned char *)(barprot + 1);
        *outlen = *barprot;
        return SSL_TLSEXT_ERR_OK;

    case 3:
        *outlen = 0;
        return SSL_TLSEXT_ERR_OK;

    default:
    case 1:
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return 0;
}

/*
 * Test the ALPN callbacks
 * Test 0: client = foo, select = foo
 * Test 1: client = <empty>, select = none
 * Test 2: client = foo, select = bar (should fail)
 * Test 3: client = foo, select = <empty> (should fail)
 */
static int test_alpn(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    const unsigned char *prots = fooprot;
    unsigned int protslen = sizeof(fooprot);

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), 0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb2, &idx);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (idx == 1) {
        prots = NULL;
        protslen = 0;
    }

    /* SSL_set_alpn_protos returns 0 for success! */
    if (!TEST_false(SSL_set_alpn_protos(clientssl, prots, protslen)))
        goto end;

    if (idx == 2 || idx == 3) {
        /* We don't allow empty selection of NPN, so this should fail */
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    } else {
        const unsigned char *prot;
        unsigned int protlen;

        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;

        SSL_get0_alpn_selected(clientssl, &prot, &protlen);
        switch (idx) {
        case 0:
            if (!TEST_mem_eq(prot, protlen, fooprot + 1, *fooprot))
                goto end;
            break;
        case 1:
            if (!TEST_uint_eq(protlen, 0))
                goto end;
            break;
        default:
            TEST_error("Should not get here");
            goto end;
        }
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#if !defined(OSSL_NO_USABLE_TLS1_3)
struct quic_tls_test_data {
    struct quic_tls_test_data *peer;
    uint32_t renc_level;
    uint32_t wenc_level;
    unsigned char rcd_data[4][2048];
    size_t rcd_data_len[4];
    unsigned char rsecret[3][48];
    size_t rsecret_len[3];
    unsigned char wsecret[3][48];
    size_t wsecret_len[3];
    unsigned char params[3];
    size_t params_len;
    int alert;
    int err;
    int forcefail;
    int sm_count;
};

static int clientquicdata = 0xff, serverquicdata = 0xfe;

static int check_app_data(SSL *s)
{
    int *data, *comparedata;

    /* Check app data works */
    data = (int *)SSL_get_app_data(s);
    comparedata = SSL_is_server(s) ? &serverquicdata : &clientquicdata;

    if (!TEST_true(comparedata == data))
        return 0;

    return 1;
}

static int crypto_send_cb(SSL *s, const unsigned char *buf, size_t buf_len,
    size_t *consumed, void *arg)
{
    struct quic_tls_test_data *data = (struct quic_tls_test_data *)arg;
    struct quic_tls_test_data *peer = data->peer;
    size_t max_len = sizeof(peer->rcd_data[data->wenc_level])
        - peer->rcd_data_len[data->wenc_level];

    if (!check_app_data(s)) {
        data->err = 1;
        return 0;
    }

    if (buf_len > max_len)
        buf_len = max_len;

    if (buf_len == 0) {
        *consumed = 0;
        return 1;
    }

    memcpy(peer->rcd_data[data->wenc_level]
            + peer->rcd_data_len[data->wenc_level],
        buf, buf_len);
    peer->rcd_data_len[data->wenc_level] += buf_len;

    *consumed = buf_len;
    return 1;
}
static int crypto_recv_rcd_cb(SSL *s, const unsigned char **buf,
    size_t *bytes_read, void *arg)
{
    struct quic_tls_test_data *data = (struct quic_tls_test_data *)arg;

    if (!check_app_data(s)) {
        data->err = 1;
        return 0;
    }

    *bytes_read = data->rcd_data_len[data->renc_level];
    *buf = data->rcd_data[data->renc_level];
    return 1;
}

static int crypto_release_rcd_cb(SSL *s, size_t bytes_read, void *arg)
{
    struct quic_tls_test_data *data = (struct quic_tls_test_data *)arg;

    if (!check_app_data(s)) {
        data->err = 1;
        return 0;
    }

    /* See if we need to force a failure in this callback */
    if (data->forcefail) {
        data->forcefail = 0;
        data->err = 1;
        return 0;
    }

    if (!TEST_size_t_eq(bytes_read, data->rcd_data_len[data->renc_level])
        || !TEST_size_t_gt(bytes_read, 0)) {
        data->err = 1;
        return 0;
    }
    data->rcd_data_len[data->renc_level] = 0;

    return 1;
}

struct secret_yield_entry {
    uint8_t recorded;
    int prot_level;
    int direction;
    int sm_generation;
    SSL *ssl;
};

static struct secret_yield_entry secret_history[16];
static int secret_history_idx = 0;
/*
 * Note, this enum needs to match the direction values passed
 * to yield_secret_cb
 */
typedef enum {
    LAST_DIR_READ = 0,
    LAST_DIR_WRITE = 1,
    LAST_DIR_UNSET = 2
} last_dir_history_state;

static int check_secret_history(SSL *s)
{
    int i;
    int ret = 0;
    last_dir_history_state last_state = LAST_DIR_UNSET;
    int last_prot_level = 0;
    int last_generation = 0;

    TEST_info("Checking history for %p\n", (void *)s);
    for (i = 0; secret_history[i].recorded == 1; i++) {
        if (secret_history[i].ssl != s)
            continue;
        TEST_info("Got %s(%d) secret for level %d, last level %d, last state %d, gen %d\n",
            secret_history[i].direction == 1 ? "Write" : "Read", secret_history[i].direction,
            secret_history[i].prot_level, last_prot_level, last_state,
            secret_history[i].sm_generation);

        if (last_state == LAST_DIR_UNSET) {
            last_prot_level = secret_history[i].prot_level;
            last_state = secret_history[i].direction;
            last_generation = secret_history[i].sm_generation;
            continue;
        }

        switch (secret_history[i].direction) {
        case 1:
            /*
             * write case
             * NOTE: There is an odd corner case here.  It may occur that
             * in a single iteration of the state machine, the read key is yielded
             * prior to the write key for the same level.  This is undesirable
             * for quic, but it is ok, as the general implementation of every 3rd
             * party quic stack while preferring write keys before read, allows
             * for read before write if both keys are yielded in the same call
             * to SSL_do_handshake, as the tls adaptation code for that quic stack
             * can then cache keys until both are available, so we allow read before
             * write here iff they occur in the same iteration of SSL_do_handshake
             * as represented by the recorded sm_generation value.
             */
            if (last_prot_level == secret_history[i].prot_level
                && last_state == LAST_DIR_READ) {
                if (last_generation == secret_history[i].sm_generation) {
                    TEST_info("Read before write key in same SSL state machine iteration is ok");
                } else {
                    TEST_error("Got read key before write key");
                    goto end;
                }
            }
            /* FALLTHROUGH */
        case 0:
            /*
             * Read case
             */
            break;
        default:
            TEST_error("Unknown direction");
            goto end;
        }
        last_prot_level = secret_history[i].prot_level;
        last_state = secret_history[i].direction;
        last_generation = secret_history[i].sm_generation;
    }

    ret = 1;
end:
    return ret;
}

static int yield_secret_cb(SSL *s, uint32_t prot_level, int direction,
    const unsigned char *secret, size_t secret_len,
    void *arg)
{
    struct quic_tls_test_data *data = (struct quic_tls_test_data *)arg;

    if (!check_app_data(s))
        goto err;

    if (prot_level < OSSL_RECORD_PROTECTION_LEVEL_EARLY
        || prot_level > OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        goto err;

    switch (direction) {
    case 0: /* read */
        if (!TEST_size_t_le(secret_len, sizeof(data->rsecret)))
            goto err;
        data->renc_level = prot_level;
        memcpy(data->rsecret[prot_level - 1], secret, secret_len);
        data->rsecret_len[prot_level - 1] = secret_len;
        break;

    case 1: /* write */
        if (!TEST_size_t_le(secret_len, sizeof(data->wsecret)))
            goto err;
        data->wenc_level = prot_level;
        memcpy(data->wsecret[prot_level - 1], secret, secret_len);
        data->wsecret_len[prot_level - 1] = secret_len;
        break;

    default:
        goto err;
    }

    secret_history[secret_history_idx].direction = direction;
    secret_history[secret_history_idx].prot_level = (int)prot_level;
    secret_history[secret_history_idx].recorded = 1;
    secret_history[secret_history_idx].ssl = s;
    secret_history[secret_history_idx].sm_generation = data->sm_count;
    secret_history_idx++;
    return 1;
err:
    data->err = 1;
    return 0;
}

static int yield_secret_cb_fail(SSL *s, uint32_t prot_level, int direction,
    const unsigned char *secret, size_t secret_len,
    void *arg)
{
    (void)s;
    (void)prot_level;
    (void)direction;
    (void)secret;
    (void)secret_len;
    (void)arg;
    /*
     * This callback is to test double free in quic tls
     */
    return 0;
}

static int got_transport_params_cb(SSL *s, const unsigned char *params,
    size_t params_len,
    void *arg)
{
    struct quic_tls_test_data *data = (struct quic_tls_test_data *)arg;

    if (!check_app_data(s)) {
        data->err = 1;
        return 0;
    }

    if (!TEST_size_t_le(params_len, sizeof(data->params))) {
        data->err = 1;
        return 0;
    }

    memcpy(data->params, params, params_len);
    data->params_len = params_len;

    return 1;
}

static int alert_cb(SSL *s, unsigned char alert_code, void *arg)
{
    struct quic_tls_test_data *data = (struct quic_tls_test_data *)arg;

    if (!check_app_data(s)) {
        data->err = 1;
        return 0;
    }

    data->alert = 1;
    return 1;
}

/* Extension id reserved for private use by IANA */
#define TEST_TLS_EXTENSION_ID 65282

static int add_ext_cb_called = 0;
static int parse_ext_cb_called = 0;

static int add_old_ext(SSL *s, unsigned int ext_type,
    const unsigned char **out, size_t *outlen,
    int *al, void *add_arg)
{
    static const unsigned char data = 0xff;

    add_ext_cb_called++;
    *out = &data;
    *outlen = 1;
    return 1;
}

static void free_old_ext(SSL *s, unsigned int ext_type,
    const unsigned char *out, void *add_arg)
{
    /* Do nothing */
}

static int parse_old_ext(SSL *s, unsigned int ext_type,
    const unsigned char *in, size_t inlen,
    int *al, void *parse_arg)
{
    parse_ext_cb_called++;
    if (inlen != 1 || *in != 0xff) {
        *al = SSL_AD_DECODE_ERROR;
        return 0;
    }
    return 1;
}

/*
 * Test the QUIC TLS API
 * Test 0: Normal run
 * Test 1: Force a failure
 * Test 3: Use a CCM based ciphersuite
 * Test 4: fail yield_secret_cb to see double free
 * Test 5: Normal run with SNI
 */
static int test_quic_tls(int idx)
{
    SSL_CTX *sctx = NULL, *sctx2 = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    OSSL_DISPATCH qtdis[] = {
        { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))crypto_send_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD,
            (void (*)(void))crypto_recv_rcd_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD,
            (void (*)(void))crypto_release_rcd_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET,
            (void (*)(void))yield_secret_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS,
            (void (*)(void))got_transport_params_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))alert_cb },
        { 0, NULL }
    };
    struct quic_tls_test_data sdata, cdata;
    const unsigned char cparams[] = {
        0xff, 0x01, 0x00
    };
    const unsigned char sparams[] = {
        0xfe, 0x01, 0x00
    };
    int i;

    if (idx == 4)
        qtdis[3].function = (void (*)(void))yield_secret_cb_fail;

    snicb = 0;
    memset(secret_history, 0, sizeof(secret_history));
    secret_history_idx = 0;
    memset(&sdata, 0, sizeof(sdata));
    memset(&cdata, 0, sizeof(cdata));
    sdata.peer = &cdata;
    cdata.peer = &sdata;
    if (idx == 1)
        sdata.forcefail = 1;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (idx == 5) {
        static int dummy = 1;

        if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(), NULL,
                TLS1_3_VERSION, 0,
                &sctx2, NULL, cert, privkey)))
            goto end;

        /*
         * We add an old style custom extension to ensure that it gets correctly
         * handled when we copy QUIC's connection specific custom extensions.
         */
        add_ext_cb_called = 0;
        parse_ext_cb_called = 0;
        if (!TEST_true(SSL_CTX_add_client_custom_ext(cctx,
                TEST_TLS_EXTENSION_ID,
                add_old_ext, free_old_ext, &dummy, parse_old_ext, &dummy)))
            goto end;
        if (!TEST_true(SSL_CTX_add_server_custom_ext(sctx,
                TEST_TLS_EXTENSION_ID,
                add_old_ext, free_old_ext, &dummy, parse_old_ext, &dummy)))
            goto end;
        if (!TEST_true(SSL_CTX_add_server_custom_ext(sctx2,
                TEST_TLS_EXTENSION_ID,
                add_old_ext, free_old_ext, &dummy, parse_old_ext, &dummy)))
            goto end;

        /* Set up SNI */
        if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(sctx, sni_cb))
            || !TEST_true(SSL_CTX_set_tlsext_servername_arg(sctx, sctx2)))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    /* Reset the BIOs we set in create_ssl_objects. We should not need them */
    SSL_set_bio(serverssl, NULL, NULL);
    SSL_set_bio(clientssl, NULL, NULL);

    if (idx == 2) {
        if (!TEST_true(SSL_set_ciphersuites(serverssl, "TLS_AES_128_CCM_SHA256"))
            || !TEST_true(SSL_set_ciphersuites(clientssl, "TLS_AES_128_CCM_SHA256")))
            goto end;
    }

    if (!TEST_true(SSL_set_app_data(clientssl, &clientquicdata))
        || !TEST_true(SSL_set_app_data(serverssl, &serverquicdata)))
        goto end;

    if (!TEST_true(SSL_set_quic_tls_cbs(clientssl, qtdis, &cdata))
        || !TEST_true(SSL_set_quic_tls_cbs(serverssl, qtdis, &sdata))
        || !TEST_true(SSL_set_quic_tls_transport_params(clientssl, cparams,
            sizeof(cparams)))
        || !TEST_true(SSL_set_quic_tls_transport_params(serverssl, sparams,
            sizeof(sparams))))
        goto end;

    if (idx != 1 && idx != 4) {
        if (!TEST_true(create_ssl_connection_ex(serverssl, clientssl, SSL_ERROR_NONE,
                &cdata.sm_count, &sdata.sm_count)))
            goto end;
    } else {
        /* We expect this connection to fail */
        if (!TEST_false(create_ssl_connection_ex(serverssl, clientssl, SSL_ERROR_NONE,
                &cdata.sm_count, &sdata.sm_count)))
            goto end;
        testresult = 1;
        sdata.err = 0;
        goto end;
    }

    /* We should have had the SNI callback called exactly once */
    if (idx == 5) {
        if (!TEST_int_eq(snicb, 1))
            goto end;
    }

    /* Check no problems during the handshake */
    if (!TEST_false(sdata.alert)
        || !TEST_false(cdata.alert)
        || !TEST_false(sdata.err)
        || !TEST_false(cdata.err))
        goto end;

    /* Check the secrets all match */
    for (i = OSSL_RECORD_PROTECTION_LEVEL_EARLY - 1;
        i < OSSL_RECORD_PROTECTION_LEVEL_APPLICATION;
        i++) {
        if (!TEST_mem_eq(sdata.wsecret[i], sdata.wsecret_len[i],
                cdata.rsecret[i], cdata.rsecret_len[i]))
            goto end;
    }

    /*
     * Check that our secret history yields write secrets before read secrets
     */
    if (!TEST_int_eq(check_secret_history(serverssl), 1))
        goto end;
    if (!TEST_int_eq(check_secret_history(clientssl), 1))
        goto end;

    /* Check the transport params */
    if (!TEST_mem_eq(sdata.params, sdata.params_len, cparams, sizeof(cparams))
        || !TEST_mem_eq(cdata.params, cdata.params_len, sparams,
            sizeof(sparams)))
        goto end;

    /* Check the encryption levels are what we expect them to be */
    if (!TEST_true(sdata.renc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        || !TEST_true(sdata.wenc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        || !TEST_true(cdata.renc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        || !TEST_true(cdata.wenc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION))
        goto end;

    /*
     * We only expect the add cb to have actually been called because we are
     * using the old style callbacks that only apply to TLSv1.2. Since we are
     * using TLSv1.3 here, the add will be called for the ClientHello but
     * nothing else.
     */
    if (idx == 5) {
        if (!TEST_int_eq(add_ext_cb_called, 1)
            || !TEST_int_eq(parse_ext_cb_called, 0))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx2);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    /* Check that we didn't suddenly hit an unexpected failure during cleanup */
    if (!TEST_false(sdata.err) || !TEST_false(cdata.err))
        testresult = 0;

    return testresult;
}

static void assert_no_end_of_early_data(int write_p, int version, int content_type,
    const void *buf, size_t msglen, SSL *ssl, void *arg)
{
    const unsigned char *msg = buf;

    if (content_type == SSL3_RT_HANDSHAKE && msg[0] == SSL3_MT_END_OF_EARLY_DATA)
        end_of_early_data = 1;
}

static int test_quic_tls_early_data(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    SSL_SESSION *sess = NULL;
    const OSSL_DISPATCH qtdis[] = {
        { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))crypto_send_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD,
            (void (*)(void))crypto_recv_rcd_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD,
            (void (*)(void))crypto_release_rcd_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET,
            (void (*)(void))yield_secret_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS,
            (void (*)(void))got_transport_params_cb },
        { OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))alert_cb },
        { 0, NULL }
    };
    struct quic_tls_test_data sdata, cdata;
    const unsigned char cparams[] = {
        0xff, 0x01, 0x00
    };
    const unsigned char sparams[] = {
        0xfe, 0x01, 0x00
    };
    int i;

    memset(secret_history, 0, sizeof(secret_history));
    secret_history_idx = 0;
    memset(&sdata, 0, sizeof(sdata));
    memset(&cdata, 0, sizeof(cdata));
    sdata.peer = &cdata;
    cdata.peer = &sdata;
    end_of_early_data = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_max_early_data(sctx, 0xffffffff);
    SSL_CTX_set_max_early_data(cctx, 0xffffffff);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    sess = SSL_get1_session(clientssl);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_session(clientssl, sess)))
        goto end;

    /* Reset the BIOs we set in create_ssl_objects. We should not need them */
    SSL_set_bio(serverssl, NULL, NULL);
    SSL_set_bio(clientssl, NULL, NULL);

    if (!TEST_true(SSL_set_app_data(clientssl, &clientquicdata))
        || !TEST_true(SSL_set_app_data(serverssl, &serverquicdata)))
        goto end;

    if (!TEST_true(SSL_set_quic_tls_cbs(clientssl, qtdis, &cdata))
        || !TEST_true(SSL_set_quic_tls_cbs(serverssl, qtdis, &sdata))
        || !TEST_true(SSL_set_quic_tls_transport_params(clientssl, cparams,
            sizeof(cparams)))
        || !TEST_true(SSL_set_quic_tls_transport_params(serverssl, sparams,
            sizeof(sparams))))
        goto end;

    /*
     * Reset our secret history so we get the record of the second connection
     */
    memset(secret_history, 0, sizeof(secret_history));
    secret_history_idx = 0;

    SSL_set_quic_tls_early_data_enabled(serverssl, 1);
    SSL_set_quic_tls_early_data_enabled(clientssl, 1);

    SSL_set_msg_callback(serverssl, assert_no_end_of_early_data);
    SSL_set_msg_callback(clientssl, assert_no_end_of_early_data);

    if (!TEST_int_eq(SSL_connect(clientssl), -1)
        || !TEST_int_eq(SSL_accept(serverssl), -1)
        || !TEST_int_eq(SSL_get_early_data_status(serverssl), SSL_EARLY_DATA_ACCEPTED)
        || !TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_error(serverssl, 0), SSL_ERROR_WANT_READ))
        goto end;

    /* Check the encryption levels are what we expect them to be */
    if (!TEST_true(sdata.renc_level == OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE)
        || !TEST_true(sdata.wenc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        || !TEST_true(cdata.renc_level == OSSL_RECORD_PROTECTION_LEVEL_NONE)
        || !TEST_true(cdata.wenc_level == OSSL_RECORD_PROTECTION_LEVEL_EARLY))
        goto end;

    sdata.sm_count = 0;
    cdata.sm_count = 0;
    if (!TEST_true(create_ssl_connection_ex(serverssl, clientssl, SSL_ERROR_NONE,
            &cdata.sm_count, &sdata.sm_count)))
        goto end;

    /* Check no problems during the handshake */
    if (!TEST_false(sdata.alert)
        || !TEST_false(cdata.alert)
        || !TEST_false(sdata.err)
        || !TEST_false(cdata.err))
        goto end;

    /* Check the secrets all match */
    for (i = OSSL_RECORD_PROTECTION_LEVEL_EARLY - 1;
        i < OSSL_RECORD_PROTECTION_LEVEL_APPLICATION;
        i++) {
        if (!TEST_mem_eq(sdata.wsecret[i], sdata.wsecret_len[i],
                cdata.rsecret[i], cdata.rsecret_len[i]))
            goto end;
    }

    if (!TEST_int_eq(check_secret_history(serverssl), 1))
        goto end;
    if (!TEST_int_eq(check_secret_history(clientssl), 1))
        goto end;

    /* Check the transport params */
    if (!TEST_mem_eq(sdata.params, sdata.params_len, cparams, sizeof(cparams))
        || !TEST_mem_eq(cdata.params, cdata.params_len, sparams,
            sizeof(sparams)))
        goto end;

    /* Check the encryption levels are what we expect them to be */
    if (!TEST_true(sdata.renc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        || !TEST_true(sdata.wenc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        || !TEST_true(cdata.renc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION)
        || !TEST_true(cdata.wenc_level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION))
        goto end;

    /* Check there is no EndOfEearlyData in handshake */
    if (!TEST_int_eq(end_of_early_data, 0))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(clientpsk);
    SSL_SESSION_free(serverpsk);
    clientpsk = serverpsk = NULL;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) */

static int test_no_renegotiation(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0, ret;
    int max_proto;
    const SSL_METHOD *sm, *cm;
    unsigned char buf[5];

    if (idx == 0) {
#ifndef OPENSSL_NO_TLS1_2
        max_proto = TLS1_2_VERSION;
        sm = TLS_server_method();
        cm = TLS_client_method();
#else
        return TEST_skip("TLSv1.2 is disabled in this build");
#endif
    } else {
#ifndef OPENSSL_NO_DTLS1_2
        max_proto = DTLS1_2_VERSION;
        sm = DTLS_server_method();
        cm = DTLS_client_method();
#else
        return TEST_skip("DTLSv1.2 is disabled in this build");
#endif
    }
    if (!TEST_true(create_ssl_ctx_pair(libctx, sm, cm, 0, max_proto,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_options(sctx, SSL_OP_NO_RENEGOTIATION);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_true(SSL_renegotiate(clientssl))
        || !TEST_int_le(ret = SSL_connect(clientssl), 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * We've not sent any application data, so we expect this to fail. It should
     * also read the renegotiation attempt, and send back a no_renegotiation
     * warning alert because we have renegotiation disabled.
     */
    if (!TEST_int_le(ret = SSL_read(serverssl, buf, sizeof(buf)), 0))
        goto end;
    if (!TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The client should now see the no_renegotiation warning and fail the
     * connection
     */
    if (!TEST_int_le(ret = SSL_connect(clientssl), 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_SSL)
        || !TEST_int_eq(ERR_GET_REASON(ERR_get_error()), SSL_R_NO_RENEGOTIATION))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#if defined(DO_SSL_TRACE_TEST)
/*
 * Tests that the SSL_trace() msg_callback works as expected with a PQ Groups.
 */
static int test_ssl_trace(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    BIO *bio = NULL;
    char *reffile = NULL;
    char *grouplist = "MLKEM512:MLKEM768:MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768"
                      ":MLKEM1024X448:SecP384r1MLKEM1024:secp521r1:secp384r1:secp256r1";

    if (!fips_provider_version_ge(libctx, 3, 5, 0))
        return TEST_skip("FIPS provider does not support MLKEM algorithms");

    /* FIPS providers prior to 4.2 have no MLKEM1024X448 TLS group. */
    if (is_fips && fips_provider_version_lt(libctx, 4, 2, 0))
        grouplist = "MLKEM512:MLKEM768:MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768"
                    ":SecP384r1MLKEM1024:secp521r1:secp384r1:secp256r1";

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(SSL_CTX_set1_groups_list(sctx, grouplist))
        || !TEST_true(SSL_CTX_set1_groups_list(cctx, grouplist))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx,
            "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx,
            "TLS_AES_128_GCM_SHA256"))
#ifdef SSL_OP_LEGACY_EC_POINT_FORMATS
        || !TEST_true(SSL_CTX_set_options(cctx, SSL_OP_LEGACY_EC_POINT_FORMATS))
        || !TEST_true(SSL_CTX_set_options(sctx, SSL_OP_LEGACY_EC_POINT_FORMATS))
#endif
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto err;

    SSL_set_msg_callback(clientssl, SSL_trace);
    SSL_set_msg_callback_arg(clientssl, bio);

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto err;

    /* Skip the comparison of the trace when the fips provider is used. */
    if (is_fips) {
        /* Check whether there was something written. */
        if (!TEST_int_gt(BIO_pending(bio), 0))
            goto err;
    } else {

#ifdef OPENSSL_NO_ZLIB
        reffile = test_mk_file_path(datadir, "ssltraceref.txt");
#else
        reffile = test_mk_file_path(datadir, "ssltraceref-zlib.txt");
#endif
        if (!TEST_true(compare_with_reference_file(bio, reffile)))
            goto err;
    }

    testresult = 1;
err:
    BIO_free(bio);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OPENSSL_free(reffile);

    return testresult;
}
#endif

#if !defined(OSSL_NO_USABLE_TLS1_3)
/*
 * RFC 8701 GREASE test helpers.
 * We capture the raw ClientHello via msg_callback and then parse it with
 * PACKET functions to confirm that GREASE values (matching 0x?A?A) are
 * present in the expected fields.
 */
#define MAX_GREASE_CLIENT_HELLOS 2

typedef struct grease_capture_st {
    unsigned char *buf[MAX_GREASE_CLIENT_HELLOS];
    size_t len[MAX_GREASE_CLIENT_HELLOS];
    size_t count;
} GREASE_CAPTURE;

static void grease_capture_reset(GREASE_CAPTURE *capture)
{
    size_t i;

    for (i = 0; i < OSSL_NELEM(capture->buf); i++)
        OPENSSL_free(capture->buf[i]);
    memset(capture, 0, sizeof(*capture));
}

static int is_grease(unsigned int v)
{
    return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}

static void grease_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    GREASE_CAPTURE *capture = arg;
    const unsigned char *p = buf;

    /*
     * We want the outgoing (write_p == 1) handshake (content_type == 22)
     * ClientHello (msg_type == 1).  The buf starts at the handshake header:
     *   byte 0: msg_type, bytes 1-3: length
     */
    if (write_p != 1 || content_type != SSL3_RT_HANDSHAKE
        || len < SSL3_HM_HEADER_LENGTH
        || p[0] != SSL3_MT_CLIENT_HELLO)
        return;

    if (capture == NULL || capture->count >= OSSL_NELEM(capture->buf))
        return;

    capture->buf[capture->count] = OPENSSL_memdup(buf, len);
    if (capture->buf[capture->count] == NULL)
        return;
    capture->len[capture->count] = len;
    capture->count++;
}

/*
 * Parse a captured ClientHello (starting from handshake header) and check
 * that it contains GREASE values in cipher suites, extensions, supported
 * groups, key shares, and signature algorithms.
 * Returns 1 on success, 0 on failure.
 */
static int check_grease_in_client_hello(const unsigned char *buf, size_t len,
    int expect_grease_keyshare)
{
    PACKET pkt, ciphers, session, compression, exts, ext_data;
    PACKET inner;
    unsigned int ext_type = 0, val = 0;
    size_t keyshare_count = 0;
    int found_grease_cipher = 0;
    int found_grease_ext = 0;
    int found_grease_group = 0;
    int found_grease_kshare = 0;
    int found_grease_sigalg = 0;
    int found_grease_version = 0;

    memset(&pkt, 0, sizeof(pkt));
    memset(&ciphers, 0, sizeof(ciphers));
    memset(&session, 0, sizeof(session));
    memset(&compression, 0, sizeof(compression));
    memset(&exts, 0, sizeof(exts));
    memset(&ext_data, 0, sizeof(ext_data));
    memset(&inner, 0, sizeof(inner));

    if (!TEST_ptr(buf)
        || !TEST_true(PACKET_buf_init(&pkt, buf, len))
        /* Skip handshake message header */
        || !TEST_true(PACKET_forward(&pkt, SSL3_HM_HEADER_LENGTH))
        /* Skip client_version + random */
        || !TEST_true(PACKET_forward(&pkt,
            CLIENT_VERSION_LEN + SSL3_RANDOM_SIZE))
        /* Skip session_id */
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &session))
        /* Get cipher suites */
        || !TEST_true(PACKET_get_length_prefixed_2(&pkt, &ciphers))
        /* Skip compression */
        || !TEST_true(PACKET_get_length_prefixed_1(&pkt, &compression))
        /* Get extensions */
        || !TEST_true(PACKET_as_length_prefixed_2(&pkt, &exts)))
        return 0;

    /* Scan cipher suites for GREASE */
    while (PACKET_remaining(&ciphers) > 0) {
        if (!TEST_true(PACKET_get_net_2(&ciphers, &val)))
            return 0;
        if (is_grease(val))
            found_grease_cipher = 1;
    }

    /* Scan extensions */
    while (PACKET_remaining(&exts) > 0) {
        if (!TEST_true(PACKET_get_net_2(&exts, &ext_type))
            || !TEST_true(PACKET_get_length_prefixed_2(&exts,
                &ext_data)))
            return 0;

        if (is_grease(ext_type))
            found_grease_ext++;

        /* Check for GREASE inside supported_versions */
        if (ext_type == TLSEXT_TYPE_supported_versions) {
            if (!TEST_true(PACKET_get_length_prefixed_1(&ext_data,
                    &inner)))
                return 0;
            while (PACKET_remaining(&inner) > 0) {
                if (!TEST_true(PACKET_get_net_2(&inner, &val)))
                    return 0;
                if (is_grease(val))
                    found_grease_version = 1;
            }
        }

        /* Check for GREASE inside supported_groups */
        if (ext_type == TLSEXT_TYPE_supported_groups) {
            if (!TEST_true(PACKET_get_length_prefixed_2(&ext_data,
                    &inner)))
                return 0;
            while (PACKET_remaining(&inner) > 0) {
                if (!TEST_true(PACKET_get_net_2(&inner, &val)))
                    return 0;
                if (is_grease(val))
                    found_grease_group = 1;
            }
        }

        /* Check for GREASE inside key_share */
        if (ext_type == TLSEXT_TYPE_key_share) {
            PACKET ks_entry;

            memset(&ks_entry, 0, sizeof(ks_entry));
            if (!TEST_true(PACKET_get_length_prefixed_2(&ext_data,
                    &inner)))
                return 0;
            while (PACKET_remaining(&inner) > 0) {
                if (!TEST_true(PACKET_get_net_2(&inner, &val))
                    || !TEST_true(PACKET_get_length_prefixed_2(
                        &inner, &ks_entry)))
                    return 0;
                keyshare_count++;
                if (is_grease(val))
                    found_grease_kshare = 1;
            }
        }

        /* Check for GREASE inside signature_algorithms */
        if (ext_type == TLSEXT_TYPE_signature_algorithms) {
            if (!TEST_true(PACKET_get_length_prefixed_2(&ext_data,
                    &inner)))
                return 0;
            while (PACKET_remaining(&inner) > 0) {
                if (!TEST_true(PACKET_get_net_2(&inner, &val)))
                    return 0;
                if (is_grease(val))
                    found_grease_sigalg = 1;
            }
        }
    }

    if (!TEST_true(found_grease_cipher))
        return 0;
    if (!TEST_int_eq(found_grease_ext, 2))
        return 0;
    if (!TEST_true(found_grease_version))
        return 0;
    if (!TEST_true(found_grease_group))
        return 0;
    if (!TEST_int_eq(found_grease_kshare, expect_grease_keyshare))
        return 0;
    if (!TEST_true(found_grease_sigalg))
        return 0;
    if (!expect_grease_keyshare && !TEST_size_t_eq(keyshare_count, 1))
        return 0;

    return 1;
}

static int test_grease(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    GREASE_CAPTURE capture = { 0 };
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_options(cctx, SSL_OP_GREASE);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    /* Force the server to request a new key share. */
#if defined(OPENSSL_NO_EC)
    if (!TEST_true(SSL_set1_groups_list(serverssl, "ffdhe3072")))
        goto end;
#else
    if (!TEST_true(SSL_set1_groups_list(serverssl, "P-384")))
        goto end;
#endif

    SSL_set_msg_callback(clientssl, grease_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &capture);

    /* A full handshake should succeed - server must tolerate GREASE. */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (!TEST_size_t_eq(capture.count, 2)
        || !TEST_true(check_grease_in_client_hello(capture.buf[0],
            capture.len[0], 1))
        || !TEST_true(check_grease_in_client_hello(capture.buf[1],
            capture.len[1], 0)))
        goto end;

    shutdown_ssl_connection(serverssl, clientssl);
    serverssl = clientssl = NULL;
    grease_capture_reset(&capture);

    /* A cookie-only retry must retain the original GREASE key share. */
    SSL_CTX_clear_options(cctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    SSL_CTX_set_stateless_cookie_generate_cb(sctx,
        generate_stateless_cookie_callback);
    SSL_CTX_set_stateless_cookie_verify_cb(sctx,
        verify_stateless_cookie_callback);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;

    SSL_set_msg_callback(clientssl, grease_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &capture);
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        || !TEST_int_eq(SSL_stateless(serverssl), 0)
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_WANT_READ))
        || !TEST_int_eq(SSL_stateless(serverssl), 1)
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_size_t_eq(capture.count, 2)
        || !TEST_true(check_grease_in_client_hello(capture.buf[0],
            capture.len[0], 1))
        || !TEST_true(check_grease_in_client_hello(capture.buf[1],
            capture.len[1], 1)))
        goto end;

    testresult = 1;

end:
    grease_capture_reset(&capture);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) */

static int test_ssl_conf_flags(void)
{
    SSL_CONF_CTX *cctx = NULL;
    int ret = 0;

    if (!TEST_ptr(cctx = SSL_CONF_CTX_new()))
        goto err;

    /* Initial flags should be 0 */
    if (!TEST_uint_eq(SSL_CONF_CTX_set_flags(cctx, 0), 0))
        goto err;

    /* Setting CMDLINE should succeed */
    if (!TEST_uint_eq(SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_CMDLINE),
            SSL_CONF_FLAG_CMDLINE))
        goto err;

    /*
     * Setting FILE when CMDLINE is set should fail to set the flag but return
     * success (return the original flags value).
     * If we also try to set a non-conflicting flag at the same time it should
     * succeed.
     */
    if (!TEST_uint_eq(SSL_CONF_CTX_set_flags(cctx,
                          SSL_CONF_FLAG_FILE
                              | SSL_CONF_FLAG_SHOW_ERRORS),
            SSL_CONF_FLAG_CMDLINE | SSL_CONF_FLAG_SHOW_ERRORS))
        goto err;

    SSL_CONF_CTX_free(cctx);
    cctx = NULL;

    /* Retry in reverse */
    if (!TEST_ptr(cctx = SSL_CONF_CTX_new()))
        goto err;

    /* Setting FILE should succeed */
    if (!TEST_uint_eq(SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE),
            SSL_CONF_FLAG_FILE))
        goto err;

    /*
     * Setting CMDLINE when FILE is set should fail to set the flag but return
     * success (return the original flags value)
     * If we also try to set a non-conflicting flag at the same time it should
     * succeed.
     */
    if (!TEST_uint_eq(SSL_CONF_CTX_set_flags(cctx,
                          SSL_CONF_FLAG_CMDLINE
                              | SSL_CONF_FLAG_SHOW_ERRORS),
            SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SHOW_ERRORS))
        goto err;

    ret = 1;

err:
    SSL_CONF_CTX_free(cctx);
    return ret;
}

static int test_ssl_conf_sigalgs_without_ctx(void)
{
    SSL_CONF_CTX *cctx = NULL;
    int ret = 0;

    if (!TEST_ptr(cctx = SSL_CONF_CTX_new()))
        goto err;
    if (!TEST_uint_eq(SSL_CONF_CTX_set_flags(cctx,
                          SSL_CONF_FLAG_CMDLINE | SSL_CONF_FLAG_CLIENT),
            SSL_CONF_FLAG_CMDLINE | SSL_CONF_FLAG_CLIENT))
        goto err;
    if (!TEST_int_eq(SSL_CONF_cmd(cctx, "-sigalgs", "RSA+SHA256"), 2)
        || !TEST_int_eq(SSL_CONF_cmd(cctx, "-client_sigalgs",
                            "rsa_pss_rsae_sha256"),
            2))
        goto err;

    ret = 1;

err:
    SSL_CONF_CTX_free(cctx);
    return ret;
}

/*
 * Test that SSL_CTX_set1_groups() when called with a list where the first
 * entry is unsupported, will send a key_share that uses the next usable entry.
 */
static int test_ssl_set_groups_unsupported_keyshare(int idx)
{
#if !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_DH)
    int testresult = 0;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int client_groups[] = {
        NID_brainpoolP256r1tls13,
        NID_sect163k1,
        NID_secp384r1,
        NID_ffdhe2048,
    };

    switch (idx) {
    case 1:
        client_groups[0] = NID_id_tc26_gost_3410_2012_512_paramSetC;
        if (sizeof(unsigned long) == 4) {
            return TEST_skip("SSL_CTX_set1_groups() is broken on 32-bit systems with TLS"
                             " group IDs > 0x20, see https://github.com/openssl/openssl/issues/29196");
        }
        break;
    }

    if (!TEST_true(create_ssl_ctx_pair(libctx,
            TLS_server_method(),
            TLS_client_method(),
            0, 0,
            &sctx,
            &cctx,
            cert,
            privkey)))
        goto end;

    if (!TEST_true(SSL_CTX_set1_groups(cctx,
            client_groups,
            OSSL_NELEM(client_groups))))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl, NULL,
            NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
#else /* !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_DH) */
    return TEST_skip("No EC and DH support.");
#endif /* !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_DH) */
}

/*
 * Test that if we attempt to send HTTP to a TLS server that we get the expected
 * failure reason code.
 */
static int test_http_verbs(int idx)
{
    SSL_CTX *sctx = NULL;
    SSL *serverssl = NULL;
    int testresult = 0;
    const char *verbs[] = { "GET", "POST", "HEAD" };
    const char *http_trailer = " / HTTP/1.0\r\n\r\n";
    BIO *b = BIO_new(BIO_s_mem());

    if (!TEST_true((unsigned int)idx < OSSL_NELEM(verbs)))
        goto end;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            NULL, 0, 0, &sctx, NULL, cert, privkey)))
        goto end;

    serverssl = SSL_new(sctx);
    if (!TEST_ptr(serverssl))
        goto end;

    if (!TEST_int_gt(BIO_write(b, verbs[idx], (int)strlen(verbs[idx])), 0))
        goto end;
    if (!TEST_int_gt(BIO_write(b, http_trailer, (int)strlen(http_trailer)), 0))
        goto end;
    SSL_set_bio(serverssl, b, b);
    b = NULL;

    ERR_clear_error();
    if (!TEST_int_le(SSL_accept(serverssl), 0))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_get_error()), SSL_R_HTTP_REQUEST))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_CTX_free(sctx);
    BIO_free(b);

    return testresult;
}

OPT_TEST_DECLARE_USAGE("certfile privkeyfile srpvfile tmpfile provider config dhfile\n")

int setup_tests(void)
{
    char *modulename;
    char *configfile;

    libctx = OSSL_LIB_CTX_new();
    if (!TEST_ptr(libctx))
        return 0;

    defctxnull = OSSL_PROVIDER_load(NULL, "null");

    /*
     * Verify that the default and fips providers in the default libctx are not
     * available
     */
    if (!TEST_false(OSSL_PROVIDER_available(NULL, "default"))
        || !TEST_false(OSSL_PROVIDER_available(NULL, "fips")))
        return 0;

    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(certsdir = test_get_argument(0))
        || !TEST_ptr(srpvfile = test_get_argument(1))
        || !TEST_ptr(tmpfilename = test_get_argument(2))
        || !TEST_ptr(modulename = test_get_argument(3))
        || !TEST_ptr(configfile = test_get_argument(4))
        || !TEST_ptr(dhfile = test_get_argument(5)))
        return 0;

    datadir = test_get_argument(6);

    if (!TEST_true(OSSL_LIB_CTX_load_config(libctx, configfile)))
        return 0;

    /* Check we have the expected provider available */
    if (!TEST_true(OSSL_PROVIDER_available(libctx, modulename)))
        return 0;

    /* Check the default provider is not available */
    if (strcmp(modulename, "default") != 0
        && !TEST_false(OSSL_PROVIDER_available(libctx, "default")))
        return 0;

    if (strcmp(modulename, "fips") == 0) {
        OSSL_PROVIDER *prov = NULL;
        OSSL_PARAM params[2];

        is_fips = 1;

        prov = OSSL_PROVIDER_load(libctx, "fips");
        if (prov != NULL) {
            /* Query the fips provider to check if the check ems option is enabled */
            params[0] = OSSL_PARAM_construct_int(OSSL_PROV_PARAM_TLS1_PRF_EMS_CHECK,
                &fips_ems_check);
            params[1] = OSSL_PARAM_construct_end();
            OSSL_PROVIDER_get_params(prov, params);
            OSSL_PROVIDER_unload(prov);
        }
    }

    /*
     * We add, but don't load the test "tls-provider". We'll load it when we
     * need it.
     */
    if (!TEST_true(OSSL_PROVIDER_add_builtin(libctx, "tls-provider",
            tls_provider_init)))
        return 0;

    if (getenv("OPENSSL_TEST_GETCOUNTS") != NULL) {
#ifdef OPENSSL_NO_CRYPTO_MDEBUG
        TEST_error("not supported in this build");
        return 0;
#else
        int i, mcount, rcount, fcount;

        for (i = 0; i < 4; i++)
            test_export_key_mat(i);
        CRYPTO_get_alloc_counts(&mcount, &rcount, &fcount);
        test_printf_stdout("malloc %d realloc %d free %d\n",
            mcount, rcount, fcount);
        return 1;
#endif
    }

    cert = test_mk_file_path(certsdir, "servercert.pem");
    if (cert == NULL)
        goto err;

    privkey = test_mk_file_path(certsdir, "serverkey.pem");
    if (privkey == NULL)
        goto err;

    cert2 = test_mk_file_path(certsdir, "server-ecdsa-cert.pem");
    if (cert2 == NULL)
        goto err;

    privkey2 = test_mk_file_path(certsdir, "server-ecdsa-key.pem");
    if (privkey2 == NULL)
        goto err;

    cert1024 = test_mk_file_path(certsdir, "ee-cert-1024.pem");
    if (cert1024 == NULL)
        goto err;

    privkey1024 = test_mk_file_path(certsdir, "ee-key-1024.pem");
    if (privkey1024 == NULL)
        goto err;

    cert3072 = test_mk_file_path(certsdir, "ee-cert-3072.pem");
    if (cert3072 == NULL)
        goto err;

    privkey3072 = test_mk_file_path(certsdir, "ee-key-3072.pem");
    if (privkey3072 == NULL)
        goto err;

    cert4096 = test_mk_file_path(certsdir, "ee-cert-4096.pem");
    if (cert4096 == NULL)
        goto err;

    privkey4096 = test_mk_file_path(certsdir, "ee-key-4096.pem");
    if (privkey4096 == NULL)
        goto err;

    cert8192 = test_mk_file_path(certsdir, "ee-cert-8192.pem");
    if (cert8192 == NULL)
        goto err;

    privkey8192 = test_mk_file_path(certsdir, "ee-key-8192.pem");
    if (privkey8192 == NULL)
        goto err;

    if (fips_ems_check) {
#ifndef OPENSSL_NO_TLS1_2
        ADD_TEST(test_no_ems);
#endif
        return 1;
    }
#if !defined(OPENSSL_NO_KTLS) && !defined(OPENSSL_NO_SOCK)
#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_ALL_TESTS(test_ktls, NUM_KTLS_TEST_CIPHERS * 4);
    ADD_ALL_TESTS(test_ktls_sendfile, NUM_KTLS_TEST_CIPHERS * 2);
#endif
#ifndef OSSL_NO_USABLE_TLS1_3
    ADD_TEST(test_ktls_moving_write_buffer);
#endif
#endif
#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_TEST(test_group_before_handshake);
#endif
    ADD_TEST(test_large_message_tls);
    ADD_TEST(test_large_message_tls_read_ahead);
#ifndef OPENSSL_NO_DTLS
    ADD_TEST(test_large_message_dtls);
#endif
    ADD_ALL_TESTS(test_large_app_data, 28);
    ADD_ALL_TESTS(test_cleanse_plaintext, 2);
#if !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_TEST(test_dtls13_release_buffers_cleanse);
#endif
#ifndef OPENSSL_NO_OCSP
    ADD_TEST(test_tlsext_status_type);
#ifndef OSSL_NO_USABLE_TLS1_3
    ADD_TEST(test_tlsext_status_type_multi);
#endif
#endif
#if !defined(OPENSSL_NO_OCSP) && !defined(OPENSSL_NO_CT)
    ADD_ALL_TESTS(test_peer_scts_with_stapled_ocsp, 4);
#endif
    ADD_TEST(test_session_with_only_int_cache);
    ADD_TEST(test_session_with_only_ext_cache);
    ADD_TEST(test_session_with_both_cache);
    ADD_TEST(test_remove_session_cb_not_under_lock);
    ADD_TEST(test_session_wo_ca_names);
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_stateful_tickets, 6);
    ADD_ALL_TESTS(test_stateless_tickets, 6);
    ADD_ALL_TESTS(test_psk_tickets, 2);
    ADD_ALL_TESTS(test_extra_tickets, 12);
    ADD_ALL_TESTS(test_psk_binder_growth, 2);
#endif
    ADD_ALL_TESTS(test_ssl_set_bio, TOTAL_SSL_SET_BIO_TESTS);
    ADD_TEST(test_ssl_bio_pop_next_bio);
    ADD_TEST(test_ssl_bio_pop_ssl_bio);
    ADD_TEST(test_ssl_bio_change_rbio);
    ADD_TEST(test_ssl_bio_change_wbio);
    ADD_TEST(test_ssl_set_wbio_chain_no_leak);
#if !defined(OPENSSL_NO_TLS1_2) || defined(OSSL_NO_USABLE_TLS1_3)
    ADD_ALL_TESTS(test_set_sigalgs, OSSL_NELEM(testsigalgs) * 2);
    ADD_TEST(test_keylog);
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_keylog_no_master_key, 2);
#endif
    ADD_TEST(test_client_cert_verify_cb);
    ADD_TEST(test_server_cert_verify_cb);
    ADD_TEST(test_server_rpk_verify_cb);
#ifndef OPENSSL_NO_TLS1_2
    ADD_ALL_TESTS(test_malformed_client_cert_tail, 2);
#endif
    ADD_TEST(test_ssl_build_cert_chain);
    ADD_TEST(test_ssl_ctx_build_cert_chain);
#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_ALL_TESTS(test_empty_client_certificate, OSSL_NELEM(empty_client_cert_tests));
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_pha_pending_identity, 7);
    ADD_ALL_TESTS(test_pha_empty_client_certificate, 8);
    ADD_ALL_TESTS(test_pha_psk, 4);
#endif
#ifndef OPENSSL_NO_TLS1_2
    ADD_TEST(test_client_hello_cb);
    ADD_TEST(test_no_ems);
    ADD_TEST(test_ccs_change_cipher);
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_early_data_read_write, 12);
    ADD_ALL_TESTS(test_early_data_ticket_age, 16);
    /*
     * We don't do replay tests for external PSK. Replay protection isn't used
     * in that scenario.
     */
    ADD_ALL_TESTS(test_early_data_replay, 4);
    ADD_ALL_TESTS(test_early_data_skip, 2 * OSSL_NELEM(ciphersuites) * 3);
    ADD_ALL_TESTS(test_early_data_skip_hrr, 2 * OSSL_NELEM(ciphersuites) * 3);
    ADD_ALL_TESTS(test_early_data_skip_hrr_fail, 2 * OSSL_NELEM(ciphersuites) * 3);
    ADD_ALL_TESTS(test_early_data_skip_abort, 2 * OSSL_NELEM(ciphersuites) * 3);
    ADD_ALL_TESTS(test_early_data_not_sent, 6);
    ADD_ALL_TESTS(test_early_data_psk, 16);
    ADD_ALL_TESTS(test_early_data_psk_with_all_ciphers, 14);
    ADD_ALL_TESTS(test_early_data_not_expected, 6);
#if !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_TEST(test_early_data_psk_cipher_mismatch);
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    ADD_TEST(test_early_data_psk_cipher_off_wire);
#endif
#ifndef OPENSSL_NO_EC
    ADD_TEST(test_hrr_psk_no_ch2_add);
#endif
#endif
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3) */
#if !defined(OSSL_NO_USABLE_TLS1_3) && !defined(OPENSSL_NO_TLS1_2)
    ADD_ALL_TESTS(test_early_data_tls1_2, 3);
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_set_ciphersuite, 20);
    ADD_ALL_TESTS(test_ciphersuite_change, 2);
    ADD_ALL_TESTS(test_tls13_ciphersuite, 8);
#ifdef OPENSSL_NO_PSK
    ADD_ALL_TESTS(test_tls13_psk, 1);
#else
    ADD_ALL_TESTS(test_tls13_psk, 8);
#endif /* OPENSSL_NO_PSK */
    ADD_ALL_TESTS(test_tls13_no_dhe_kex, 16);
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3) */
#if !defined(OSSL_NO_USABLE_TLS1_3)
#ifdef OPENSSL_NO_PSK
    ADD_ALL_TESTS(test_tls13_psk_client_sid_ctx, 1);
#else
    ADD_ALL_TESTS(test_tls13_psk_client_sid_ctx, 2);
#endif /* OPENSSL_NO_PSK */
    ADD_TEST(test_tls13_psk_verify_peer_no_sid_ctx);
    ADD_ALL_TESTS(test_tls_psk_cb_server_random, 4);
#ifndef OPENSSL_NO_DTLS
    ADD_ALL_TESTS(test_dtls_psk_cb_server_random, 4);
#endif
    ADD_TEST(test_tls13_psk_verify_peer_no_ticket);
    ADD_ALL_TESTS(test_cert_with_extern_psk, 17);
    ADD_TEST(test_cert_with_extern_psk_resume);
    ADD_TEST(test_cert_with_extern_psk_fallback_resume);
    ADD_TEST(test_cert_with_extern_psk_hrr_resume);
    ADD_TEST(test_cert_with_extern_psk_kex_group);
    ADD_TEST(test_cert_with_extern_psk_session_state);
    ADD_TEST(test_cert_with_extern_psk_early_data);
    ADD_ALL_TESTS(test_cert_with_extern_psk_full_hs_paths, 5);
    ADD_TEST(test_cert_with_extern_psk_no_cert);
    ADD_ALL_TESTS(test_cert_with_extern_psk_cert_type, 2);
#endif /* !defined(OSSL_NO_USABLE_TLS1_3) */
#if !defined(OSSL_NO_USABLE_TLS1_3)
#ifndef OPENSSL_NO_TLS1_2
    /* Test with both TLSv1.3 and 1.2 versions */
    ADD_ALL_TESTS(test_key_exchange, 27);
#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_DH)
    ADD_ALL_TESTS(test_negotiated_group,
        4 * (OSSL_NELEM(ecdhe_kexch_groups) + OSSL_NELEM(ffdhe_kexch_groups)));
#endif
#else
    /* Test with only TLSv1.3 versions */
    ADD_ALL_TESTS(test_key_exchange, 24);
#endif
#ifndef OPENSSL_NO_EC
    ADD_ALL_TESTS(test_suiteb_tls13_groups, 24);
#endif
    ADD_ALL_TESTS(test_custom_exts, 6);
    ADD_TEST(test_cert_with_extern_psk_custom_ext);
    ADD_TEST(test_pha_key_update);
    ADD_TEST(test_pha_local_in_write);
#else
    ADD_ALL_TESTS(test_custom_exts, 3);
#endif
#ifndef OSSL_NO_USABLE_TLS1_3
    ADD_TEST(test_stateless);
    ADD_TEST(test_stateless_cookie_ctx_switch);
    ADD_TEST(test_stateless_psk);
    ADD_TEST(test_cert_with_extern_psk_stateless);
    ADD_ALL_TESTS(test_cert_with_extern_psk_dtls_cookie, 5);
    ADD_ALL_TESTS(test_anti_replay_ticket_kept, 2 * AR_MODES);
    ADD_ALL_TESTS(test_anti_replay_single_use, 4 * (AR_MODES - 1));
    ADD_ALL_TESTS(test_anti_replay_session_released, 2 * AR_MODES);
#endif
    ADD_ALL_TESTS(test_export_key_mat, 6);
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_export_key_mat_early, 6);
    ADD_ALL_TESTS(test_key_update, 2);
    ADD_ALL_TESTS(test_key_update_peer_in_write, 4);
    ADD_ALL_TESTS(test_key_update_peer_in_read, 4);
    ADD_ALL_TESTS(test_key_update_local_in_write, 4);
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_ALL_TESTS(test_key_update_local_in_read, 2);
#endif
    ADD_ALL_TESTS(test_ssl_clear, 8);
    ADD_ALL_TESTS(test_max_fragment_len_ext, OSSL_NELEM(max_fragment_len_test));
#if !defined(OPENSSL_NO_SRP) && !defined(OPENSSL_NO_TLS1_2)
    ADD_ALL_TESTS(test_srp, 6);
#endif
#if !defined(OPENSSL_NO_COMP_ALG)
    /* Add compression case */
    ADD_ALL_TESTS(test_info_callback, 8);
#else
    ADD_ALL_TESTS(test_info_callback, 6);
#endif
    ADD_ALL_TESTS(test_ssl_pending, 2);
    ADD_ALL_TESTS(test_ssl_get_shared_ciphers, OSSL_NELEM(shared_ciphers_data));
    ADD_ALL_TESTS(test_ticket_callbacks, 24);
    ADD_ALL_TESTS(test_tls_clienthello_cb_server_random, 2);
#ifndef OPENSSL_NO_DTLS
    ADD_ALL_TESTS(test_dtls_clienthello_cb_server_random, 2);
#endif
    ADD_TEST(test_ticket_abort_session_leak);
    ADD_ALL_TESTS(test_shutdown, 7);
    ADD_TEST(test_async_shutdown);
    ADD_ALL_TESTS(test_send_fatal_alert, 8);
    ADD_ALL_TESTS(test_send_fatal_alert_pending_write, 2);
    ADD_ALL_TESTS(test_send_fatal_alert_internal_blocked, 2);
    ADD_ALL_TESTS(test_send_fatal_alert_errors, 3);
    ADD_ALL_TESTS(test_send_fatal_alert_in_handshake, 8);
#ifndef OPENSSL_NO_DTLS
    ADD_ALL_TESTS(test_send_fatal_alert_dtls_timer, 2);
#endif
    ADD_ALL_TESTS(test_ssl_bio_eof, 2);
    ADD_ALL_TESTS(test_incorrect_shutdown, 2);
    ADD_ALL_TESTS(test_cert_cb, 6);
#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_ALL_TESTS(test_check_chain_pss, 2);
#endif /* !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3) */
    ADD_ALL_TESTS(test_client_cert_cb, 2);
    ADD_ALL_TESTS(test_ca_names, 3);
#ifndef OPENSSL_NO_TLS1_2
    ADD_ALL_TESTS(test_multiblock_write, OSSL_NELEM(multiblock_cipherlist_data));
#endif
    ADD_ALL_TESTS(test_servername, 10);
    ADD_TEST(test_unknown_sigalgs_groups);
#if (!defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_DH)) || !defined(OPENSSL_NO_ML_KEM)
    ADD_TEST(test_configuration_of_groups);
#endif
#if !defined(OPENSSL_NO_TLS1_3) \
    && !defined(OPENSSL_NO_INTEGRITY_ONLY_CIPHERS)
    ADD_ALL_TESTS(test_null_cipher_availability, 2);
#endif
#if !defined(OPENSSL_NO_EC)                                            \
    && (!defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2) \
        || !defined(OSSL_NO_USABLE_DTLS1_3) || !defined(OPENSSL_NO_DTLS1_2))
    ADD_ALL_TESTS(test_sigalgs_available, 12);
#endif
#if !defined(OPENSSL_NO_TLS1_3) || !defined(OPENSSL_NO_DTLS1_3)
    ADD_ALL_TESTS(test_pluggable_group, 4);
    ADD_TEST(test_disabled_group_not_implemented);
    ADD_ALL_TESTS(test_pluggable_signature, 12);
#endif
#if !defined(OPENSSL_NO_TLS1_2) || !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_ALL_TESTS(test_sigalg_ctx_switch, 4);
    ADD_ALL_TESTS(test_ctx_switch_more_custom_exts, 2);
    ADD_ALL_TESTS(test_ctx_switch_accept_stats, 6);
    ADD_ALL_TESTS(test_ctx_switch_frees_old_ctx, 5);
    ADD_ALL_TESTS(test_sigalg_ctx_switch_cert_cb, 2);
#ifndef OPENSSL_NO_DEPRECATED_4_2
    ADD_TEST(test_copy_session_id_ctx_mismatch);
    ADD_ALL_TESTS(test_copy_session_id_custom_exts, 3);
#endif
#ifndef OPENSSL_NO_TLS1_2
    ADD_TEST(test_sigalg_ctx_switch_reneg);
#endif
#endif
#ifndef OPENSSL_NO_TLS1_2
    ADD_TEST(test_ssl_dup);
    ADD_ALL_TESTS(test_session_secret_cb, 2);
#ifndef OPENSSL_NO_DH
    ADD_ALL_TESTS(test_set_tmp_dh, 11);
    ADD_ALL_TESTS(test_dh_auto, 7);
    ADD_ALL_TESTS(test_no_shared_ffdhe_group, 10);
    ADD_ALL_TESTS(test_shared_ffdhe_group, 5);
#endif
#endif
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_sni_tls13, 2);
    ADD_ALL_TESTS(test_ticket_lifetime, 4);
#endif
    ADD_TEST(test_inherit_verify_param);
    ADD_TEST(test_set_alpn);
    ADD_TEST(test_get_alpn);
#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_TLS1_2)
    ADD_TEST(test_legacy_ec_point_formats);
#endif
    ADD_TEST(test_set_verify_cert_store_ssl_ctx);
    ADD_TEST(test_set_verify_cert_store_ssl);
    ADD_ALL_TESTS(test_session_timeout, 1);
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OPENSSL_NO_TLS1_2) \
    || !defined(OSSL_NO_USABLE_DTLS1_3) || !defined(OPENSSL_NO_DTLS1_2)
    ADD_ALL_TESTS(test_session_cache_overflow, 8);
#endif
    ADD_TEST(test_load_dhfile);
#if !defined(OSSL_NO_USABLE_TLS1_3) || !defined(OSSL_NO_USABLE_DTLS1_3)
    ADD_ALL_TESTS(test_tls13_record_padding, 12);
#endif
#ifndef OSSL_NO_USABLE_TLS1_3
    ADD_TEST(test_tls13_unknown_extension);
    ADD_TEST(test_read_ahead_key_change);
#endif
#if (!defined(OPENSSL_NO_TLS1_2) && !defined(OSSL_NO_USABLE_TLS1_3)) \
    || (!defined(OPENSSL_NO_DTLS1_2) && !defined(OSSL_NO_USABLE_DTLS1_3))
    ADD_ALL_TESTS(test_serverinfo_custom, 8);
#endif
    ADD_ALL_TESTS(test_version, 6);
    ADD_TEST(test_ssl_ctx_is_server);
    ADD_TEST(test_rstate_string);
    ADD_ALL_TESTS(test_handshake_retry, 16);
    ADD_TEST(test_data_retry);
    ADD_ALL_TESTS(test_data_write_zero_no_retry, 2);
    ADD_ALL_TESTS(test_multi_resume, 5);
    ADD_ALL_TESTS(test_select_next_proto, OSSL_NELEM(next_proto_tests));
#if !defined(OPENSSL_NO_TLS1_2) && !defined(OPENSSL_NO_NEXTPROTONEG)
    ADD_ALL_TESTS(test_npn, 5);
#endif
    ADD_ALL_TESTS(test_alpn, 4);
#if !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_ALL_TESTS(test_quic_tls, 6);
    ADD_TEST(test_quic_tls_early_data);
#endif
    ADD_ALL_TESTS(test_no_renegotiation, 2);
#if defined(DO_SSL_TRACE_TEST)
    if (datadir != NULL)
        ADD_TEST(test_ssl_trace);
#endif
    ADD_ALL_TESTS(test_ssl_set_groups_unsupported_keyshare, 2);
    ADD_TEST(test_ssl_conf_flags);
    ADD_TEST(test_ssl_conf_sigalgs_without_ctx);
    ADD_ALL_TESTS(test_http_verbs, 3);
#if !defined(OSSL_NO_USABLE_TLS1_3)
    ADD_TEST(test_grease);
#endif
    return 1;

err:
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    OPENSSL_free(cert2);
    OPENSSL_free(privkey2);
    return 0;
}

void cleanup_tests(void)
{
#if !defined(OPENSSL_NO_TLS1_2) && !defined(OPENSSL_NO_DH)
    EVP_PKEY_free(tmp_dh_params);
#endif
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    OPENSSL_free(cert2);
    OPENSSL_free(privkey2);
    OPENSSL_free(cert1024);
    OPENSSL_free(privkey1024);
    OPENSSL_free(cert3072);
    OPENSSL_free(privkey3072);
    OPENSSL_free(cert4096);
    OPENSSL_free(privkey4096);
    OPENSSL_free(cert8192);
    OPENSSL_free(privkey8192);
    bio_s_mempacket_test_free();
    bio_s_always_retry_free();
    bio_s_maybe_retry_free();
    bio_s_no_retry_zero_free();
    OSSL_PROVIDER_unload(defctxnull);
    OSSL_LIB_CTX_free(libctx);
}
