/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Tests of the SSLKEYLOGFILE support. This is run from
 * test/recipes/70-test_sslkeylogfile.t with SSLKEYLOGFILE set to the key
 * log file that is passed as the third argument.
 */

#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/err.h>

#include "helpers/ssltestlib.h"
#include "testutil.h"

static char *cert = NULL;
static char *privkey = NULL;
static char *keylogfile = NULL;

/* The number of key log lines in |keylogfile|, or -1 on error */
static int count_keylog_lines(void)
{
    BIO *in;
    char line[1024];
    int lines = 0;

    if (!TEST_ptr(in = BIO_new_file(keylogfile, "r")))
        return -1;
    while (BIO_gets(in, line, sizeof(line)) > 0)
        if (line[0] != '#' && line[0] != '\n')
            lines++;
    BIO_free(in);
    return lines;
}

/*
 * A failed SSL_CTX_new_ex() must not release the SSLKEYLOGFILE BIO, which is
 * shared by every SSL_CTX created while SSLKEYLOGFILE is set. Each failure
 * used to drop a reference that it never took, so logging silently stopped
 * for the SSL_CTXs that were still alive.
 */
static int test_keylog_after_ctx_new_failure(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int i, before, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
            TLS_client_method(), TLS1_VERSION, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    for (i = 0; i < 3; i++) {
        if (!TEST_ptr_null(SSL_CTX_new_ex(NULL, "provider=no-such-provider",
                TLS_method())))
            goto end;
    }
    ERR_clear_error();

    if (!TEST_int_ge(before = count_keylog_lines(), 0))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (!TEST_int_gt(count_keylog_lines(), before))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

OPT_TEST_DECLARE_USAGE("certfile privkeyfile keylogfile\n")

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(cert = test_get_argument(0))
        || !TEST_ptr(privkey = test_get_argument(1))
        || !TEST_ptr(keylogfile = test_get_argument(2)))
        return 0;

    ADD_TEST(test_keylog_after_ctx_new_failure);
    return 1;
}
