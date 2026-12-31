/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/bio.h>
#include <openssl/txt_db.h>
#include "internal/nelem.h"
#include "testutil.h"

static TXT_DB *read_db(const char *data, int num)
{
    BIO *in = BIO_new_mem_buf(data, -1);
    TXT_DB *db = NULL;

    if (TEST_ptr(in))
        db = TXT_DB_read(in, num);
    BIO_free(in);
    return db;
}

static const char *bad_dbs[] = {
    "a\tb\nc\td\ntoo_few\n",
    "a\tb\nc\td\ntoo\tmany\tfields\n",
    "too_few\n",
};

static int test_txt_db_read_bad(int idx)
{
    TXT_DB *db = read_db(bad_dbs[idx], 2);

    if (!TEST_ptr_null(db)) {
        TXT_DB_free(db);
        return 0;
    }
    return 1;
}

int setup_tests(void)
{
    ADD_ALL_TESTS(test_txt_db_read_bad, OSSL_NELEM(bad_dbs));
    return 1;
}
