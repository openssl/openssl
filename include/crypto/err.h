/*
 * Copyright 2016-2021 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_ERR_H
#define OSSL_CRYPTO_ERR_H
#pragma once

#include <openssl/e_os2.h>

/**
 * @brief Render a string that may be NULL for a %s conversion.
 *
 * @param str the string to render, which may be NULL
 * @returns str, or the string "<NULL>" if str is NULL
 */
static ossl_inline const char *ossl_string_or_null(const char *str)
{
    return str != NULL ? str : "<NULL>";
}

int ossl_err_load_ERR_strings(void);
int ossl_err_load_crypto_strings(void);
void err_cleanup(void);
int err_shelve_state(void **);
void err_unshelve_state(void *);

#endif
