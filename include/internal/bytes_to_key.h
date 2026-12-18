/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_BYTES_TO_KEY_H
#define OSSL_INTERNAL_BYTES_TO_KEY_H
#pragma once

#include <openssl/types.h>

/* Legacy derivation shared by traditional PEM, enc and EVP_BytesToKey(). */
int ossl_bytes_to_key(const EVP_CIPHER *type, const EVP_MD *md,
    const unsigned char *salt, const unsigned char *data,
    int datal, int count, unsigned char *key,
    unsigned char *iv);

#endif
