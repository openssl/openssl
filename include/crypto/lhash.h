/*
 * Copyright 2018-2021 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_LHASH_H
#define OSSL_CRYPTO_LHASH_H
#pragma once

#include <openssl/lhash.h>
#include "internal/hashfunc.h"

unsigned long ossl_lh_strcasehash(const char *);

/**
 * @brief A keyed hash for ossl_lh_set_key(), such as ossl_siphash24_u64().
 *
 * The low bits of the result select the bucket, so they must be
 * unpredictable without the key.
 *
 * @param key the key
 * @param data the bytes to hash
 * @param len the number of bytes in @p data
 * @returns the hash of @p data under @p key
 */
typedef uint64_t OSSL_LH_keyed_hash_fn(
    const unsigned char key[OSSL_SIPHASH24_KEY_SIZE],
    const void *data, size_t len);

/**
 * @brief Make an empty LHASH table mix every hash under a key.
 *
 * @p lh passes each value returned by its hash function through
 * @p keyed_hash under @p key before it selects a bucket. Bucket placement
 * cannot be predicted without the key.
 *
 * @param lh the table, must be empty
 * @param key the key, copied into @p lh
 * @param keyed_hash the keyed hash to mix with, must not be NULL
 * @returns 1 on success, 0 if @p lh is not empty
 */
int ossl_lh_set_key(OPENSSL_LHASH *lh,
    const unsigned char key[OSSL_SIPHASH24_KEY_SIZE],
    OSSL_LH_keyed_hash_fn *keyed_hash);

#endif /* OSSL_CRYPTO_LHASH_H */
