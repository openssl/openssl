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
#include <openssl/types.h>

unsigned long ossl_lh_strcasehash(const char *);

#ifndef FIPS_MODULE
/**
 * @brief Make an empty LHASH table mix every hash under a random key.
 *
 * Draws a random SipHash key for @p lh. From then on, @p lh passes each
 * value returned by its hash function through ossl_lh_siphash() under that
 * key before it selects a bucket, so that bucket placement cannot be
 * predicted from the keys.
 *
 * This only helps if the hash function is hard to collide in full, such as
 * a 64-bit hash of the key bytes under a fixed SipHash key. Keys whose hash
 * values are equal still share a bucket, so a hash function that can be
 * steered to one value, such as OPENSSL_LH_strhash() over attacker chosen
 * strings, gains nothing. Where unsigned long is 32 bits wide, a set of
 * keys with equal hash values takes about 2^32 work per key.
 *
 * @param lh the table, must be empty
 * @param libctx the library context to draw the key from, may be NULL
 * @returns 1 on success, 0 if @p lh is NULL or not empty, or the key
 *          could not be drawn
 */
int ossl_lh_set_keyed(OPENSSL_LHASH *lh, OSSL_LIB_CTX *libctx);
#endif

#endif /* OSSL_CRYPTO_LHASH_H */
