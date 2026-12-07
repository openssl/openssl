/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_TEST_DECODER_DIRECT_TESTPROV_H
#define OSSL_TEST_DECODER_DIRECT_TESTPROV_H
#pragma once

#include <openssl/core.h>

/** @brief Initialise the mock provider used by the decoder routing tests. */
OSSL_provider_init_fn direct_test_provider_init;

/** @brief Reset the mock decoder context allocation counter. */
void direct_test_reset_decoder_contexts(void);

/**
 * @brief Read the mock decoder context allocation counter.
 * @returns number of contexts allocated since the last reset.
 */
unsigned int direct_test_decoder_contexts(void);

/**
 * @brief Get a standard key container containing the mock algorithm OID.
 * @param private nonzero selects PKCS#8; zero selects SPKI
 * @param len output encoded byte count
 * @returns immutable fixture bytes, which must not be freed.
 */
const unsigned char *direct_test_container(int private, size_t *len);

#endif
