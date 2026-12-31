/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_PROVIDERS_IMPLEMENTATIONS_INCLUDE_PROV_ML_KEM_COMPOSITE_CODECS_H)
#define OSSL_PROVIDERS_IMPLEMENTATIONS_INCLUDE_PROV_ML_KEM_COMPOSITE_CODECS_H

#if !defined(OPENSSL_NO_ML_KEM_COMPOSITE)
#include <openssl/bio.h>
#include <openssl/e_os2.h>
#include "prov/ml_kem_composite.h"

/**
 * @brief Encode the composite public key (mlkemPK || tradPK).
 * @param key the key to encode
 * @param out if not NULL, receives a newly allocated buffer that the caller
 * frees with OPENSSL_free(); if NULL only the length is computed
 * @returns the length in bytes on success, 0 on error
 */
__owur int ossl_ml_kem_composite_i2d_pubkey(const ML_KEM_COMPOSITE_KEY *key,
    unsigned char **out);

/**
 * @brief Encode the composite private key (mlkemSeed[64] || tradSK).
 * @param key the key to encode
 * @param out if not NULL, receives a newly allocated buffer that the caller
 * frees with OPENSSL_clear_free(); if NULL only the length is computed
 * @returns the length in bytes on success, 0 on error
 */
__owur int ossl_ml_kem_composite_i2d_prvkey(const ML_KEM_COMPOSITE_KEY *key,
    unsigned char **out);

/**
 * @brief Load a composite public key from its wire format (mlkemPK || tradPK).
 * @param key the empty key to load
 * @param pk the encoded public key
 * @param pk_len the number of bytes at pk
 * @returns 1 on success, 0 on error
 */
__owur int ossl_ml_kem_composite_set_pubkey(ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *pk, size_t pk_len);

/**
 * @brief Load a composite private key from its wire format
 * (mlkemSeed[64] || tradSK).
 * @param key the empty key to load
 * @param priv the encoded private key
 * @param priv_len the number of bytes at priv
 * @returns 1 on success, 0 on error
 */
__owur int ossl_ml_kem_composite_set_prvkey(ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *priv, size_t priv_len);

/**
 * @brief Decode a classical public key from its raw wire format.
 *
 *   RSA:  RSAPublicKey DER (PKCS#1)
 *   EC:   uncompressed X9.62 point 0x04||x||y
 *   ECX:  raw public key (RFC 7748)
 *
 * Only the canonical encoding of a key matching the variant is accepted.
 * @param key the composite key supplying the variant, library context and
 * property query
 * @param buf the encoded public key
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL on failure
 */
__owur EVP_PKEY *ossl_ml_kem_composite_classic_pub_decode(const ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *buf, size_t buf_len);

/**
 * @brief Encode a classical public key to its raw wire format, the inverse of
 * ossl_ml_kem_composite_classic_pub_decode().
 * @param variant the composite variant the key belongs to
 * @param pkey the classical key
 * @param out receives a newly allocated buffer, NULL on failure; free with
 * OPENSSL_free()
 * @param out_len receives the length in bytes of *out
 * @returns 1 on success, 0 on failure
 */
__owur int ossl_ml_kem_composite_classic_pub_encode(const ML_KEM_COMPOSITE_VARIANT *variant,
    const EVP_PKEY *pkey, unsigned char **out, size_t *out_len);

#if !defined(FIPS_MODULE)
/**
 * @brief Print a human-readable description of the composite key.
 * @param out the BIO to print to
 * @param key the key to describe
 * @param selection an OSSL_KEYMGMT_SELECT_* mask choosing what to print
 * @returns 1 on success, 0 on error
 */
__owur int ossl_ml_kem_composite_key_to_text(BIO *out, const ML_KEM_COMPOSITE_KEY *key,
    int selection);
#endif /* !defined(FIPS_MODULE) */

#endif /* !defined(OPENSSL_NO_ML_KEM_COMPOSITE) */
#endif /* !defined(OSSL_PROVIDERS_IMPLEMENTATIONS_INCLUDE_PROV_ML_KEM_COMPOSITE_CODECS_H) */
