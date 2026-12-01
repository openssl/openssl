/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OPENSSL_RFC10073_COMPOSITE_CODECS_H)
#define OPENSSL_RFC10073_COMPOSITE_CODECS_H

#if !defined(OPENSSL_NO_RFC10073_COMPOSITE)
#include <openssl/bio.h>
#include <openssl/e_os2.h>
#include <openssl/evp.h>
#include "prov/rfc10073_composite.h"
#include "prov/provider_ctx.h"

/**
 * @brief Encode the ML-DSA composite public key (mldsaPK || tradPK).
 * @param key the key to encode
 * @param out if not NULL, receives a newly allocated buffer that the caller
 * frees with OPENSSL_free(); if NULL only the length is computed
 * @returns the length in bytes on success, 0 on error
 */
__owur int ossl_rfc10073_composite_i2d_pubkey(const RFC10073_COMPOSITE_KEY *key,
    unsigned char **out);

/**
 * @brief Encode the ML-DSA composite private key (mldsaSeed[32] || tradSK).
 * @param key the key to encode
 * @param out if not NULL, receives a newly allocated buffer holding secret
 * key material, which the caller frees (preferably with OPENSSL_clear_free());
 * if NULL only the length is computed
 * @returns the length in bytes on success, 0 on error
 */
__owur int ossl_rfc10073_composite_i2d_prvkey(const RFC10073_COMPOSITE_KEY *key,
    unsigned char **out);

/**
 * @brief Print a human-readable description of the ML-DSA composite key.
 * @param out the BIO to print to
 * @param key the key to describe
 * @param selection an OSSL_KEYMGMT_SELECT_* mask choosing what to print
 * @returns 1 on success, 0 on error
 */
__owur int ossl_rfc10073_composite_key_to_text(BIO *out, const RFC10073_COMPOSITE_KEY *key,
    int selection);

/**
 * @brief Decode an ML-DSA composite public key from its wire format
 * (mldsaPK || tradPK).
 * @param pk the raw concatenated public key bytes (the BIT STRING content of
 * a SubjectPublicKeyInfo)
 * @param pk_len the number of bytes at pk
 * @param ml_dsa_evp_type EVP_PKEY_ML_DSA_44 or EVP_PKEY_ML_DSA_87, selecting
 * the ML-DSA variant
 * @param classic_alg the classical algorithm: "RSA" or "EC"
 * @param classic_bits the expected classical key size in bits, checked for
 * RSA only
 * @param ec_curve the curve name for EC (for example "P-256"), NULL otherwise
 * @param provctx the provider context, used for the library context
 * @param propq the property query string, may be NULL
 * @returns a newly allocated key, or NULL on failure
 */
__owur RFC10073_COMPOSITE_KEY *ossl_rfc10073_composite_d2i_pubkey(const unsigned char *pk,
    int pk_len,
    int ml_dsa_evp_type,
    const char *classic_alg,
    int classic_bits,
    const char *ec_curve,
    PROV_CTX *provctx,
    const char *propq);

/**
 * @brief Decode an ML-DSA composite private key from its wire format
 * (mldsaSeed[32] || tradSK).
 * @param priv the raw concatenated private key bytes
 * @param priv_len the number of bytes at priv
 * @param ml_dsa_evp_type EVP_PKEY_ML_DSA_44 or EVP_PKEY_ML_DSA_87, selecting
 * the ML-DSA variant
 * @param classic_alg the classical algorithm: "RSA" or "EC"
 * @param classic_bits the expected classical key size in bits, checked for
 * RSA only
 * @param ec_curve the curve name for EC (for example "P-256"), NULL otherwise
 * @param provctx the provider context, used for the library context
 * @param propq the property query string, may be NULL
 * @returns a newly allocated key, or NULL on failure
 */
__owur RFC10073_COMPOSITE_KEY *ossl_rfc10073_composite_d2i_prvkey(const unsigned char *priv,
    int priv_len,
    int ml_dsa_evp_type,
    const char *classic_alg,
    int classic_bits,
    const char *ec_curve,
    PROV_CTX *provctx,
    const char *propq);

/**
 * @brief Decode the classical sub-key (RSA or EC) of a composite key from its
 * raw RFC 10073 wire format. This is the one implementation used by both the
 * keymgmt and the decoders.
 *
 *   RSA:  RSAPublicKey DER (pub) / RSAPrivateKey DER (priv), PKCS#1
 *   EC:   uncompressed X9.62 point 0x04||x||y (pub)
 *         / ECPrivateKey DER with NamedCurve, without publicKey (priv), RFC 5915
 *
 * The encoding must be the unique canonical one: it is decoded using libctx
 * and propq (also when the stock EC decoder would need the default library
 * context), checked against the expected RSA size or EC curve, and then
 * re-encoded and compared byte for byte with the input, which rejects trailing
 * data, BER, compressed EC points and non-canonical ECPrivateKey structures.
 * @param libctx the library context
 * @param propq the property query string, may be NULL
 * @param classic_alg the classical algorithm: "RSA" or "EC"
 * @param classic_bits the expected key size in bits, checked for RSA only
 * @param ec_curve the expected curve name, used for EC only
 * @param include_priv nonzero to decode a private key, zero for a public key
 * @param buf the encoded sub-key
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL on failure or unsupported classic_alg
 */
__owur EVP_PKEY *ossl_rfc10073_composite_classic_decode(OSSL_LIB_CTX *libctx,
    const char *propq, const char *classic_alg, int classic_bits,
    const char *ec_curve, int include_priv,
    const unsigned char *buf, size_t buf_len);

/**
 * @brief Encode the classical sub-key (RSA or EC) of a composite key to its raw
 * RFC 10073 wire format, the inverse of
 * ossl_rfc10073_composite_classic_decode().
 *
 * An EC private key is encoded without its publicKey field, using a temporary
 * copy of the key, so pkey is not modified.
 * @param pkey the classical RSA or EC key
 * @param propq the property query string for the encoder fetch, may be NULL
 * @param include_priv nonzero to encode the private key, zero for the public key
 * @param out receives a newly allocated buffer, NULL on failure; free with
 * OPENSSL_free(), or OPENSSL_clear_free() for a private key
 * @param out_len receives the length in bytes of *out
 * @returns 1 on success, 0 on failure or unsupported key type
 */
__owur int ossl_rfc10073_composite_classic_encode(const EVP_PKEY *pkey,
    const char *propq, int include_priv,
    unsigned char **out, size_t *out_len);

#endif /* !defined(OPENSSL_NO_RFC10073_COMPOSITE) */
#endif /* defined(OPENSSL_RFC10073_COMPOSITE_CODECS_H) */
