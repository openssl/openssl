/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_PROV_RFC10073_SIG_H)
#define OSSL_PROV_RFC10073_SIG_H

#include <stddef.h>
#include <openssl/types.h>

/** @brief Immutable RFC 10073 profile. */
typedef struct rfc10073_info_st RFC10073_INFO;

/** @brief Fetched implementations for one profile. */
typedef struct rfc10073_algs_st RFC10073_ALGS;

/**
 * @brief Retains the static profile and owns both component keys.
 * Can outlive the prepared algorithms.
 */
typedef struct rfc10073_key_st RFC10073_KEY;

/**
 * @brief Look up a composite profile.
 * @param nid composite algorithm NID
 * @returns static profile or NULL if unsupported
 */
const RFC10073_INFO *ossl_rfc10073_info_get(int nid);

/**
 * @brief Get the pre-hash digest name.
 * @param info static profile
 * @returns borrowed digest name
 */
const char *ossl_rfc10073_info_ph_name(const RFC10073_INFO *info);

/**
 * @brief Get the pre-hash digest size.
 * @param info static profile
 * @returns digest size in bytes
 */
size_t ossl_rfc10073_info_ph_size(const RFC10073_INFO *info);

/**
 * @brief Get the maximum size of M'.
 * @param info static profile
 * @returns maximum size in bytes with a 255-byte context
 */
size_t ossl_rfc10073_info_max_mprime_size(const RFC10073_INFO *info);

/**
 * @brief Get the maximum composite signature size.
 * @param info static profile
 * @returns maximum size in bytes
 */
size_t ossl_rfc10073_info_max_sig_size(const RFC10073_INFO *info);

/**
 * @brief Get the maximum raw composite public key size.
 * @param info static profile
 * @returns maximum size in bytes
 */
size_t ossl_rfc10073_info_max_public_key_size(const RFC10073_INFO *info);

/**
 * @brief Get the maximum raw composite private key size.
 * @param info static profile
 * @returns maximum size in bytes
 */
size_t ossl_rfc10073_info_max_private_key_size(const RFC10073_INFO *info);

/**
 * @brief Fetch digests, signatures and key managers for a profile.
 * The result owns the references and a copy of propq.
 * @param libctx library context, which must outlive the result and its keys
 * @param propq property query for component fetches, or NULL
 * @param info static profile
 * @returns caller-owned algorithms or NULL
 */
RFC10073_ALGS *ossl_rfc10073_algs_new(OSSL_LIB_CTX *libctx, const char *propq,
    const RFC10073_INFO *info);

/**
 * @brief Free the prepared algorithms.
 * @param algs prepared algorithms to release, or NULL
 */
void ossl_rfc10073_algs_free(RFC10073_ALGS *algs);

/**
 * @brief Build M' using the profile's label (RFC 10073 Section 2.2).
 *
 * Variable naming follows the spec:
 * - ctx: application context
 * - ph: the selected pre-hash of the original message
 *
 * @param info profile
 * @param ctx application context bytes, or NULL if ctx_len is zero
 * @param ctx_len number of context bytes, at most 255
 * @param ph pre-hash bytes computed by the caller
 * @param ph_len number of pre-hash bytes, which must match the algorithm
 * @param out caller-owned output buffer
 * @param out_size capacity of out in bytes
 * @param out_len bytes written on success
 * @returns 1 on success or 0 on failure
 */
int ossl_rfc10073_build_mprime(const RFC10073_INFO *info,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *ph, size_t ph_len,
    unsigned char *out, size_t out_size, size_t *out_len);

/**
 * @brief Generate both component keys afresh.
 * @param algs borrowed prepared algorithms
 * @returns caller-owned key or NULL
 */
RFC10073_KEY *ossl_rfc10073_key_generate(const RFC10073_ALGS *algs);

/**
 * @brief Decode a raw composite public key per RFC 10073 Section 4.1.
 * @param algs borrowed prepared algorithms
 * @param in caller-owned public key bytes
 * @param in_len number of input bytes
 * @returns caller-owned public key or NULL
 */
RFC10073_KEY *ossl_rfc10073_key_from_public(const RFC10073_ALGS *algs,
    const unsigned char *in, size_t in_len);

/**
 * @brief Decode a raw composite private key per RFC 10073 Section 4.2.
 * Retains the ML-DSA seed and provides both public components.
 * @param algs borrowed prepared algorithms
 * @param in caller-owned private key bytes
 * @param in_len number of input bytes
 * @returns caller-owned key pair or NULL
 */
RFC10073_KEY *ossl_rfc10073_key_from_private(const RFC10073_ALGS *algs,
    const unsigned char *in, size_t in_len);

/**
 * @brief Encode a raw composite public key per RFC 10073 Section 4.1.
 * @param key borrowed composite key with both public components
 * @param out caller's buffer for the public key
 * @param out_size capacity of out in bytes
 * @param out_len bytes written on success
 * @returns 1 on success or 0 on failure
 */
int ossl_rfc10073_key_encode_public(const RFC10073_KEY *key,
    unsigned char *out, size_t out_size, size_t *out_len);

/**
 * @brief Encode a raw composite private key per RFC 10073 Section 4.2.
 * @param key borrowed composite key with its ML-DSA seed and classical private key
 * @param out caller's buffer for the private key
 * @param out_size capacity of out in bytes
 * @param out_len bytes written on success
 * @returns 1 on success or 0 on failure
 */
int ossl_rfc10073_key_encode_private(const RFC10073_KEY *key,
    unsigned char *out, size_t out_size, size_t *out_len);

/**
 * @brief Free the composite key and both components.
 * @param key composite key to release, or NULL
 */
void ossl_rfc10073_key_free(RFC10073_KEY *key);

/**
 * @brief Sign M' with both components (RFC 10073 Section 3.2).
 * Fails if the key and prepared algorithms have different profiles.
 *
 * Variable naming follows the spec:
 * - mprime: the message representative M'
 *
 * @param algs borrowed prepared algorithms for the key's profile
 * @param key borrowed composite key with both private components
 * @param mprime message representative built for the same profile
 * @param mprime_len number of message representative bytes
 * @param sig caller-owned signature buffer
 * @param sig_size capacity of sig in bytes
 * @param sig_len bytes written on success
 * @returns 1 on success or 0 on failure
 */
int ossl_rfc10073_sign(const RFC10073_ALGS *algs, const RFC10073_KEY *key,
    const unsigned char *mprime, size_t mprime_len,
    unsigned char *sig, size_t sig_size, size_t *sig_len);

/**
 * @brief Verify both component signatures (RFC 10073 Section 3.3).
 * Fails if the key and prepared algorithms have different profiles.
 *
 * Variable naming follows the spec:
 * - mprime: the message representative M'
 *
 * @param algs borrowed prepared algorithms for the key's profile
 * @param key borrowed composite key with both public components
 * @param mprime message representative built for the same profile
 * @param mprime_len number of message representative bytes
 * @param sig composite signature bytes
 * @param sig_len number of signature bytes
 * @returns 1 if both verify or 0 otherwise
 */
int ossl_rfc10073_verify(const RFC10073_ALGS *algs, const RFC10073_KEY *key,
    const unsigned char *mprime, size_t mprime_len,
    const unsigned char *sig, size_t sig_len);

#endif /* defined(OSSL_PROV_RFC10073_SIG_H) */
