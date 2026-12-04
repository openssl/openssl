/*
 * Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_DECODER_H
#define OSSL_CRYPTO_DECODER_H
#pragma once

#include <openssl/decoder.h>

/*
 * These are specially made for the 'file:' provider-native loader, which
 * uses this to install a DER to anything decoder, which doesn't do much
 * except read a DER blob and pass it on as a provider object abstraction
 * (provider-object(7)).
 */
void *ossl_decoder_from_algorithm(int id, const OSSL_ALGORITHM *algodef,
    OSSL_PROVIDER *prov, int no_store);

OSSL_DECODER_INSTANCE *
ossl_decoder_instance_new_forprov(OSSL_DECODER *decoder, void *provctx,
    const char *input_structure);
OSSL_DECODER_INSTANCE *
ossl_decoder_instance_new(OSSL_DECODER *decoder, void *decoderctx);
void ossl_decoder_instance_free(OSSL_DECODER_INSTANCE *decoder_inst);
int ossl_decoder_ctx_get_harderr(const OSSL_DECODER_CTX *ctx);
void ossl_decoder_ctx_set_harderr(OSSL_DECODER_CTX *ctx);
OSSL_DECODER_INSTANCE *ossl_decoder_instance_dup(const OSSL_DECODER_INSTANCE *src);
int ossl_decoder_ctx_add_decoder_inst(OSSL_DECODER_CTX *ctx,
    OSSL_DECODER_INSTANCE *di);

int ossl_decoder_get_number(const OSSL_DECODER *encoder);
int ossl_decoder_store_cache_flush(OSSL_LIB_CTX *libctx);
int ossl_decoder_store_remove_all_provided(const OSSL_PROVIDER *prov);

void *ossl_decoder_cache_new(OSSL_LIB_CTX *ctx);
void ossl_decoder_cache_free(void *vcache);
int ossl_decoder_cache_flush(OSSL_LIB_CTX *libctx);

/** @brief Request the caller's existing compatibility decoding path. */
#define OSSL_DECODER_DIRECT_FALLBACK (-2)

/**
 * @brief Decode one plaintext DER key container with its OID-selected provider codec.
 *
 * Failure leaves *out unchanged. Cross-provider keys use export/import.
 * Success and OSSL_DECODER_DIRECT_FALLBACK discard speculative errors while
 * preserving earlier errors.
 *
 * @param libctx library context for key management and decoder fetches; NULL uses default
 * @param propq property query for both fetches, or NULL
 * @param alg borrowed AlgorithmIdentifier identifying the key type
 * @param der borrowed complete plaintext container, not its inner key payload
 * @param len number of encoded bytes
 * @param selection EVP_PKEY_PUBLIC_KEY or EVP_PKEY_KEYPAIR
 * @param structure SubjectPublicKeyInfo or PrivateKeyInfo; other structures request fallback
 * @param keytype required key type checked before decoder fetch, or NULL
 * @param out key destination; success frees its old value and transfers the decoded key
 * @returns 1 on success, 0 on a terminal error, or OSSL_DECODER_DIRECT_FALLBACK
 * for compatibility fallback.
 */
int ossl_decoder_try_decode_direct(OSSL_LIB_CTX *libctx, const char *propq,
    const X509_ALGOR *alg, const unsigned char *der, size_t len,
    int selection, const char *structure, const char *keytype, EVP_PKEY **out);
/**
 * @brief Identify and decode one plaintext PKCS#8 PrivateKeyInfo from DER input.
 *
 * Failure leaves *out and *in unchanged. Traditional and unrecognised
 * representations use the caller's existing compatibility path.
 * Success and fallback discard speculative errors while preserving earlier errors.
 *
 * @param out key destination; success frees its old value and transfers the decoded key
 * @param in input cursor, advanced by exactly one container on success
 * @param len number of available input bytes
 * @param keytype required key type checked before key decoding, or NULL
 * @param libctx library context for provider fetches; NULL uses default
 * @param propq property query for provider fetches, or NULL
 * @returns 1 on success, 0 on a terminal error, or OSSL_DECODER_DIRECT_FALLBACK
 * for compatibility fallback.
 */
int ossl_decoder_try_read_pkcs8_der_direct(EVP_PKEY **out, const unsigned char **in, long len,
    const char *keytype, OSSL_LIB_CTX *libctx, const char *propq);
/**
 * @brief Route a PEM key record through container inspection and an exact decoder.
 *
 * Private-key selection uses secure PEM allocations; public-key selection uses
 * ordinary allocations. All DER records are cleared when freed, including
 * private-key records skipped by a public-key read.
 * Encrypted PKCS#8 is decrypted before selecting the plaintext key decoder.
 * Failure leaves *out unchanged. The caller must rewind/replay input for
 * OSSL_DECODER_DIRECT_FALLBACK and cache passwords across retries.
 * Success and fallback discard speculative errors while preserving earlier errors.
 *
 * @param in borrowed input BIO, which may advance on failure
 * @param selection requested key components; parameter-only requests use fallback
 * @param libctx library context for decoder, key management and PBE fetches
 * @param propq property query for provider and PBE fetches, or NULL
 * @param cb cached PEM password callback, or NULL if no password is available
 * @param arg borrowed callback argument
 * @param out key destination; success frees its old value and transfers the decoded key
 * @returns 1 on success, 0 on a terminal error, or OSSL_DECODER_DIRECT_FALLBACK
 * for compatibility fallback.
 */
int ossl_decoder_try_read_pem_direct(BIO *in, int selection,
    OSSL_LIB_CTX *libctx, const char *propq,
    pem_password_cb *cb, void *arg, EVP_PKEY **out);

#endif
