/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_PROVIDERS_IMPLEMENTATIONS_INCLUDE_PROV_ML_KEM_COMPOSITE_H)
#define OSSL_PROVIDERS_IMPLEMENTATIONS_INCLUDE_PROV_ML_KEM_COMPOSITE_H

#if !defined(OPENSSL_NO_ML_KEM_COMPOSITE)
#include <openssl/evp.h>
#include <openssl/types.h>
#include "crypto/ml_kem.h"

/**
 * @brief Type of the traditional (non-ML-KEM) component of a composite variant.
 */
typedef enum {
    ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP, /**< RSA-OAEP */
    ML_KEM_COMPOSITE_CLASSIC_ECDH, /**< ECDH */
    ML_KEM_COMPOSITE_CLASSIC_ECX /**< X25519 or X448 */
} ML_KEM_COMPOSITE_CLASSIC_TYPE;

/**
 * @struct ml_kem_composite_variant_st
 * @brief Everything that distinguishes one composite ML-KEM variant.
 *
 * The keymgmt code takes the address of the object of its variant, declared
 * below and defined in ml_kem_composite_codecs.c, and the decoders find theirs
 * with ossl_ml_kem_composite_variant_by_nid().
 */
typedef struct ml_kem_composite_variant_st {
    const char *name; /**< Algorithm name */
    int nid; /**< NID of the algorithm */
    const char *label; /**< ASCII label for the KEM combiner */
    int ml_kem_evp_type; /**< EVP_PKEY_ML_KEM_768 or EVP_PKEY_ML_KEM_1024 */
    ML_KEM_COMPOSITE_CLASSIC_TYPE classic_type; /**< Traditional component type */
    const char *classic_alg; /**< Key type name of the traditional component */
    size_t classic_bits; /**< RSA modulus size in bits; 0 for EC and ECX */
    const char *ec_curve; /**< EC group name; NULL for RSA and ECX */
    const unsigned char *ec_curve_oid; /**< DER encoding of the EC group OID */
    size_t ec_curve_oid_len; /**< Length in bytes of ec_curve_oid */
    size_t classic_priv_len; /**< Length in bytes of the EC or ECX private value */
    size_t classic_ct_len; /**< Length in bytes of the traditional ciphertext */
    size_t classic_ss_len; /**< Length in bytes of the traditional shared secret */
} ML_KEM_COMPOSITE_VARIANT;

/**
 * @brief The composite variants, one object each, defined in
 * ml_kem_composite_codecs.c.
 */
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_rsa2048_sha3_256;
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_rsa3072_sha3_256;
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_rsa4096_sha3_256;
#if !defined(OPENSSL_NO_ECX)
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_x25519_sha3_256;
#endif /* !defined(OPENSSL_NO_ECX) */
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_ecdh_p256_sha3_256;
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_ecdh_p384_sha3_256;
#if !defined(FIPS_MODULE)
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_ecdh_brainpoolp256r1_sha3_256;
#endif /* !defined(FIPS_MODULE) */
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_rsa3072_sha3_256;
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_ecdh_p384_sha3_256;
#if !defined(FIPS_MODULE)
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_ecdh_brainpoolp384r1_sha3_256;
#endif /* !defined(FIPS_MODULE) */
#if !defined(OPENSSL_NO_ECX)
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_x448_sha3_256;
#endif /* !defined(OPENSSL_NO_ECX) */
extern const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_ecdh_p521_sha3_256;

/**
 * @brief Look up a composite variant by NID.
 * @param nid the NID of the algorithm
 * @returns the variant, or NULL if no variant has this NID
 */
const ML_KEM_COMPOSITE_VARIANT *ossl_ml_kem_composite_variant_by_nid(int nid);

/**
 * @struct ml_kem_composite_key_st
 * @brief A composite key: an ML-KEM key paired with a classical key.
 */
typedef struct ml_kem_composite_key_st {
    const ML_KEM_COMPOSITE_VARIANT *variant; /**< The variant this key belongs to */
    const ML_KEM_VINFO *ml_kem_info; /**< Parameters of the ML-KEM component */
    OSSL_LIB_CTX *libctx; /**< Library context for algorithm fetches */
    char *propq; /**< Property query for algorithm fetches, NULL if unset */
    EVP_PKEY *ml_kem_key; /**< The ML-KEM component */
    EVP_PKEY *classic_key; /**< The RSA, EC or ECX component */
    int has_priv; /**< 1 if both components hold a private key */
} ML_KEM_COMPOSITE_KEY;

/**
 * @brief Allocate an empty composite key of the given variant.
 * @param libctx the library context
 * @param propq the property query string for algorithm fetches, may be NULL
 * @param variant the composite variant of the key
 * @returns a newly allocated key, or NULL on failure or when the provider is
 * not running
 */
ML_KEM_COMPOSITE_KEY *ossl_ml_kem_composite_key_new(OSSL_LIB_CTX *libctx,
    const char *propq, const ML_KEM_COMPOSITE_VARIANT *variant);

/**
 * @brief Free a composite key and both of its components.
 * @param key the key to free, may be NULL
 */
void ossl_ml_kem_composite_key_free(ML_KEM_COMPOSITE_KEY *key);

#endif /* !defined(OPENSSL_NO_ML_KEM_COMPOSITE) */
#endif /* !defined(OSSL_PROVIDERS_IMPLEMENTATIONS_INCLUDE_PROV_ML_KEM_COMPOSITE_H) */
