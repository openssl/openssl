/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/proverr.h>
#include "crypto/asn1_dsa.h"
#include "crypto/evp.h"
#include "crypto/ml_kem.h"
#include "internal/der.h"
#include "internal/nelem.h"
#include "internal/packet.h"
#include "prov/ml_kem_composite_codecs.h"

/* DER encodings of the namedCurve OIDs */
static const unsigned char oid_p256[] = {
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
};
static const unsigned char oid_p384[] = {
    0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22
};
static const unsigned char oid_p521[] = {
    0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23
};
#if !defined(FIPS_MODULE)
static const unsigned char oid_brainpoolp256r1[] = {
    0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07
};
static const unsigned char oid_brainpoolp384r1[] = {
    0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B
};
#endif /* !defined(FIPS_MODULE) */

/*
 * The composite ML-KEM variants, one object each. These are the one place that
 * describes a variant.
 */
const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_rsa2048_sha3_256 = {
    "ML-KEM-768-RSA2048-SHA3-256",
    NID_ML_KEM_768_RSA2048_SHA3_256,
    "MLKEM768-RSAOAEP2048", EVP_PKEY_ML_KEM_768,
    ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP, "RSA", 2048, NULL, NULL, 0,
    0, 256, 32
};

const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_rsa3072_sha3_256 = {
    "ML-KEM-768-RSA3072-SHA3-256",
    NID_ML_KEM_768_RSA3072_SHA3_256,
    "MLKEM768-RSAOAEP3072", EVP_PKEY_ML_KEM_768,
    ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP, "RSA", 3072, NULL, NULL, 0,
    0, 384, 32
};

const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_rsa4096_sha3_256 = {
    "ML-KEM-768-RSA4096-SHA3-256",
    NID_ML_KEM_768_RSA4096_SHA3_256,
    "MLKEM768-RSAOAEP4096", EVP_PKEY_ML_KEM_768,
    ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP, "RSA", 4096, NULL, NULL, 0,
    0, 512, 32
};

#if !defined(OPENSSL_NO_ECX)
const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_x25519_sha3_256 = {
    "ML-KEM-768-X25519-SHA3-256",
    NID_ML_KEM_768_X25519_SHA3_256,
    "\\.//^\\", EVP_PKEY_ML_KEM_768,
    ML_KEM_COMPOSITE_CLASSIC_ECX, "X25519", 0, NULL, NULL, 0,
    32, 32, 32
};
#endif /* !defined(OPENSSL_NO_ECX) */

const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_ecdh_p256_sha3_256 = {
    "ML-KEM-768-ECDH-P256-SHA3-256",
    NID_ML_KEM_768_ECDH_P256_SHA3_256,
    "MLKEM768-P256", EVP_PKEY_ML_KEM_768,
    ML_KEM_COMPOSITE_CLASSIC_ECDH, "EC", 0, "P-256", oid_p256, sizeof(oid_p256),
    32, 65, 32
};

const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_ecdh_p384_sha3_256 = {
    "ML-KEM-768-ECDH-P384-SHA3-256",
    NID_ML_KEM_768_ECDH_P384_SHA3_256,
    "MLKEM768-P384", EVP_PKEY_ML_KEM_768,
    ML_KEM_COMPOSITE_CLASSIC_ECDH, "EC", 0, "P-384", oid_p384, sizeof(oid_p384),
    48, 97, 48
};

#if !defined(FIPS_MODULE)
const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem768_ecdh_brainpoolp256r1_sha3_256 = {
    "ML-KEM-768-ECDH-brainpoolP256r1-SHA3-256",
    NID_ML_KEM_768_ECDH_brainpoolP256r1_SHA3_256,
    "MLKEM768-BP256", EVP_PKEY_ML_KEM_768,
    ML_KEM_COMPOSITE_CLASSIC_ECDH, "EC", 0, "brainpoolP256r1", oid_brainpoolp256r1, sizeof(oid_brainpoolp256r1),
    32, 65, 32
};
#endif /* !defined(FIPS_MODULE) */

const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_rsa3072_sha3_256 = {
    "ML-KEM-1024-RSA3072-SHA3-256",
    NID_ML_KEM_1024_RSA3072_SHA3_256,
    "MLKEM1024-RSAOAEP3072", EVP_PKEY_ML_KEM_1024,
    ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP, "RSA", 3072, NULL, NULL, 0,
    0, 384, 32
};

const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_ecdh_p384_sha3_256 = {
    "ML-KEM-1024-ECDH-P384-SHA3-256",
    NID_ML_KEM_1024_ECDH_P384_SHA3_256,
    "MLKEM1024-P384", EVP_PKEY_ML_KEM_1024,
    ML_KEM_COMPOSITE_CLASSIC_ECDH, "EC", 0, "P-384", oid_p384, sizeof(oid_p384),
    48, 97, 48
};

#if !defined(FIPS_MODULE)
const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_ecdh_brainpoolp384r1_sha3_256 = {
    "ML-KEM-1024-ECDH-brainpoolP384r1-SHA3-256",
    NID_ML_KEM_1024_ECDH_brainpoolP384r1_SHA3_256,
    "MLKEM1024-BP384", EVP_PKEY_ML_KEM_1024,
    ML_KEM_COMPOSITE_CLASSIC_ECDH, "EC", 0, "brainpoolP384r1", oid_brainpoolp384r1, sizeof(oid_brainpoolp384r1),
    48, 97, 48
};
#endif /* !defined(FIPS_MODULE) */

#if !defined(OPENSSL_NO_ECX)
const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_x448_sha3_256 = {
    "ML-KEM-1024-X448-SHA3-256",
    NID_ML_KEM_1024_X448_SHA3_256,
    "MLKEM1024-X448", EVP_PKEY_ML_KEM_1024,
    ML_KEM_COMPOSITE_CLASSIC_ECX, "X448", 0, NULL, NULL, 0,
    56, 56, 56
};
#endif /* !defined(OPENSSL_NO_ECX) */

const ML_KEM_COMPOSITE_VARIANT ossl_ml_kem_composite_variant_mlkem1024_ecdh_p521_sha3_256 = {
    "ML-KEM-1024-ECDH-P521-SHA3-256",
    NID_ML_KEM_1024_ECDH_P521_SHA3_256,
    "MLKEM1024-P521", EVP_PKEY_ML_KEM_1024,
    ML_KEM_COMPOSITE_CLASSIC_ECDH, "EC", 0, "P-521", oid_p521, sizeof(oid_p521),
    66, 133, 66
};

/* The variants searched by ossl_ml_kem_composite_variant_by_nid() */
static const ML_KEM_COMPOSITE_VARIANT *const ml_kem_composite_variants[] = {
    &ossl_ml_kem_composite_variant_mlkem768_rsa2048_sha3_256,
    &ossl_ml_kem_composite_variant_mlkem768_rsa3072_sha3_256,
    &ossl_ml_kem_composite_variant_mlkem768_rsa4096_sha3_256,
#if !defined(OPENSSL_NO_ECX)
    &ossl_ml_kem_composite_variant_mlkem768_x25519_sha3_256,
#endif /* !defined(OPENSSL_NO_ECX) */
    &ossl_ml_kem_composite_variant_mlkem768_ecdh_p256_sha3_256,
    &ossl_ml_kem_composite_variant_mlkem768_ecdh_p384_sha3_256,
#if !defined(FIPS_MODULE)
    &ossl_ml_kem_composite_variant_mlkem768_ecdh_brainpoolp256r1_sha3_256,
#endif /* !defined(FIPS_MODULE) */
    &ossl_ml_kem_composite_variant_mlkem1024_rsa3072_sha3_256,
    &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p384_sha3_256,
#if !defined(FIPS_MODULE)
    &ossl_ml_kem_composite_variant_mlkem1024_ecdh_brainpoolp384r1_sha3_256,
#endif /* !defined(FIPS_MODULE) */
#if !defined(OPENSSL_NO_ECX)
    &ossl_ml_kem_composite_variant_mlkem1024_x448_sha3_256,
#endif /* !defined(OPENSSL_NO_ECX) */
    &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p521_sha3_256,
};

const ML_KEM_COMPOSITE_VARIANT *ossl_ml_kem_composite_variant_by_nid(int nid)
{
    size_t i;

    for (i = 0; i < OSSL_NELEM(ml_kem_composite_variants); i++) {
        if (ml_kem_composite_variants[i]->nid == nid)
            return ml_kem_composite_variants[i];
    }
    return NULL;
}

/* RSAPublicKey fields, in order */
static const char *const rsa_pub_params[] = {
    OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E
};

/* RSAPrivateKey fields that follow the version, in order */
static const char *const rsa_priv_params[] = {
    OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
    OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2,
    OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2,
    OSSL_PKEY_PARAM_RSA_COEFFICIENT1
};

#define RSA_PUB_NUM OSSL_NELEM(rsa_pub_params)
#define RSA_PRIV_NUM OSSL_NELEM(rsa_priv_params)

/**
 * @brief Free an array of BIGNUMs, clearing the values.
 * @param bns the array
 * @param num the number of entries in bns
 */
static void bns_clear_free(BIGNUM *bns[], size_t num)
{
    size_t i;

    for (i = 0; i < num; i++)
        BN_clear_free(bns[i]);
}

/**
 * @brief Write an RSAPublicKey or RSAPrivateKey (PKCS#1) in DER.
 * @param bns the RSA_PUB_NUM or RSA_PRIV_NUM integers, in order
 * @param is_priv nonzero to write an RSAPrivateKey
 * @param out receives a newly allocated buffer, NULL on failure
 * @param out_len receives the length in bytes of *out
 * @returns 1 on success, 0 on failure
 */
static int rsa_der_encode(BIGNUM *const bns[], int is_priv,
    unsigned char **out, size_t *out_len)
{
    size_t num = is_priv ? RSA_PRIV_NUM : RSA_PUB_NUM;
    size_t i, max = 16;
    unsigned char *buf;
    WPACKET pkt;
    int ret = 0;

    *out = NULL;
    *out_len = 0;
    /* Tag, length and sign octet of each INTEGER take at most 5 bytes */
    for (i = 0; i < num; i++)
        max += BN_num_bytes(bns[i]) + 5;
    if ((buf = OPENSSL_zalloc(max)) == NULL)
        return 0;
    if (!WPACKET_init_der(&pkt, buf, max))
        goto end;

    /* DER is written backwards */
    ret = ossl_DER_w_begin_sequence(&pkt, DER_NO_CONTEXT);
    for (i = num; ret && i > 0; i--)
        ret = ossl_DER_w_bn(&pkt, DER_NO_CONTEXT, bns[i - 1]);
    ret = ret
        && (!is_priv || ossl_DER_w_uint32(&pkt, DER_NO_CONTEXT, 0))
        && ossl_DER_w_end_sequence(&pkt, DER_NO_CONTEXT)
        && WPACKET_get_total_written(&pkt, out_len)
        && (*out = OPENSSL_memdup(WPACKET_get_curr(&pkt), *out_len)) != NULL;
    WPACKET_cleanup(&pkt);
end:
    OPENSSL_clear_free(buf, max);
    return ret;
}

/**
 * @brief Encode the RSA component as RSAPublicKey or RSAPrivateKey DER.
 * @param pkey the RSA key
 * @param is_priv nonzero to encode the private key
 * @param out receives a newly allocated buffer, NULL on failure
 * @param out_len receives the length in bytes of *out
 * @returns 1 on success, 0 on failure
 */
static int rsa_encode(const EVP_PKEY *pkey, int is_priv,
    unsigned char **out, size_t *out_len)
{
    const char *const *names = is_priv ? rsa_priv_params : rsa_pub_params;
    size_t i, num = is_priv ? RSA_PRIV_NUM : RSA_PUB_NUM;
    BIGNUM *bns[RSA_PRIV_NUM] = { NULL };
    int ret = 0;

    for (i = 0; i < num; i++) {
        if ((bns[i] = is_priv ? BN_secure_new() : BN_new()) == NULL
            || !EVP_PKEY_get_bn_param(pkey, names[i], &bns[i]))
            goto end;
    }
    ret = rsa_der_encode(bns, is_priv, out, out_len);
end:
    bns_clear_free(bns, num);
    return ret;
}

/**
 * @brief Create a classical component key from parameters.
 * @param key the composite key supplying the variant, library context and
 * property query
 * @param selection the EVP_PKEY_fromdata() selection
 * @param params the key parameters
 * @returns a newly allocated key, or NULL on failure
 */
static EVP_PKEY *classic_fromdata(const ML_KEM_COMPOSITE_KEY *key, int selection,
    OSSL_PARAM params[])
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx;

    ERR_set_mark();
    pctx = EVP_PKEY_CTX_new_from_name(key->libctx, key->variant->classic_alg,
        key->propq);
#if !defined(FIPS_MODULE)
    /*
     * X25519 and X448 are fips=no. The encoders and decoders still have to load
     * them as a component when the default properties or propq have fips=yes.
     */
    if (pctx == NULL
        && key->variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_ECX) {
        ERR_pop_to_mark();
        ERR_set_mark();
        pctx = EVP_PKEY_CTX_new_from_name(key->libctx,
            key->variant->classic_alg, "?fips=yes");
    }
#endif /* !defined(FIPS_MODULE) */
    ERR_clear_last_mark();

    if (pctx == NULL
        || EVP_PKEY_fromdata_init(pctx) <= 0
        || EVP_PKEY_fromdata(pctx, &pkey, selection, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

/**
 * @brief Decode the RSA component from RSAPublicKey or RSAPrivateKey DER.
 *
 * The modulus must have the size required by the variant, a private key must
 * be a two-prime key, and the input must be the canonical DER encoding.
 * @param key the composite key supplying the variant, library context and
 * property query
 * @param is_priv nonzero to decode a private key
 * @param buf the encoded key
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL on failure
 */
static EVP_PKEY *rsa_decode(const ML_KEM_COMPOSITE_KEY *key, int is_priv,
    const unsigned char *buf, size_t buf_len)
{
    const char *const *names = is_priv ? rsa_priv_params : rsa_pub_params;
    size_t i, enc_len = 0, num = is_priv ? RSA_PRIV_NUM : RSA_PUB_NUM;
    BIGNUM *bns[RSA_PRIV_NUM] = { NULL }, *version = NULL;
    unsigned char *enc = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY *pkey = NULL;
    PACKET pkt, seq;
    unsigned int tag;

    if (!PACKET_buf_init(&pkt, buf, buf_len)
        || !PACKET_get_1(&pkt, &tag)
        || tag != (DER_F_CONSTRUCTED | DER_P_SEQUENCE)
        || !ossl_decode_der_length(&pkt, &seq))
        goto bad;
    if (is_priv) {
        if ((version = BN_new()) == NULL)
            goto end;
        if (!ossl_decode_der_integer(&seq, version) || !BN_is_zero(version))
            goto bad;
    }
    for (i = 0; i < num; i++) {
        if ((bns[i] = is_priv ? BN_secure_new() : BN_new()) == NULL)
            goto end;
        if (!ossl_decode_der_integer(&seq, bns[i]))
            goto bad;
    }
    if (!rsa_der_encode(bns, is_priv, &enc, &enc_len))
        goto end;
    if (enc_len != buf_len || CRYPTO_memcmp(enc, buf, buf_len) != 0)
        goto bad;
    if ((size_t)BN_num_bits(bns[0]) != key->variant->classic_bits) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        goto end;
    }

    if ((bld = OSSL_PARAM_BLD_new()) == NULL)
        goto end;
    for (i = 0; i < num; i++) {
        if (!OSSL_PARAM_BLD_push_BN(bld, names[i], bns[i]))
            goto end;
    }
    if ((params = OSSL_PARAM_BLD_to_param(bld)) != NULL)
        pkey = classic_fromdata(key,
            is_priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params);
    goto end;
bad:
    ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
end:
    OSSL_PARAM_clear_free(params);
    OSSL_PARAM_BLD_free(bld);
    OPENSSL_clear_free(enc, enc_len);
    BN_free(version);
    bns_clear_free(bns, num);
    return pkey;
}

/* SEQUENCE header, version 1 and the privateKey OCTET STRING header */
#define EC_PRIV_HEADER_LEN 7

/**
 * @brief Write an ECPrivateKey (RFC 5915) in DER, with the namedCurve
 * parameters and without the publicKey field.
 * @param variant the composite variant, giving the curve
 * @param privbuf the private value, variant->classic_priv_len bytes
 * @param out receives a newly allocated buffer, NULL on failure
 * @param out_len receives the length in bytes of *out
 * @returns 1 on success, 0 on failure
 */
static int ec_priv_der_encode(const ML_KEM_COMPOSITE_VARIANT *variant,
    const unsigned char *privbuf, unsigned char **out, size_t *out_len)
{
    size_t len = EC_PRIV_HEADER_LEN + variant->classic_priv_len
        + 2 + variant->ec_curve_oid_len;
    WPACKET pkt;

    *out_len = 0;
    if ((*out = OPENSSL_zalloc(len)) == NULL)
        return 0;
    if (!WPACKET_init_der(&pkt, *out, len))
        goto err;
    /* DER is written backwards */
    if (!ossl_DER_w_begin_sequence(&pkt, DER_NO_CONTEXT)
        || !ossl_DER_w_precompiled(&pkt, 0, variant->ec_curve_oid,
            variant->ec_curve_oid_len)
        || !ossl_DER_w_octet_string(&pkt, DER_NO_CONTEXT, privbuf,
            variant->classic_priv_len)
        || !ossl_DER_w_uint32(&pkt, DER_NO_CONTEXT, 1)
        || !ossl_DER_w_end_sequence(&pkt, DER_NO_CONTEXT)
        || !WPACKET_get_total_written(&pkt, out_len)
        || !WPACKET_finish(&pkt)
        || !ossl_assert(*out_len == len)) {
        WPACKET_cleanup(&pkt);
        goto err;
    }
    return 1;
err:
    OPENSSL_clear_free(*out, len);
    *out = NULL;
    return 0;
}

/**
 * @brief Encode the private EC component as ECPrivateKey DER.
 * @param variant the composite variant, giving the curve
 * @param pkey the EC key
 * @param out receives a newly allocated buffer, NULL on failure
 * @param out_len receives the length in bytes of *out
 * @returns 1 on success, 0 on failure
 */
static int ec_priv_encode(const ML_KEM_COMPOSITE_VARIANT *variant,
    const EVP_PKEY *pkey, unsigned char **out, size_t *out_len)
{
    unsigned char privbuf[66];
    BIGNUM *priv = BN_secure_new();
    int ret;

    ret = priv != NULL
        && ossl_assert(variant->classic_priv_len <= sizeof(privbuf))
        && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv)
        && BN_bn2binpad(priv, privbuf, (int)variant->classic_priv_len) > 0
        && ec_priv_der_encode(variant, privbuf, out, out_len);
    OPENSSL_cleanse(privbuf, sizeof(privbuf));
    BN_clear_free(priv);
    return ret;
}

/**
 * @brief Decode the private EC component from ECPrivateKey DER.
 *
 * The only accepted input is the encoding made by ec_priv_der_encode() for the
 * curve of the variant, with a private value that is valid for that curve.
 * @param key the composite key supplying the variant, library context and
 * property query
 * @param buf the encoded key
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL on failure
 */
static EVP_PKEY *ec_priv_decode(const ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *buf, size_t buf_len)
{
    const ML_KEM_COMPOSITE_VARIANT *variant = key->variant;
    const unsigned char *privbuf = buf + EC_PRIV_HEADER_LEN;
    unsigned char *enc = NULL;
    size_t enc_len = 0;
    BIGNUM *priv = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY *pkey = NULL;
    int ok;

    if (buf_len != EC_PRIV_HEADER_LEN + variant->classic_priv_len + 2 + variant->ec_curve_oid_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        return NULL;
    }
    if (!ec_priv_der_encode(variant, privbuf, &enc, &enc_len))
        return NULL;
    ok = enc_len == buf_len && CRYPTO_memcmp(enc, buf, buf_len) == 0;
    OPENSSL_clear_free(enc, enc_len);
    if (!ok) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        return NULL;
    }

    if ((priv = BN_secure_new()) == NULL
        || BN_bin2bn(privbuf, (int)variant->classic_priv_len, priv) == NULL
        || (bld = OSSL_PARAM_BLD_new()) == NULL
        || !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
            variant->ec_curve, 0)
        || !OSSL_PARAM_BLD_push_BN_pad(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv,
            variant->classic_priv_len)
        || (params = OSSL_PARAM_BLD_to_param(bld)) == NULL)
        goto end;
    pkey = classic_fromdata(key, EVP_PKEY_KEYPAIR, params);
    if (pkey != NULL
        && !evp_keymgmt_validate(pkey->keymgmt, pkey->keydata,
            OSSL_KEYMGMT_SELECT_PRIVATE_KEY, OSSL_KEYMGMT_VALIDATE_FULL_CHECK)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
end:
    OSSL_PARAM_clear_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(priv);
    return pkey;
}

int ossl_ml_kem_composite_classic_pub_encode(const ML_KEM_COMPOSITE_VARIANT *variant,
    const EVP_PKEY *pkey, unsigned char **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;

    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP)
        return rsa_encode(pkey, 0, out, out_len);

    /* The ciphertext is a public key, so both have the same length */
    if ((*out = OPENSSL_malloc(variant->classic_ct_len)) == NULL)
        return 0;
    if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
            *out, variant->classic_ct_len, out_len)
        || *out_len != variant->classic_ct_len) {
        OPENSSL_free(*out);
        *out = NULL;
        *out_len = 0;
        return 0;
    }
    return 1;
}

EVP_PKEY *ossl_ml_kem_composite_classic_pub_decode(const ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *buf, size_t buf_len)
{
    const ML_KEM_COMPOSITE_VARIANT *variant = key->variant;
    OSSL_PARAM params[3], *p = params;

    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP)
        return rsa_decode(key, 0, buf, buf_len);

    if (buf_len != variant->classic_ct_len
        || (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_ECDH
            && buf[0] != 0x04)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        return NULL;
    }
    if (variant->ec_curve != NULL)
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
            (char *)variant->ec_curve, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
        (void *)buf, buf_len);
    *p = OSSL_PARAM_construct_end();
    return classic_fromdata(key, EVP_PKEY_PUBLIC_KEY, params);
}

/**
 * @brief Encode the classical private key to its raw wire format.
 *
 *   RSA:  RSAPrivateKey DER (PKCS#1)
 *   EC:   ECPrivateKey DER with namedCurve, without publicKey (RFC 5915)
 *   ECX:  raw private key (RFC 7748)
 *
 * @param variant the composite variant the key belongs to
 * @param pkey the classical key
 * @param out receives a newly allocated buffer, NULL on failure; free with
 * OPENSSL_clear_free()
 * @param out_len receives the length in bytes of *out
 * @returns 1 on success, 0 on failure
 */
static int classic_priv_encode(const ML_KEM_COMPOSITE_VARIANT *variant,
    const EVP_PKEY *pkey, unsigned char **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;

    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP)
        return rsa_encode(pkey, 1, out, out_len);
    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_ECDH)
        return ec_priv_encode(variant, pkey, out, out_len);

    if ((*out = OPENSSL_malloc(variant->classic_priv_len)) == NULL)
        return 0;
    if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
            *out, variant->classic_priv_len, out_len)
        || *out_len != variant->classic_priv_len) {
        OPENSSL_clear_free(*out, variant->classic_priv_len);
        *out = NULL;
        *out_len = 0;
        return 0;
    }
    return 1;
}

/**
 * @brief Decode the classical private key from its raw wire format, the
 * inverse of classic_priv_encode().
 * @param key the composite key supplying the variant, library context and
 * property query
 * @param buf the encoded private key
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL on failure
 */
static EVP_PKEY *classic_priv_decode(const ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *buf, size_t buf_len)
{
    const ML_KEM_COMPOSITE_VARIANT *variant = key->variant;
    OSSL_PARAM params[2];

    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP)
        return rsa_decode(key, 1, buf, buf_len);
    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_ECDH)
        return ec_priv_decode(key, buf, buf_len);

    if (buf_len != variant->classic_priv_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return NULL;
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
        (void *)buf, buf_len);
    params[1] = OSSL_PARAM_construct_end();
    return classic_fromdata(key, EVP_PKEY_KEYPAIR, params);
}

/**
 * @brief Encode mlkemPK || tradPK or mlkemSeed || tradSK.
 * @param key the key to encode
 * @param is_priv nonzero to encode the private key
 * @param out if not NULL, receives a newly allocated buffer
 * @returns the length in bytes on success, 0 on error
 */
static int ml_kem_composite_encode(const ML_KEM_COMPOSITE_KEY *key, int is_priv,
    unsigned char **out)
{
    const char *pname = is_priv ? OSSL_PKEY_PARAM_ML_KEM_SEED
                                : OSSL_PKEY_PARAM_PUB_KEY;
    unsigned char *classic = NULL, *buf = NULL;
    size_t ml_kem_len, classic_len = 0, total, len = 0;
    int ret = 0;

    ml_kem_len = is_priv ? ML_KEM_SEED_BYTES : key->ml_kem_info->pubkey_bytes;
    if (!(is_priv
                ? classic_priv_encode(key->variant, key->classic_key,
                      &classic, &classic_len)
                : ossl_ml_kem_composite_classic_pub_encode(key->variant,
                      key->classic_key, &classic, &classic_len)))
        return 0;

    total = ml_kem_len + classic_len;
    if ((buf = OPENSSL_malloc(total)) == NULL)
        goto end;
    if (!EVP_PKEY_get_octet_string_param(key->ml_kem_key, pname, buf, ml_kem_len, &len)
        || len != ml_kem_len)
        goto end;
    memcpy(buf + ml_kem_len, classic, classic_len);
    if (out != NULL) {
        *out = buf;
        buf = NULL;
    }
    ret = (int)total;
end:
    OPENSSL_clear_free(buf, total);
    OPENSSL_clear_free(classic, classic_len);
    return ret;
}

int ossl_ml_kem_composite_i2d_pubkey(const ML_KEM_COMPOSITE_KEY *key,
    unsigned char **out)
{
    if (key == NULL || key->ml_kem_key == NULL || key->classic_key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PUBLIC_KEY);
        return 0;
    }
    return ml_kem_composite_encode(key, 0, out);
}

int ossl_ml_kem_composite_i2d_prvkey(const ML_KEM_COMPOSITE_KEY *key,
    unsigned char **out)
{
    if (key == NULL || !key->has_priv) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PRIVATE_KEY);
        return 0;
    }
    return ml_kem_composite_encode(key, 1, out);
}

/**
 * @brief Load both components of an empty composite key.
 * @param key the empty key to load
 * @param is_priv nonzero if buf holds a private key
 * @param buf the encoded key
 * @param buf_len the number of bytes at buf
 * @returns 1 on success, 0 on error
 */
static int ml_kem_composite_decode(ML_KEM_COMPOSITE_KEY *key, int is_priv,
    const unsigned char *buf, size_t buf_len)
{
    size_t ml_kem_len = is_priv ? ML_KEM_SEED_BYTES : key->ml_kem_info->pubkey_bytes;
    EVP_PKEY *ml_kem_key = NULL, *classic_key = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM params[2];

    if (key->ml_kem_key != NULL || key->classic_key != NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_KEY_IMMUTABLE_ONCE_SET);
        return 0;
    }
    if (buf_len <= ml_kem_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return 0;
    }

    params[0] = OSSL_PARAM_construct_octet_string(
        is_priv ? OSSL_PKEY_PARAM_ML_KEM_SEED : OSSL_PKEY_PARAM_PUB_KEY,
        (void *)buf, ml_kem_len);
    params[1] = OSSL_PARAM_construct_end();
    pctx = EVP_PKEY_CTX_new_from_name(key->libctx,
        key->ml_kem_info->algorithm_name, key->propq);
    if (pctx == NULL
        || EVP_PKEY_fromdata_init(pctx) <= 0
        || EVP_PKEY_fromdata(pctx, &ml_kem_key,
               is_priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params)
            <= 0)
        goto err;

    classic_key = is_priv
        ? classic_priv_decode(key, buf + ml_kem_len, buf_len - ml_kem_len)
        : ossl_ml_kem_composite_classic_pub_decode(key, buf + ml_kem_len,
              buf_len - ml_kem_len);
    if (classic_key == NULL)
        goto err;

    EVP_PKEY_CTX_free(pctx);
    key->ml_kem_key = ml_kem_key;
    key->classic_key = classic_key;
    key->has_priv = is_priv;
    return 1;
err:
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(ml_kem_key);
    return 0;
}

int ossl_ml_kem_composite_set_pubkey(ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *pk, size_t pk_len)
{
    return ml_kem_composite_decode(key, 0, pk, pk_len);
}

int ossl_ml_kem_composite_set_prvkey(ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *priv, size_t priv_len)
{
    return ml_kem_composite_decode(key, 1, priv, priv_len);
}

#if !defined(FIPS_MODULE)
int ossl_ml_kem_composite_key_to_text(BIO *out, const ML_KEM_COMPOSITE_KEY *key,
    int selection)
{
    int is_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    int (*print)(BIO *, const EVP_PKEY *, int, ASN1_PCTX *)
        = is_priv ? EVP_PKEY_print_private : EVP_PKEY_print_public;

    if (out == NULL || key == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (key->ml_kem_key == NULL || key->classic_key == NULL
        || (is_priv && !key->has_priv)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    return BIO_printf(out, "Composite %s Key (%s)\n",
               is_priv ? "Private" : "Public", key->variant->name)
        > 0
        && BIO_printf(out, "ML-KEM component:\n") > 0
        && print(out, key->ml_kem_key, 4, NULL) > 0
        && BIO_printf(out, "Classic component:\n") > 0
        && print(out, key->classic_key, 4, NULL) > 0;
}
#endif /* !defined(FIPS_MODULE) */
