/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/bn.h>
#include <openssl/proverr.h>
#include "crypto/ml_dsa.h"
#include "internal/nelem.h"
#include "prov/rfc10073_composite_codecs.h"
#include "prov/ml_dsa_codecs.h"
#include "prov/provider_ctx.h"

#if !defined(OPENSSL_NO_RFC10073_COMPOSITE)

/*
 * The RFC 10073 composite variants, one object each. These are the one place
 * that describes a variant: the keymgmt and signature code take the address of
 * their variant's object, and the decoders find theirs by NID, then read what
 * they need from it.
 *
 * prehash_alg is the hash used for the composite PH(M) step. classic_hash is
 * the hash used by the traditional component signature, which may differ from
 * prehash_alg per RFC 10073 section 6.
 */
const RFC10073_COMPOSITE_VARIANT ossl_rfc10073_composite_variant_mldsa44_rsa2048_pss_sha256 = {
    "ML-DSA-44-RSA2048-PSS-SHA256", NID_ML_DSA_44_RSA2048_PSS_SHA256,
    ossl_der_oid_id_mldsa44_rsa2048_pss_sha256,
    DER_OID_SZ_id_mldsa44_rsa2048_pss_sha256,
    "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", EVP_PKEY_ML_DSA_44,
    RFC10073_COMPOSITE_CLASSIC_RSA_PSS, 2048, NULL,
    "SHA-256", 32, "SHA-256", 32
};

const RFC10073_COMPOSITE_VARIANT ossl_rfc10073_composite_variant_mldsa65_ecdsa_p384_sha512 = {
    "ML-DSA-65-ECDSA-P384-SHA512", NID_ML_DSA_65_ECDSA_P384_SHA512,
    ossl_der_oid_id_mldsa65_ecdsa_p384_sha512,
    DER_OID_SZ_id_mldsa65_ecdsa_p384_sha512,
    "COMPSIG-MLDSA65-ECDSA-P384-SHA512", EVP_PKEY_ML_DSA_65,
    RFC10073_COMPOSITE_CLASSIC_ECDSA, 0, "P-384",
    "SHA-512", 64, "SHA-384", 0 /* ecdsa-with-SHA384 */
};

const RFC10073_COMPOSITE_VARIANT ossl_rfc10073_composite_variant_mldsa87_ecdsa_p384_sha512 = {
    "ML-DSA-87-ECDSA-P384-SHA512", NID_ML_DSA_87_ECDSA_P384_SHA512,
    ossl_der_oid_id_mldsa87_ecdsa_p384_sha512,
    DER_OID_SZ_id_mldsa87_ecdsa_p384_sha512,
    "COMPSIG-MLDSA87-ECDSA-P384-SHA512", EVP_PKEY_ML_DSA_87,
    RFC10073_COMPOSITE_CLASSIC_ECDSA, 0, "P-384",
    "SHA-512", 64, "SHA-384", 0 /* ecdsa-with-SHA384 */
};

const RFC10073_COMPOSITE_VARIANT ossl_rfc10073_composite_variant_mldsa87_rsa4096_pss_sha512 = {
    "ML-DSA-87-RSA4096-PSS-SHA512", NID_ML_DSA_87_RSA4096_PSS_SHA512,
    ossl_der_oid_id_mldsa87_rsa4096_pss_sha512,
    DER_OID_SZ_id_mldsa87_rsa4096_pss_sha512,
    "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", EVP_PKEY_ML_DSA_87,
    RFC10073_COMPOSITE_CLASSIC_RSA_PSS, 4096, NULL,
    "SHA-512", 64, "SHA-384", 48
};

const RFC10073_COMPOSITE_VARIANT ossl_rfc10073_composite_variant_mldsa87_ecdsa_p521_sha512 = {
    "ML-DSA-87-ECDSA-P521-SHA512", NID_ML_DSA_87_ECDSA_P521_SHA512,
    ossl_der_oid_id_mldsa87_ecdsa_p521_sha512,
    DER_OID_SZ_id_mldsa87_ecdsa_p521_sha512,
    "COMPSIG-MLDSA87-ECDSA-P521-SHA512", EVP_PKEY_ML_DSA_87,
    RFC10073_COMPOSITE_CLASSIC_ECDSA, 0, "P-521",
    "SHA-512", 64, "SHA-512", 0 /* ecdsa-with-SHA512 */
};

/* The variants searched by ossl_rfc10073_composite_variant_by_nid() */
static const RFC10073_COMPOSITE_VARIANT *const rfc10073_composite_variants[] = {
    &ossl_rfc10073_composite_variant_mldsa44_rsa2048_pss_sha256,
    &ossl_rfc10073_composite_variant_mldsa65_ecdsa_p384_sha512,
    &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p384_sha512,
    &ossl_rfc10073_composite_variant_mldsa87_rsa4096_pss_sha512,
    &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p521_sha512,
};

const RFC10073_COMPOSITE_VARIANT *ossl_rfc10073_composite_variant_by_nid(int nid)
{
    size_t i;

    for (i = 0; i < OSSL_NELEM(rfc10073_composite_variants); i++) {
        if (rfc10073_composite_variants[i]->nid == nid)
            return rfc10073_composite_variants[i];
    }
    return NULL;
}
/**
 * @brief Encode the classic sub-key public component to its raw wire format
 * (RFC 10073):
 *
 *   RSA:      RSAPublicKey DER (PKCS#1)
 *   EC:       Uncompressed X9.62 point 0x04||x||y
 *
 * On success, *out is a newly-allocated buffer of *out_len bytes.
 * Caller must OPENSSL_free(*out).
 * @param pkey the classic RSA or EC key
 * @param propq property query for the encoder fetch, may be NULL
 * @param out receives the encoding; NULL on failure
 * @param out_len receives the length of the encoding in bytes
 * @returns 1 on success, 0 on failure or unsupported key type
 */
static int rfc10073_composite_encode_classic_pub(const EVP_PKEY *pkey,
    const char *propq,
    unsigned char **out,
    size_t *out_len)
{
    int keytype = EVP_PKEY_get_base_id(pkey);
    OSSL_ENCODER_CTX *ectx;
    size_t len;

    *out = NULL;
    *out_len = 0;

    if (keytype == EVP_PKEY_RSA) {
        ectx = OSSL_ENCODER_CTX_new_for_pkey(
            pkey, OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
            "DER", "type-specific", propq);
        if (ectx == NULL)
            return 0;
        if (!OSSL_ENCODER_to_data(ectx, out, out_len))
            *out = NULL;
        OSSL_ENCODER_CTX_free(ectx);
    } else if (keytype == EVP_PKEY_EC) {
        /* Uncompressed point: 0x04 || x || y */
        if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                NULL, 0, &len))
            return 0;
        *out = OPENSSL_malloc(len);
        if (*out == NULL)
            return 0;
        if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                *out, len, out_len)) {
            OPENSSL_free(*out);
            *out = NULL;
        }
    } else {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_SUPPORTED,
            "unsupported classic key type %d", keytype);
        return 0;
    }

    return *out != NULL;
}

/**
 * @brief Encode the classic sub-key private component to its raw wire format:
 *
 *   RSA:      RSAPrivateKey DER (PKCS#1)
 *   EC:       ECPrivateKey DER with NamedCurve (RFC5915)
 *
 * On success, *out is a newly-allocated buffer of *out_len bytes.
 * Caller must OPENSSL_clear_free(*out, *out_len).
 * @param pkey the classic RSA or EC key
 * @param propq property query for the encoder fetch, may be NULL
 * @param out receives the encoding; NULL on failure
 * @param out_len receives the length of the encoding in bytes
 * @returns 1 on success, 0 on failure or unsupported key type
 */
static int rfc10073_composite_encode_classic_priv(const EVP_PKEY *pkey,
    const char *propq,
    unsigned char **out,
    size_t *out_len)
{
    int keytype = EVP_PKEY_get_base_id(pkey);
    OSSL_ENCODER_CTX *ectx;

    *out = NULL;
    *out_len = 0;

    if (keytype == EVP_PKEY_RSA) {
        ectx = OSSL_ENCODER_CTX_new_for_pkey(
            pkey, OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
            "DER", "type-specific", propq);
        if (ectx == NULL)
            return 0;
        if (!OSSL_ENCODER_to_data(ectx, out, out_len))
            *out = NULL;
        OSSL_ENCODER_CTX_free(ectx);
    } else if (keytype == EVP_PKEY_EC) {
        /*
         * ECPrivateKey DER (RFC5915) with NamedCurve but WITHOUT publicKey,
         * per RFC 10073 section 4:
         *   "The private key MUST be encoded as ECPrivateKey specified in
         *    [RFC5915] with the 'NamedCurve' parameter set to the OID of
         *    the curve, but without the 'publicKey' field."
         */
        int include_pub = 0;
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC,
                &include_pub),
            OSSL_PARAM_construct_end()
        };
        EVP_PKEY *ec_copy = EVP_PKEY_dup((EVP_PKEY *)pkey);

        if (ec_copy == NULL)
            return 0;
        if (!EVP_PKEY_set_params(ec_copy, params)) {
            EVP_PKEY_free(ec_copy);
            return 0;
        }
        ectx = OSSL_ENCODER_CTX_new_for_pkey(
            ec_copy, OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
            "DER", "type-specific", propq);
        if (ectx != NULL) {
            if (!OSSL_ENCODER_to_data(ectx, out, out_len))
                *out = NULL;
            OSSL_ENCODER_CTX_free(ectx);
        }
        EVP_PKEY_free(ec_copy);
    } else {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_SUPPORTED,
            "unsupported classic key type %d", keytype);
        return 0;
    }

    return *out != NULL;
}

/*
 * Encode the composite public key: mldsaPK || tradPK
 * Returns total byte length (>0) on success, 0 on error.
 * If |out| is NULL, only the length is computed (no allocation).
 */
int ossl_rfc10073_composite_i2d_pubkey(const RFC10073_COMPOSITE_KEY *key, unsigned char **out)
{
    const ML_DSA_PARAMS *kp;
    const uint8_t *ml_dsa_pub;
    unsigned char *classic_pub = NULL;
    size_t classic_pub_len = 0;
    int total, ret = 0;

    if (key == NULL || key->classic_key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PUBLIC_KEY);
        return 0;
    }

    kp = ossl_ml_dsa_key_params(key->ml_dsa_key);
    ml_dsa_pub = ossl_ml_dsa_key_get_pub(key->ml_dsa_key);
    if (ml_dsa_pub == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PUBLIC_KEY);
        return 0;
    }

    if (!rfc10073_composite_encode_classic_pub(key->classic_key, key->propq,
            &classic_pub, &classic_pub_len))
        return 0;

    total = (int)(kp->pk_len + classic_pub_len);

    if (out != NULL) {
        *out = OPENSSL_malloc((size_t)total);
        if (*out == NULL)
            goto done;
        memcpy(*out, ml_dsa_pub, kp->pk_len);
        memcpy(*out + kp->pk_len, classic_pub, classic_pub_len);
    }

    ret = total;
done:
    OPENSSL_free(classic_pub);
    return ret;
}

/*
 * Encode the composite private key: mldsaSeed[32] || tradSK
 * Returns total byte length (>0) on success, 0 on error.
 * If |out| is NULL, only the length is computed (no allocation).
 */
int ossl_rfc10073_composite_i2d_prvkey(const RFC10073_COMPOSITE_KEY *key, unsigned char **out)
{
    const uint8_t *seed;
    unsigned char *classic_priv = NULL;
    size_t classic_priv_len = 0;
    int total, ret = 0;

    if (key == NULL || key->classic_key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PRIVATE_KEY);
        return 0;
    }

    seed = ossl_ml_dsa_key_get_seed(key->ml_dsa_key);
    if (seed == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PRIVATE_KEY);
        return 0;
    }

    if (!rfc10073_composite_encode_classic_priv(key->classic_key, key->propq,
            &classic_priv, &classic_priv_len))
        return 0;

    total = (int)(ML_DSA_SEED_BYTES + classic_priv_len);

    if (out != NULL) {
        *out = OPENSSL_malloc((size_t)total);
        if (*out == NULL)
            goto done;
        memcpy(*out, seed, ML_DSA_SEED_BYTES);
        memcpy(*out + ML_DSA_SEED_BYTES, classic_priv, classic_priv_len);
    }

    ret = total;
done:
    OPENSSL_clear_free(classic_priv, classic_priv_len);
    return ret;
}

/*
 * Print a human-readable description of a composite key to |out|.
 */
int ossl_rfc10073_composite_key_to_text(BIO *out, const RFC10073_COMPOSITE_KEY *key,
    int selection)
{
    const ML_DSA_PARAMS *kp;
    int is_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    int ret = 0;

    if (out == NULL || key == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    kp = ossl_ml_dsa_key_params(key->ml_dsa_key);

    if (BIO_printf(out, "Composite %s Key (%s)\n",
            is_priv ? "Private" : "Public",
            kp != NULL ? kp->alg : "unknown")
        <= 0)
        return 0;

    /* ML-DSA component */
    if (BIO_printf(out, "ML-DSA component:\n") <= 0)
        return 0;
    if (!ossl_ml_dsa_key_to_text(out, key->ml_dsa_key, selection))
        return 0;

    /* Classic component */
    if (BIO_printf(out, "Classic component:\n") <= 0)
        return 0;
    if (key->classic_key == NULL) {
        if (BIO_printf(out, "    (none)\n") <= 0)
            return 0;
    } else {
        if (is_priv)
            ret = EVP_PKEY_print_private(out, key->classic_key, 4, NULL);
        else
            ret = EVP_PKEY_print_public(out, key->classic_key, 4, NULL);
        if (ret <= 0)
            return 0;
    }

    return 1;
}

/**
 * @brief Compare EC group names, resolving NIST aliases (e.g. "P-256") to
 * their canonical NID.
 * @param grp the group name of the decoded key
 * @param ec_curve the expected curve name
 * @returns 1 if both names resolve to the same known NID, 0 otherwise
 */
static int rfc10073_composite_ec_curve_matches(const char *grp, const char *ec_curve)
{
    int actual_nid = OBJ_txt2nid(grp);
    int expected_nid = EC_curve_nist2nid(ec_curve);

    if (expected_nid == NID_undef)
        expected_nid = OBJ_txt2nid(ec_curve);
    return actual_nid != NID_undef && actual_nid == expected_nid;
}

/**
 * @brief Bind the decoded classic component's actual parameters to the
 * composite variant.
 *
 * RSA keys are checked for modulus size, EC keys for curve; other
 * algorithms are not checked.
 * @param pkey the decoded classic key
 * @param variant the composite variant the key must match
 * @returns 1 if the parameters match, 0 otherwise
 */
static int rfc10073_composite_codecs_check_classic_params(EVP_PKEY *pkey,
    const RFC10073_COMPOSITE_VARIANT *variant)
{
    if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_RSA_PSS) {
        if (EVP_PKEY_get_bits(pkey) != variant->classic_bits) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return 0;
        }
    } else if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_ECDSA) {
        char grp[80];
        size_t grplen = 0;

        if (!EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                grp, sizeof(grp), &grplen)
            || !rfc10073_composite_ec_curve_matches(grp, variant->ec_curve)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_CURVE);
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Read a strict DER length: definite, and in its minimal form.
 * @param p in/out cursor, advanced past the length octets
 * @param end the end of the available data
 * @param len receives the decoded length, which is guaranteed to fit in the
 * data remaining after the length octets
 * @returns 1 on success, 0 on indefinite, non-minimal or truncated lengths
 */
static int rfc10073_composite_der_len(const unsigned char **p,
    const unsigned char *end, size_t *len)
{
    size_t l = 0;
    int nb;

    if (*p >= end)
        return 0;
    if ((**p & 0x80) == 0) {
        l = *(*p)++;
    } else {
        nb = *(*p)++ & 0x7f;
        /* nb == 0 is the indefinite form, which DER forbids */
        if (nb == 0 || nb > 2 || end - *p < nb || **p == 0)
            return 0;
        while (nb--)
            l = (l << 8) | *(*p)++;
        /* lengths below 128 must use the short form */
        if (l < 0x80)
            return 0;
    }
    if ((size_t)(end - *p) < l)
        return 0;
    *len = l;
    return 1;
}

/**
 * @brief Extract the privateKey OCTET STRING content from a canonical
 * ECPrivateKey (RFC 5915) as required by RFC 10073.
 *
 * The only accepted structure is strict DER with exactly these fields, and
 * nothing after them:
 *
 *   SEQUENCE { INTEGER 1, OCTET STRING privateKey,
 *              [0] { OBJECT IDENTIFIER namedCurve } }
 *
 * A publicKey field, trailing data and non-minimal or indefinite lengths are
 * all rejected.
 * @param buf the DER-encoded ECPrivateKey
 * @param buf_len the number of bytes available at buf
 * @param priv_len receives the length in bytes of the privateKey content
 * @returns a pointer into buf at the privateKey content, or NULL if the
 * encoding is not in the canonical form
 */
static const unsigned char *rfc5915_extract_privkey(const unsigned char *buf,
    size_t buf_len, size_t *priv_len)
{
    const unsigned char *p = buf;
    const unsigned char *end = buf + buf_len;
    const unsigned char *priv;
    size_t len, key_len;

    /* SEQUENCE spanning the whole input */
    if (p >= end || *p++ != 0x30
        || !rfc10073_composite_der_len(&p, end, &len)
        || (size_t)(end - p) != len)
        return NULL;

    /* version: 02 01 01 */
    if (end - p < 3 || p[0] != 0x02 || p[1] != 0x01 || p[2] != 0x01)
        return NULL;
    p += 3;

    /* privateKey OCTET STRING */
    if (p >= end || *p++ != 0x04
        || !rfc10073_composite_der_len(&p, end, &key_len)
        || key_len == 0)
        return NULL;
    priv = p;
    p += key_len;

    /* parameters [0] holding a single OID, which must end the structure */
    if (p >= end || *p++ != 0xa0
        || !rfc10073_composite_der_len(&p, end, &len)
        || (size_t)(end - p) != len)
        return NULL;
    if (p >= end || *p++ != 0x06
        || !rfc10073_composite_der_len(&p, end, &len)
        || len == 0 || (size_t)(end - p) != len)
        return NULL;

    *priv_len = key_len;
    return priv;
}

/**
 * @brief Import an EC private key from its canonical RFC 5915 encoding using
 * the given library context and property query.
 *
 * Unlike the stock type-specific decoder, which derives a missing public key
 * through the default library context, this imports the private scalar
 * through libctx, so it works when only libctx has providers loaded. The
 * encoding must be exactly the canonical form RFC 10073 requires:
 * SEQUENCE { INTEGER 1, OCTET STRING privateKey, [0] { namedCurve OID } }, in
 * strict DER with no publicKey field and no trailing data. The curve is taken
 * from ec_curve, and the caller is responsible for checking that it matches
 * the curve in the encoding (for example by re-encoding and comparing).
 * @param libctx the library context
 * @param propq the property query string, may be NULL
 * @param ec_curve the curve name, for example "P-256"
 * @param buf the DER-encoded ECPrivateKey
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL if the encoding is not canonical or
 * the import fails
 */
static EVP_PKEY *rfc10073_composite_ec_priv_from_der(OSSL_LIB_CTX *libctx,
    const char *propq, const char *ec_curve,
    const unsigned char *buf, size_t buf_len)
{
    const unsigned char *priv_bytes;
    size_t priv_len;
    BIGNUM *priv_bn;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *built = NULL;
    EVP_PKEY_CTX *pctx;
    EVP_PKEY *pkey = NULL;

    priv_bytes = rfc5915_extract_privkey(buf, buf_len, &priv_len);
    if (priv_bytes == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        return NULL;
    }

    priv_bn = BN_bin2bn(priv_bytes, (int)priv_len, NULL);
    bld = priv_bn != NULL ? OSSL_PARAM_BLD_new() : NULL;
    if (bld == NULL
        || !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
            ec_curve, 0)
        || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv_bn)
        || (built = OSSL_PARAM_BLD_to_param(bld)) == NULL) {
        OSSL_PARAM_BLD_free(bld);
        BN_clear_free(priv_bn);
        return NULL;
    }
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(priv_bn);

    pctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", propq);
    if (pctx == NULL) {
        OSSL_PARAM_free(built);
        return NULL;
    }
    if (EVP_PKEY_fromdata_init(pctx) <= 0
        || EVP_PKEY_fromdata(pctx, &pkey,
               OSSL_KEYMGMT_SELECT_PRIVATE_KEY
                   | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
               built)
            <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(built);
    return pkey;
}

/**
 * @brief Require that buf is the unique canonical encoding of the classic key.
 *
 * The key is re-encoded with the same encoder used for output and the result
 * must match buf byte for byte. This rejects trailing data, BER or
 * non-minimal lengths, and ECPrivateKey structures that carry a publicKey or
 * lack the NamedCurve parameters. EC public points must also start with 0x04,
 * so compressed and hybrid forms are rejected.
 * @param pkey the decoded classic key
 * @param propq property query for the re-encode, may be NULL
 * @param is_priv nonzero if buf is a private key encoding
 * @param buf the bytes that were decoded
 * @param buf_len the number of bytes at buf
 * @returns 1 if buf is canonical, 0 otherwise
 */
static int rfc10073_composite_codecs_is_canonical(const EVP_PKEY *pkey,
    const char *propq,
    int is_priv,
    const unsigned char *buf,
    size_t buf_len)
{
    unsigned char *enc = NULL;
    size_t enc_len = 0;
    int ok;

    if (!is_priv && EVP_PKEY_get_base_id(pkey) == EVP_PKEY_EC
        && (buf_len == 0 || buf[0] != 0x04)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        return 0;
    }

    ok = is_priv ? rfc10073_composite_encode_classic_priv(pkey, propq, &enc, &enc_len)
                 : rfc10073_composite_encode_classic_pub(pkey, propq, &enc, &enc_len);
    ok = ok && enc_len == buf_len && CRYPTO_memcmp(enc, buf, buf_len) == 0;
    if (is_priv)
        OPENSSL_clear_free(enc, enc_len);
    else
        OPENSSL_free(enc);
    if (!ok)
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
    return ok;
}

/**
 * @brief Decode the classic sub-key from its raw wire format.
 *
 * Used by ossl_rfc10073_composite_d2i_pubkey() and ossl_rfc10073_composite_d2i_prvkey().
 * RSA is RSAPublicKey DER (PKCS#1); EC is an uncompressed X9.62 point on
 * the curve of the variant. The decoded key must satisfy
 * rfc10073_composite_codecs_check_classic_params().
 * @param libctx the library context
 * @param propq the property query for fetches, may be NULL
 * @param variant the composite variant the key belongs to
 * @param buf the encoded public key
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL on failure
 */
static EVP_PKEY *rfc10073_composite_codecs_decode_classic_pub(OSSL_LIB_CTX *libctx,
    const char *propq,
    const RFC10073_COMPOSITE_VARIANT *variant,
    const unsigned char *buf,
    size_t buf_len)
{
    EVP_PKEY *pkey = NULL;
    const unsigned char *ptr = buf;
    size_t ptrlen = buf_len;
    OSSL_DECODER_CTX *dctx;
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *pctx;

    if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_RSA_PSS) {
        dctx = OSSL_DECODER_CTX_new_for_pkey(
            &pkey, "DER", "type-specific", "RSA",
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY, libctx, propq);
        if (dctx == NULL)
            return NULL;
        if (!OSSL_DECODER_from_data(dctx, &ptr, &ptrlen) || ptrlen != 0) {
            EVP_PKEY_free(pkey);
            pkey = NULL;
        }
        OSSL_DECODER_CTX_free(dctx);
    } else if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_ECDSA) {
        params[0] = OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_GROUP_NAME, (char *)variant->ec_curve, 0);
        params[1] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, (void *)buf, buf_len);
        params[2] = OSSL_PARAM_construct_end();
        pctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", propq);
        if (pctx == NULL)
            return NULL;
        if (EVP_PKEY_fromdata_init(pctx) <= 0
            || EVP_PKEY_fromdata(pctx, &pkey,
                   EVP_PKEY_PUBLIC_KEY, params)
                <= 0)
            pkey = NULL;
        EVP_PKEY_CTX_free(pctx);
    }
    if (pkey != NULL
        && (!rfc10073_composite_codecs_check_classic_params(pkey, variant)
            || !rfc10073_composite_codecs_is_canonical(pkey, propq, 0, buf, buf_len))) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    return pkey;
}

/**
 * @brief Decode the classic sub-key private component from its raw wire
 * format.
 *
 * Both RSA and EC use type-specific DER (RSAPrivateKey, ECPrivateKey). The
 * decoded key must satisfy rfc10073_composite_codecs_check_classic_params().
 * @param libctx the library context
 * @param propq the property query for fetches, may be NULL
 * @param variant the composite variant the key belongs to
 * @param buf the encoded private key
 * @param buf_len the number of bytes at buf
 * @returns a newly allocated key, or NULL on failure
 */
static EVP_PKEY *rfc10073_composite_codecs_decode_classic_priv(OSSL_LIB_CTX *libctx,
    const char *propq,
    const RFC10073_COMPOSITE_VARIANT *variant,
    const unsigned char *buf,
    size_t buf_len)
{
    EVP_PKEY *pkey = NULL;
    const unsigned char *ptr = buf;
    size_t ptrlen = buf_len;
    OSSL_DECODER_CTX *dctx;

    if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_RSA_PSS) {
        dctx = OSSL_DECODER_CTX_new_for_pkey(
            &pkey, "DER", "type-specific", "RSA",
            OSSL_KEYMGMT_SELECT_PRIVATE_KEY, libctx, propq);
        if (dctx == NULL)
            return NULL;
        if (!OSSL_DECODER_from_data(dctx, &ptr, &ptrlen) || ptrlen != 0) {
            EVP_PKEY_free(pkey);
            pkey = NULL;
        }
        OSSL_DECODER_CTX_free(dctx);
    } else if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_ECDSA) {
        /*
         * RFC 10073 forbids the publicKey field. The d2i_ECPrivateKey() derives
         * the public key, using the default library context for its random
         * blinding. That fails when the default context has no DRBG (for
         * example, only libctx has providers loaded), so the fallback below
         * (rfc10073_composite_ec_priv_from_der()) imports the scalar through libctx instead.
         */
        ERR_set_mark();
        dctx = OSSL_DECODER_CTX_new_for_pkey(
            &pkey, "DER", "type-specific", "EC",
            OSSL_KEYMGMT_SELECT_PRIVATE_KEY, libctx, propq);
        if (dctx != NULL) {
            if (!OSSL_DECODER_from_data(dctx, &ptr, &ptrlen) || ptrlen != 0) {
                EVP_PKEY_free(pkey);
                pkey = NULL;
            }
            OSSL_DECODER_CTX_free(dctx);
        }
        /*
         * TODO: d2i_ECPrivateKey() should use the provider's library context.
         * Once that is fixed in EC, remove this fallback along with
         * rfc10073_composite_ec_priv_from_der(), rfc5915_extract_privkey() and
         * rfc10073_composite_der_len().
         */
        if (pkey == NULL)
            pkey = rfc10073_composite_ec_priv_from_der(libctx, propq,
                variant->ec_curve, buf, buf_len);
        if (pkey != NULL)
            ERR_pop_to_mark();
        else
            ERR_clear_last_mark();
    }
    if (pkey != NULL
        && (!rfc10073_composite_codecs_check_classic_params(pkey, variant)
            || !rfc10073_composite_codecs_is_canonical(pkey, propq, 1, buf, buf_len))) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    return pkey;
}

EVP_PKEY *ossl_rfc10073_composite_classic_decode(OSSL_LIB_CTX *libctx,
    const char *propq, const RFC10073_COMPOSITE_VARIANT *variant,
    int include_priv, const unsigned char *buf, size_t buf_len)
{
    if (variant == NULL)
        return NULL;
    if (include_priv)
        return rfc10073_composite_codecs_decode_classic_priv(libctx, propq,
            variant, buf, buf_len);
    return rfc10073_composite_codecs_decode_classic_pub(libctx, propq,
        variant, buf, buf_len);
}

int ossl_rfc10073_composite_classic_encode(const EVP_PKEY *pkey,
    const char *propq, int include_priv,
    unsigned char **out, size_t *out_len)
{
    if (include_priv)
        return rfc10073_composite_encode_classic_priv(pkey, propq, out, out_len);
    return rfc10073_composite_encode_classic_pub(pkey, propq, out, out_len);
}

RFC10073_COMPOSITE_KEY *ossl_rfc10073_composite_d2i_pubkey(const unsigned char *pk,
    int pk_len,
    const RFC10073_COMPOSITE_VARIANT *variant,
    PROV_CTX *provctx,
    const char *propq)
{
    OSSL_LIB_CTX *libctx = PROV_LIBCTX_OF(provctx);
    const ML_DSA_PARAMS *kp;
    RFC10073_COMPOSITE_KEY *key;
    size_t ml_dsa_len;

    if (pk == NULL || pk_len <= 0 || variant == NULL)
        return NULL;

    key = ossl_prov_rfc10073_composite_new(provctx, propq, variant);
    if (key == NULL)
        return NULL;

    kp = ossl_ml_dsa_key_params(key->ml_dsa_key);
    if (kp == NULL)
        goto err;

    ml_dsa_len = kp->pk_len;
    if ((size_t)pk_len <= ml_dsa_len)
        goto err;

    if (!ossl_ml_dsa_pk_decode(key->ml_dsa_key, pk, ml_dsa_len)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        goto err;
    }

    key->classic_key = rfc10073_composite_codecs_decode_classic_pub(
        libctx, propq, variant,
        pk + ml_dsa_len, (size_t)pk_len - ml_dsa_len);
    if (key->classic_key == NULL)
        goto err;

    return key;

err:
    ossl_rfc10073_composite_key_free(key);
    return NULL;
}

RFC10073_COMPOSITE_KEY *ossl_rfc10073_composite_d2i_prvkey(const unsigned char *priv,
    int priv_len,
    const RFC10073_COMPOSITE_VARIANT *variant,
    PROV_CTX *provctx,
    const char *propq)
{
    OSSL_LIB_CTX *libctx = PROV_LIBCTX_OF(provctx);
    RFC10073_COMPOSITE_KEY *key;

    if (priv == NULL || priv_len <= ML_DSA_SEED_BYTES || variant == NULL)
        return NULL;

    key = ossl_prov_rfc10073_composite_new(provctx, propq, variant);
    if (key == NULL)
        return NULL;

    /* Load the 32-byte seed and derive the full ML-DSA key pair */
    if (!ossl_ml_dsa_set_prekey(key->ml_dsa_key, 0, 0,
            priv, ML_DSA_SEED_BYTES, NULL, 0)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        goto err;
    }
    if (!ossl_ml_dsa_generate_key(key->ml_dsa_key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GENERATE_KEY);
        goto err;
    }

    key->classic_key = rfc10073_composite_codecs_decode_classic_priv(
        libctx, propq, variant,
        priv + ML_DSA_SEED_BYTES,
        (size_t)priv_len - ML_DSA_SEED_BYTES);
    if (key->classic_key == NULL)
        goto err;

    return key;

err:
    ossl_rfc10073_composite_key_free(key);
    return NULL;
}

#endif /* !defined(OPENSSL_NO_RFC10073_COMPOSITE) */
