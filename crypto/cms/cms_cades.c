/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/cryptlib.h"
#include <openssl/err.h>
#include <openssl/cms.h>
#include <openssl/ts.h>
#include <openssl/posix_time.h>
#include "internal/sizes.h"
#include "crypto/x509.h"
#include "cms_local.h"

#ifndef OPENSSL_NO_TS

/* CAdES services */

/* extract the time of stamping from a parsed timestamp token */
static int cms_cades_get_time(TS_TST_INFO *tst_info, time_t *stamp_time)
{
    const ASN1_GENERALIZEDTIME *atime;
    struct tm tm;

    atime = TS_TST_INFO_get_time(tst_info);
    if (atime == NULL) {
        ERR_raise(ERR_LIB_CMS, CMS_R_DECODE_ERROR);
        return 0;
    }

    if (!ASN1_TIME_to_tm(atime, &tm)) {
        ERR_raise(ERR_LIB_CMS, CMS_R_DECODE_ERROR);
        return 0;
    }

    /*
     * ASN1_TIME_to_tm() yields a struct tm expressed in UTC; convert to
     * time_t directly via OPENSSL_timegm() to avoid a timezone-dependent
     * result.
     */
    if (!OPENSSL_timegm(&tm, stamp_time)) {
        ERR_raise(ERR_LIB_CMS, CMS_R_DECODE_ERROR);
        return 0;
    }

    return 1;
}

/* fetch the digest algorithm used for the token's message imprint */
static EVP_MD *cms_cades_get_md(TS_TST_INFO *tst_info, const CMS_CTX *ctx)
{
    TS_MSG_IMPRINT *msg_imprint;
    X509_ALGOR *alg;
    char name[OSSL_MAX_NAME_SIZE];

    msg_imprint = TS_TST_INFO_get_msg_imprint(tst_info);
    if (msg_imprint == NULL) {
        ERR_raise(ERR_LIB_CMS, CMS_R_DECODE_ERROR);
        return NULL;
    }
    alg = TS_MSG_IMPRINT_get_algo(msg_imprint);
    if (alg == NULL) {
        ERR_raise(ERR_LIB_CMS, CMS_R_DECODE_ERROR);
        return NULL;
    }

    OBJ_obj2txt(name, sizeof(name), alg->algorithm, 0);
    return EVP_MD_fetch(ossl_cms_ctx_get0_libctx(ctx), name,
        ossl_cms_ctx_get0_propq(ctx));
}

/*
 * The Timestamp Token comes inside a (unsigned) X509 attribute of SignerInfo.
 *
 * The token is in PKCS7 format and needs to be converted from its still
 * encoded form. Unlike a timestamp over the content, the
 * SignatureTimestampToken is a timestamp over the signature, such that
 * it can be proven that the signing took place at or before the time
 * of the timestamp. The signature is provided as "os".
 */
int ossl_cms_handle_CAdES_SignatureTimestampToken(X509_ATTRIBUTE *tsattr,
    X509_STORE *store, STACK_OF(X509) *untrusted, ASN1_OCTET_STRING *os,
    time_t *stamp_time, const CMS_CTX *ctx)
{
    int ret = 0, f = 0;
    TS_VERIFY_CTX *verify_ctx = NULL;
    const ASN1_TYPE *type;
    const ASN1_OCTET_STRING *str;
    PKCS7 *token = NULL;
    TS_TST_INFO *tst_info = NULL;
    EVP_MD *md = NULL;
    unsigned char *imprint = NULL;
    unsigned int imprint_len;
    int md_size;

    if (store == NULL) {
        /*
         * CMS_verify() explicitly allows a NULL store (see its man page),
         * but a timeStampToken cannot be verified without a trust anchor.
         * Fail cleanly rather than crash further below.
         */
        ERR_raise(ERR_LIB_CMS, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    /*
     * The timeStampToken attribute must carry exactly one value, and that
     * value must be a SEQUENCE (the DER encoding of the embedded PKCS7
     * token); reject anything else outright instead of passing an
     * unvalidated tag/type through to ASN1_item_unpack().
     */
    if (X509_ATTRIBUTE_count(tsattr) != 1) {
        ERR_raise(ERR_LIB_CMS, CMS_R_ATTRIBUTE_ERROR);
        return 0;
    }
    type = X509_ATTRIBUTE_get0_type(tsattr, 0);
    if (type == NULL || ASN1_TYPE_get(type) != V_ASN1_SEQUENCE) {
        ERR_raise(ERR_LIB_CMS, CMS_R_ATTRIBUTE_ERROR);
        return 0;
    }
    str = X509_ATTRIBUTE_get0_data(tsattr, 0, V_ASN1_SEQUENCE, NULL);
    if (str == NULL) {
        ERR_raise(ERR_LIB_CMS, CMS_R_ATTRIBUTE_ERROR);
        return 0;
    }
    token = ASN1_item_unpack(str, ASN1_ITEM_rptr(PKCS7));
    if (token == NULL) {
        ERR_raise(ERR_LIB_CMS, CMS_R_DECODE_ERROR);
        return 0;
    }

    tst_info = PKCS7_to_TS_TST_INFO(token);
    if (tst_info == NULL) {
        ERR_raise(ERR_LIB_CMS, CMS_R_DECODE_ERROR);
        goto err;
    }

    f = TS_VFY_VERSION | TS_VFY_SIGNER;

    verify_ctx = TS_VERIFY_CTX_new();
    if (verify_ctx == NULL)
        goto err;

    if (!cms_cades_get_time(tst_info, stamp_time))
        goto err;

    f |= TS_VFY_IMPRINT;

    md = cms_cades_get_md(tst_info, ctx);
    if (md == NULL)
        goto err;

    md_size = EVP_MD_get_size(md);
    if (md_size <= 0) {
        ERR_raise(ERR_LIB_CMS, CMS_R_CERTIFICATE_VERIFY_ERROR);
        goto err;
    }
    if ((imprint = OPENSSL_malloc((size_t)md_size)) == NULL)
        goto err;

    if (!EVP_Digest(os->data, os->length, imprint, &imprint_len, md, NULL))
        goto err;

    TS_VERIFY_CTX_set0_imprint(verify_ctx, imprint, imprint_len);
    imprint = NULL; /* freed by TS_VERIFY_CTX_free() */

    TS_VERIFY_CTX_add_flags(verify_ctx, f | TS_VFY_SIGNATURE);

    /*
     * Supply untrusted certs for building the TSA signer's chain, in case
     * the token doesn't embed its own cert (RFC 3161 certReq=FALSE default).
     * Hand over an up-ref'd copy, since untrusted is owned by the caller
     * but TS_VERIFY_CTX_set0_certs() takes ownership of the stack given.
     */
    if (untrusted != NULL) {
        STACK_OF(X509) *ts_certs = NULL;

        if (!ossl_x509_add_certs_new(&ts_certs, untrusted,
                X509_ADD_FLAG_UP_REF | X509_ADD_FLAG_NO_DUP)) {
            OSSL_STACK_OF_X509_free(ts_certs);
            goto err;
        }
        if (!TS_VERIFY_CTX_set0_certs(verify_ctx, ts_certs)) {
            OSSL_STACK_OF_X509_free(ts_certs);
            goto err;
        }
    }

    /*
     * TS_VERIFY_CTX_free() will free the store, so we need to up the
     * refcount. store is never NULL here (checked above).
     */
    if (!X509_STORE_up_ref(store))
        goto err;
    if (!TS_VERIFY_CTX_set0_store(verify_ctx, store)) {
        X509_STORE_free(store);
        goto err;
    }

    ret = TS_RESP_verify_token(verify_ctx, token);

err:
    TS_VERIFY_CTX_free(verify_ctx);
    OPENSSL_free(imprint);
    TS_TST_INFO_free(tst_info);
    M_ASN1_free_of(token, PKCS7);
    EVP_MD_free(md);
    return ret;
}

#else /* !OPENSSL_NO_TS */

/*
 * no-ts builds lack the TS_* APIs needed for CAdES-T; fail cleanly here
 * instead of leaving CMS_verify() unable to compile.
 */
int ossl_cms_handle_CAdES_SignatureTimestampToken(X509_ATTRIBUTE *tsattr,
    X509_STORE *store, STACK_OF(X509) *untrusted, ASN1_OCTET_STRING *os,
    time_t *stamp_time, const CMS_CTX *ctx)
{
    (void)tsattr;
    (void)store;
    (void)untrusted;
    (void)os;
    (void)stamp_time;
    (void)ctx;
    ERR_raise(ERR_LIB_CMS, CMS_R_OPERATION_UNSUPPORTED);
    return 0;
}

#endif /* !OPENSSL_NO_TS */
