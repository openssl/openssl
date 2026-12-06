/*
 * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include "internal/cryptlib.h"
#include "internal/refcount.h"
#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "crypto/asn1.h"
#include "crypto/x509.h"
#include "crypto/evp.h"
#include "x509_local.h"

int X509_set_version(X509 *x, long version)
{
    if (x == NULL)
        return 0;
    if (version == X509_get_version(x))
        return 1; /* avoid needless modification even re-allocation */
    if (version == X509_VERSION_1) {
        ASN1_INTEGER_free(x->cert_info.version);
        x->cert_info.version = NULL;
        x->cert_info.enc.modified = 1;
        return 1;
    }
    if (x->cert_info.version == NULL) {
        if ((x->cert_info.version = ASN1_INTEGER_new()) == NULL)
            return 0;
    }
    if (!ASN1_INTEGER_set(x->cert_info.version, version))
        return 0;
    x->cert_info.enc.modified = 1;
    return 1;
}

int X509_set_serialNumber(X509 *x, ASN1_INTEGER *serial)
{
    ASN1_INTEGER *in;

    if (x == NULL)
        return 0;
    in = &x->cert_info.serialNumber;
    if (in != serial && !ASN1_STRING_copy(in, serial))
        return 0;
    x->cert_info.enc.modified = 1;
    return 1;
}

int X509_set_issuer_name(X509 *x, const X509_NAME *name)
{
    if (x == NULL || !X509_NAME_set(&x->cert_info.issuer, name))
        return 0;
    x->cert_info.enc.modified = 1;
    return 1;
}

int X509_set_subject_name(X509 *x, const X509_NAME *name)
{
    if (x == NULL || !X509_NAME_set(&x->cert_info.subject, name))
        return 0;
    x->cert_info.enc.modified = 1;
    return 1;
}

int ossl_x509_set1_time(int *modified, ASN1_TIME **ptm, const ASN1_TIME *tm)
{
    ASN1_TIME *new;

    if (*ptm == tm)
        return 1;
    new = ASN1_STRING_dup(tm);
    if (tm != NULL && new == NULL)
        return 0;
    ASN1_TIME_free(*ptm);
    *ptm = new;
    if (modified != NULL)
        *modified = 1;
    return 1;
}

int X509_set1_notBefore(X509 *x, const ASN1_TIME *tm)
{
    if (x == NULL || tm == NULL)
        return 0;
    return ossl_x509_set1_time(&x->cert_info.enc.modified,
        &x->cert_info.validity.notBefore, tm);
}

int X509_set1_notAfter(X509 *x, const ASN1_TIME *tm)
{
    if (x == NULL || tm == NULL)
        return 0;
    return ossl_x509_set1_time(&x->cert_info.enc.modified,
        &x->cert_info.validity.notAfter, tm);
}

int X509_set_pubkey(X509 *x, EVP_PKEY *pkey)
{
    if (x == NULL)
        return 0;
    if (!X509_PUBKEY_set(&(x->cert_info.key), pkey))
        return 0;
    x->cert_info.enc.modified = 1;
    return 1;
}

int X509_up_ref(X509 *x)
{
    int i;

    if (!CRYPTO_UP_REF(&x->references, &i))
        return 0;

    REF_PRINT_COUNT("X509", i, x);
    REF_ASSERT_ISNT(i < 2);
    return i > 1;
}

long X509_get_version(const X509 *x)
{
    return ASN1_INTEGER_get(x->cert_info.version);
}

const ASN1_TIME *X509_get0_notBefore(const X509 *x)
{
    return x->cert_info.validity.notBefore;
}

const ASN1_TIME *X509_get0_notAfter(const X509 *x)
{
    return x->cert_info.validity.notAfter;
}

ASN1_TIME *X509_getm_notBefore(X509 *x)
{
    return x->cert_info.validity.notBefore;
}

ASN1_TIME *X509_getm_notAfter(X509 *x)
{
    return x->cert_info.validity.notAfter;
}

int X509_get_signature_type(const X509 *x)
{
    return EVP_PKEY_type(OBJ_obj2nid(x->sig_alg.algorithm));
}

const X509_PUBKEY *X509_get_X509_PUBKEY(const X509 *x)
{
    return x->cert_info.key;
}

const STACK_OF(X509_EXTENSION) *X509_get0_extensions(const X509 *x)
{
    return x->cert_info.extensions;
}

void X509_get0_uids(const X509 *x, const ASN1_BIT_STRING **piuid,
    const ASN1_BIT_STRING **psuid)
{
    if (piuid != NULL)
        *piuid = x->cert_info.issuerUID;
    if (psuid != NULL)
        *psuid = x->cert_info.subjectUID;
}

const X509_ALGOR *X509_get0_tbs_sigalg(const X509 *x)
{
    return &x->cert_info.signature;
}

int X509_SIG_INFO_get(const X509_SIG_INFO *siginf, int *mdnid, int *pknid,
    int *secbits, uint32_t *flags)
{
    if (mdnid != NULL)
        *mdnid = siginf->mdnid;
    if (pknid != NULL)
        *pknid = siginf->pknid;
    if (secbits != NULL)
        *secbits = siginf->secbits;
    if (flags != NULL)
        *flags = siginf->flags;
    return (siginf->flags & X509_SIG_INFO_VALID) != 0;
}

void X509_SIG_INFO_set(X509_SIG_INFO *siginf, int mdnid, int pknid,
    int secbits, uint32_t flags)
{
    siginf->mdnid = mdnid;
    siginf->pknid = pknid;
    siginf->secbits = secbits;
    siginf->flags = flags;
}

/* Modify *siginf according to alg and sig. Return 1 on success, else 0. */
static int x509_sig_info_init(X509_SIG_INFO *siginf, const X509_ALGOR *alg,
    const ASN1_STRING *sig, const EVP_PKEY *pubkey,
    OSSL_LIB_CTX *libctx, const char *propq)
{
    int pknid, mdnid, md_size;
    EVP_MD *md;
    const EVP_PKEY_ASN1_METHOD *ameth;

    siginf->mdnid = NID_undef;
    siginf->pknid = NID_undef;
    siginf->secbits = -1;
    siginf->flags = 0;
    if (!OBJ_find_sigid_algs(OBJ_obj2nid(alg->algorithm), &mdnid, &pknid)
        || pknid == NID_undef) {
        ERR_raise(ERR_LIB_X509, X509_R_UNKNOWN_SIGID_ALGS);
        return 0;
    }
    siginf->mdnid = mdnid;
    siginf->pknid = pknid;

    switch (mdnid) {
    case NID_undef:
        /* If we have one, use a custom handler for this algorithm */
        ameth = evp_pkey_asn1_find(pknid);
        if (ameth != NULL && ameth->siginf_set != NULL
            && ameth->siginf_set(siginf, alg, sig))
            break;
        if (pubkey != NULL) {
            int secbits;

            secbits = EVP_PKEY_get_security_bits(pubkey);
            if (secbits != 0) {
                siginf->secbits = secbits;
                break;
            }
        }
        ERR_raise(ERR_LIB_X509, X509_R_ERROR_USING_SIGINF_SET);
        return 0;
        /*
         * SHA1 and MD5 are known to be broken. Reduce security bits so that
         * they're no longer accepted at security level 1.
         * The real values don't really matter as long as they're lower than 80,
         * which is our security level 1.
         */
    case NID_sha1:
        /*
         * https://eprint.iacr.org/2020/014 puts a chosen-prefix attack
         * for SHA1 at2^63.4
         */
        siginf->secbits = 63;
        break;
    case NID_md5:
        /*
         * https://documents.epfl.ch/users/l/le/lenstra/public/papers/lat.pdf
         * puts a chosen-prefix attack for MD5 at 2^39.
         */
        siginf->secbits = 39;
        break;
    case NID_id_GostR3411_94:
        /*
         * There is a collision attack on GOST R 34.11-94 at 2^105, see
         * https://link.springer.com/chapter/10.1007%2F978-3-540-85174-5_10
         */
        siginf->secbits = 105;
        break;
    default:
        /* Security bits: half number of bits in digest */
        {
            char md_name[80];
            ASN1_OBJECT *md_obj = OBJ_nid2obj(mdnid);

            if (md_obj == NULL
                || i2t_ASN1_OBJECT(md_name, sizeof(md_name), md_obj) <= 0) {
                ERR_raise_data(ERR_LIB_X509, X509_R_ERROR_GETTING_MD_BY_NID,
                    "nid=%d", mdnid);
                return 0;
            }
            md = EVP_MD_fetch(libctx, md_name, propq);
            if (md == NULL) {
                ERR_raise_data(ERR_LIB_X509, X509_R_ERROR_GETTING_MD_BY_NID,
                    "nid=%d name=%s", mdnid, md_name);
                return 0;
            }
        }
        md_size = EVP_MD_get_size(md);
        EVP_MD_free(md);
        if (md_size <= 0)
            return 0;
        siginf->secbits = md_size * 4;
        break;
    }
    switch (mdnid) {
    case NID_sha1:
    case NID_sha256:
    case NID_sha384:
    case NID_sha512:
        siginf->flags |= X509_SIG_INFO_TLS;
    }
    siginf->flags |= X509_SIG_INFO_VALID;
    return 1;
}

int ossl_x509_get_signature_info_ex(const X509 *x, int *mdnid, int *pknid,
    int *secbits, uint32_t *flags, OSSL_LIB_CTX *libctx, const char *propq)
{
    X509_SIG_INFO siginf;

    ERR_set_mark();
    (void)x509_sig_info_init(&siginf, &x->sig_alg, &x->signature,
        X509_PUBKEY_get0(x->cert_info.key), libctx, propq);
    ERR_pop_to_mark();
    return X509_SIG_INFO_get(&siginf, mdnid, pknid, secbits, flags);
}

int X509_get_signature_info(const X509 *x, int *mdnid, int *pknid, int *secbits,
    uint32_t *flags)
{
    OSSL_LIB_CTX *libctx;
    const char *propq;

    if (x == NULL) {
        ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    ossl_x509_get0_libctx(x, &libctx, &propq);
    return ossl_x509_get_signature_info_ex(x, mdnid, pknid, secbits, flags,
        libctx, propq);
}

/*
 * Duplicate a NULL-terminated array of strings into one memory block,
 * so the caller can free the whole thing with a single OPENSSL_free().
 */
static char **dup_string_array(const char **strings)
{
    size_t n = 0, slen = 0;
    char **ret, *p;

    if (strings == NULL)
        return NULL;
    while (strings[n] != NULL) {
        slen += strlen(strings[n]) + 1;
        n++;
    }
    ret = OPENSSL_malloc((n + 1) * sizeof(*ret) + slen);
    if (ret == NULL)
        return NULL;
    p = (char *)&ret[n + 1];
    for (n = 0; strings[n] != NULL; n++) {
        size_t l = strlen(strings[n]) + 1;

        ret[n] = p;
        memcpy(p, strings[n], l);
        p += l;
    }
    ret[n] = NULL;
    return ret;
}

/*
 * Retrieve one parameter named by |def| from the params-only context
 * |ctx|, storing the result parameter in |out| and its data buffer in
 * |data| (the caller owns it).  Returns 0 when the parameter can't be
 * retrieved; such parameters are simply skipped.
 */
static int get_one_signature_ctx_param(EVP_SIGNATURE_CTX *ctx,
    const OSSL_PARAM *def, OSSL_PARAM *out, void **data)
{
    OSSL_PARAM single[2];
    void *buf;
    size_t size;

    *data = NULL;
    switch (def->data_type) {
    case OSSL_PARAM_INTEGER:
    case OSSL_PARAM_UNSIGNED_INTEGER:
        size = sizeof(uint64_t);
        break;
    case OSSL_PARAM_UTF8_STRING:
    case OSSL_PARAM_OCTET_STRING:
        /* Size query pass, to get the actual size from the provider */
        single[0] = *def;
        single[1] = OSSL_PARAM_construct_end();
        if (!EVP_SIGNATURE_CTX_get_params(ctx, single))
            return 0;
        /* Headroom for the terminating NUL on UTF-8 strings */
        size = single[0].return_size + 1;
        break;
    default:
        return 0;
    }
    if ((buf = OPENSSL_zalloc(size == 0 ? 1 : size)) == NULL)
        return 0;
    single[0] = *def;
    single[0].data = buf;
    single[0].data_size = size;
    single[0].return_size = OSSL_PARAM_UNMODIFIED;
    single[1] = OSSL_PARAM_construct_end();
    if (!EVP_SIGNATURE_CTX_get_params(ctx, single)) {
        OPENSSL_free(buf);
        return 0;
    }
    /* Record the actual content size rather than the buffer size */
    if (single[0].return_size != OSSL_PARAM_UNMODIFIED
        && single[0].return_size < size)
        single[0].data_size = single[0].return_size;
    *out = single[0];
    *data = buf;
    return 1;
}

/*
 * Retrieve all the gettable parameters from the params-only context
 * |ctx|, one at a time so one failing parameter doesn't affect the
 * rest.  Parameters listed several times with different data types are
 * only retrieved in the first listed form.
 */
static OSSL_PARAM *get_signature_ctx_params(EVP_SIGNATURE_CTX *ctx)
{
    const OSSL_PARAM *defs = EVP_SIGNATURE_CTX_get_gettable_params(ctx);
    const OSSL_PARAM *def;
    OSSL_PARAM *params = NULL, *ret = NULL;
    void **datas = NULL;
    size_t n = 0, i;

    if (defs == NULL)
        return NULL;
    for (def = defs; def->key != NULL; def++)
        n++;
    if ((params = OPENSSL_zalloc((n + 1) * sizeof(*params))) == NULL
        || (datas = OPENSSL_zalloc(n * sizeof(*datas))) == NULL)
        goto end;
    n = 0;
    for (def = defs; def->key != NULL; def++) {
        if (OSSL_PARAM_locate(params, def->key) != NULL)
            continue;
        if (get_one_signature_ctx_param(ctx, def, &params[n], &datas[n]))
            n++;
    }
    ret = OSSL_PARAM_dup(params);
end:
    for (i = 0; i < n; i++)
        OPENSSL_free(datas[i]);
    OPENSSL_free(datas);
    OPENSSL_free(params);
    return ret;
}

/*
 * Interpret the parameters of |x|'s signature AlgorithmIdentifier through
 * a params-only signature context (see EVP_SIGNATURE_CTX_new(3)), and
 * return the resulting set of gettable context parameters.
 */
static OSSL_PARAM *get_signature_params(const X509 *x, EVP_SIGNATURE *sig,
    const char *propq)
{
    EVP_SIGNATURE_CTX *ctx = NULL;
    OSSL_PARAM *ret = NULL;

    if ((ctx = ossl_evp_signature_ctx_new(sig, propq)) == NULL)
        return NULL;
    if (x->sig_alg.parameter != NULL) {
        unsigned char *der = NULL;
        int derl = i2d_ASN1_TYPE(x->sig_alg.parameter, &der);
        int apret = (derl >= 0);

        if (derl >= 0) {
            OSSL_PARAM params[2];

            params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_PKEY_PARAM_ALGORITHM_ID_PARAMS, der, (size_t)derl);
            params[1] = OSSL_PARAM_construct_end();
            apret = EVP_SIGNATURE_CTX_set_params(ctx, params);
        }
        OPENSSL_free(der);
        /* -2 means the implementation has no settable context params */
        if (apret == 0 || apret < -2)
            goto end;
    }
    ret = get_signature_ctx_params(ctx);
end:
    EVP_SIGNATURE_CTX_free(ctx);
    return ret;
}

/*
 * The fetched signature algorithm for the certificate's signature is
 * handed to the caller through |sig| (owned; free with
 * EVP_SIGNATURE_free()).  |keytypes| is a duplicated NULL-terminated
 * array of the key types the signature implementation accepts, allocated
 * as one memory block (free with a single OPENSSL_free()), or NULL when
 * the implementation doesn't say.  |params| is a duplicated set of
 * signature parameters (free with OSSL_PARAM_free()), interpreted from
 * the certificate's signature AlgorithmIdentifier through a params-only
 * signature context.  Each of |sig|, |keytypes| and |params| may be NULL,
 * indicating no interest.  The fetch uses |libctx| and |propq| (NULL for
 * the defaults).
 */
int X509_get_signature_info_ex(const X509 *x, OSSL_LIB_CTX *libctx,
    const char *propq, EVP_SIGNATURE **sig, char ***keytypes,
    OSSL_PARAM **params)
{
    EVP_SIGNATURE *sigalg = NULL;
    const char **kts = NULL;

    if (sig != NULL)
        *sig = NULL;
    if (keytypes != NULL)
        *keytypes = NULL;
    if (params != NULL)
        *params = NULL;
    if (x == NULL) {
        ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    sigalg = ossl_evp_signature_fetch_by_obj(libctx, x->sig_alg.algorithm,
        propq);
    if (sigalg == NULL)
        return 0;
    if (keytypes != NULL)
        kts = ossl_evp_signature_query_key_types(sigalg);
    if (keytypes != NULL && kts != NULL
        && (*keytypes = dup_string_array(kts)) == NULL)
        goto err;
    if (params != NULL
        && (*params = get_signature_params(x, sigalg, propq)) == NULL)
        goto err;
    if (sig != NULL)
        *sig = sigalg;
    else
        EVP_SIGNATURE_free(sigalg);
    return 1;
err:
    EVP_SIGNATURE_free(sigalg);
    if (keytypes != NULL) {
        OPENSSL_free(*keytypes);
        *keytypes = NULL;
    }
    return 0;
}
