/*
 * Copyright 2016-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifdef OPENSSL_NO_CT
#error "CT is disabled"
#endif

#include <limits.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/buffer.h>
#include <openssl/ct.h>
#include <openssl/err.h>

#include "ct_local.h"

int ossl_sct_parse_signature(SCT *sct, PACKET *pkt)
{
    unsigned int hash_alg, sig_alg;
    PACKET fields = *pkt, signature;

    if (sct->version != SCT_VERSION_V1) {
        ERR_raise(ERR_LIB_CT, CT_R_UNSUPPORTED_VERSION);
        return 0;
    }

    /* Require space for the four-byte header and at least one more byte. */
    if (PACKET_remaining(&fields) <= 4 || !PACKET_get_1(&fields, &hash_alg)
        || !PACKET_get_1(&fields, &sig_alg))
        goto invalid;

    sct->hash_alg = hash_alg;
    sct->sig_alg = sig_alg;
    if (SCT_get_signature_nid(sct) == NID_undef)
        goto invalid;
    if (!PACKET_get_length_prefixed_2(&fields, &signature))
        goto invalid;

    if (!SCT_set1_signature(sct, PACKET_data(&signature), PACKET_remaining(&signature)))
        return 0;

    *pkt = fields;
    return 1;

invalid:
    ERR_raise(ERR_LIB_CT, CT_R_SCT_INVALID_SIGNATURE);
    return 0;
}

static SCT *sct_from_packet(const PACKET *pkt)
{
    PACKET fields = *pkt;
    SCT *sct = NULL;
    unsigned int version;

    if (!PACKET_get_1(&fields, &version))
        goto invalid;

    if ((sct = SCT_new()) == NULL)
        goto err;

    sct->version = version;
    if (sct->version == SCT_VERSION_V1) {
        unsigned int ext_len;
        PACKET log_id, extensions;

        if (!PACKET_get_sub_packet(&fields, &log_id, CT_V1_HASHLEN)
            || !PACKET_get_net_8(&fields, &sct->timestamp)
            || !PACKET_get_net_2(&fields, &ext_len))
            goto invalid;

        if (!PACKET_memdup(&log_id, &sct->log_id, &sct->log_id_len))
            goto err;
        if (!PACKET_get_sub_packet(&fields, &extensions, ext_len))
            goto invalid;
        if (!PACKET_memdup(&extensions, &sct->ext, &sct->ext_len))
            goto err;

        if (!ossl_sct_parse_signature(sct, &fields))
            goto invalid;
    } else if (!PACKET_memdup(pkt, &sct->sct, &sct->sct_len)) {
        goto err;
    }

    return sct;

invalid:
    ERR_raise(ERR_LIB_CT, CT_R_SCT_INVALID);
err:
    SCT_free(sct);
    return NULL;
}

SCT *o2i_SCT(SCT **psct, const unsigned char **in, size_t len)
{
    PACKET pkt;
    SCT *sct;

    if (len == 0 || len > MAX_SCT_SIZE || !PACKET_buf_init(&pkt, *in, len)) {
        ERR_raise(ERR_LIB_CT, CT_R_SCT_INVALID);
        return NULL;
    }

    if ((sct = sct_from_packet(&pkt)) == NULL)
        return NULL;

    *in = PACKET_end(&pkt);
    if (psct != NULL) {
        SCT_free(*psct);
        *psct = sct;
    }

    return sct;
}

int i2o_SCT_signature(const SCT *sct, unsigned char **out)
{
    size_t len;
    unsigned char *p = NULL, *pstart = NULL;

    if (!SCT_signature_is_complete(sct)) {
        ERR_raise(ERR_LIB_CT, CT_R_SCT_INVALID_SIGNATURE);
        goto err;
    }

    if (sct->version != SCT_VERSION_V1) {
        ERR_raise(ERR_LIB_CT, CT_R_UNSUPPORTED_VERSION);
        goto err;
    }

    /*
     * (1 byte) Hash algorithm
     * (1 byte) Signature algorithm
     * (2 bytes + ?) Signature
     */
    len = 4 + sct->sig_len;

    if (out != NULL) {
        if (*out != NULL) {
            p = *out;
            *out += len;
        } else {
            pstart = p = OPENSSL_malloc(len);
            if (p == NULL)
                goto err;
            *out = p;
        }

        *p++ = sct->hash_alg;
        *p++ = sct->sig_alg;
        s2n(sct->sig_len, p);
        memcpy(p, sct->sig, sct->sig_len);
    }

    return (int)len;
err:
    OPENSSL_free(pstart);
    return -1;
}

int i2o_SCT(const SCT *sct, unsigned char **out)
{
    size_t len;
    unsigned char *p = NULL, *pstart = NULL;

    if (!SCT_is_complete(sct)) {
        ERR_raise(ERR_LIB_CT, CT_R_SCT_NOT_SET);
        goto err;
    }
    /*
     * Fixed-length header: struct { (1 byte) Version sct_version; (32 bytes)
     * log_id id; (8 bytes) uint64 timestamp; (2 bytes + ?) CtExtensions
     * extensions; (1 byte) Hash algorithm (1 byte) Signature algorithm (2
     * bytes + ?) Signature
     */
    if (sct->version == SCT_VERSION_V1)
        len = 43 + sct->ext_len + 4 + sct->sig_len;
    else
        len = sct->sct_len;

    if (len > INT_MAX)
        return -1;
    if (out == NULL)
        return (int)len;

    if (*out != NULL) {
        p = *out;
        *out += len;
    } else {
        pstart = p = OPENSSL_malloc(len);
        if (p == NULL)
            goto err;
        *out = p;
    }

    if (sct->version == SCT_VERSION_V1) {
        *p++ = sct->version;
        memcpy(p, sct->log_id, CT_V1_HASHLEN);
        p += CT_V1_HASHLEN;
        l2n8(sct->timestamp, p);
        s2n(sct->ext_len, p);
        if (sct->ext_len > 0) {
            memcpy(p, sct->ext, sct->ext_len);
            p += sct->ext_len;
        }
        if (i2o_SCT_signature(sct, &p) <= 0)
            goto err;
    } else {
        memcpy(p, sct->sct, len);
    }

    return (int)len;
err:
    OPENSSL_free(pstart);
    return -1;
}

STACK_OF(SCT) *o2i_SCT_LIST(STACK_OF(SCT) **a, const unsigned char **pp,
    size_t len)
{
    STACK_OF(SCT) *sk = NULL;
    PACKET list;
    unsigned int list_len;

    if (len < 2 || len > MAX_SCT_LIST_SIZE || !PACKET_buf_init(&list, *pp, len)
        || !PACKET_get_net_2(&list, &list_len))
        goto invalid;

    /* Publish the cursor after each complete length and decoded SCT. */
    *pp = PACKET_data(&list);
    if (list_len != PACKET_remaining(&list))
        goto invalid;

    if (a == NULL || *a == NULL) {
        sk = sk_SCT_new_null();
        if (sk == NULL)
            return NULL;
    } else {
        SCT *sct;

        /* Use the given stack, but empty it first. */
        sk = *a;
        while ((sct = sk_SCT_pop(sk)) != NULL)
            SCT_free(sct);
    }

    while (PACKET_remaining(&list) > 0) {
        PACKET entry;
        unsigned int sct_len;
        SCT *sct;

        if (!PACKET_get_net_2(&list, &sct_len))
            goto invalid;
        *pp = PACKET_data(&list);
        if (sct_len == 0 || !PACKET_get_sub_packet(&list, &entry, sct_len))
            goto invalid;

        if ((sct = sct_from_packet(&entry)) == NULL)
            goto err;
        *pp = PACKET_data(&list);
        if (!sk_SCT_push(sk, sct)) {
            SCT_free(sct);
            goto err;
        }
    }

    if (a != NULL && *a == NULL)
        *a = sk;
    return sk;

invalid:
    ERR_raise(ERR_LIB_CT, CT_R_SCT_LIST_INVALID);
err:
    if (a == NULL || *a == NULL)
        SCT_LIST_free(sk);
    return NULL;
}

int i2o_SCT_LIST(const STACK_OF(SCT) *a, unsigned char **pp)
{
    int len, sct_len, i, is_pp_new = 0;
    size_t len2;
    unsigned char *p = NULL, *p2;

    if (pp != NULL) {
        if (*pp == NULL) {
            if ((len = i2o_SCT_LIST(a, NULL)) == -1) {
                ERR_raise(ERR_LIB_CT, CT_R_SCT_LIST_INVALID);
                return -1;
            }
            if ((*pp = OPENSSL_malloc(len)) == NULL)
                return -1;
            is_pp_new = 1;
        }
        p = *pp + 2;
    }

    len2 = 2;
    for (i = 0; i < sk_SCT_num(a); i++) {
        if (pp != NULL) {
            p2 = p;
            p += 2;
            if ((sct_len = i2o_SCT(sk_SCT_value(a, i), &p)) == -1)
                goto err;
            s2n(sct_len, p2);
        } else {
            if ((sct_len = i2o_SCT(sk_SCT_value(a, i), NULL)) == -1)
                goto err;
        }
        len2 += (size_t)sct_len + 2;
    }

    if (len2 > MAX_SCT_LIST_SIZE)
        goto err;

    if (pp != NULL) {
        p = *pp;
        s2n(len2 - 2, p);
        if (!is_pp_new)
            *pp += len2;
    }
    return (int)len2;

err:
    if (is_pp_new) {
        OPENSSL_free(*pp);
        *pp = NULL;
    }
    return -1;
}

STACK_OF(SCT) *d2i_SCT_LIST(STACK_OF(SCT) **a, const unsigned char **pp,
    long len)
{
    ASN1_OCTET_STRING *oct = NULL;
    STACK_OF(SCT) *sk = NULL;
    const unsigned char *p;

    p = *pp;
    if (d2i_ASN1_OCTET_STRING(&oct, &p, len) == NULL)
        return NULL;

    p = ASN1_STRING_get0_data(oct);
    if ((sk = o2i_SCT_LIST(a, &p, ASN1_STRING_get_length(oct))) != NULL)
        *pp += len;

    ASN1_OCTET_STRING_free(oct);
    return sk;
}

int i2d_SCT_LIST(const STACK_OF(SCT) *a, unsigned char **out)
{
    ASN1_OCTET_STRING *oct;
    unsigned char *data = NULL;
    int len;

    if ((len = i2o_SCT_LIST(a, &data)) == -1)
        return -1;

    oct = ASN1_OCTET_STRING_new();
    if (oct == NULL) {
        OPENSSL_free(data);
        return -1;
    }
    ASN1_STRING_set0(oct, data, len);
    len = i2d_ASN1_OCTET_STRING(oct, out);
    ASN1_OCTET_STRING_free(oct);
    return len;
}
