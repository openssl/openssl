/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/** @file decoder_direct_testprov.c
 * @brief Mock provider with standard and custom envelopes for routing tests.
 */
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/params.h>
#include <openssl/crypto.h>

typedef struct {
    OSSL_FUNC_BIO_read_ex_fn *read;
} TESTPROV;

typedef struct {
    TESTPROV *prov;
    int pem; /**< Fixture selector: 0 custom DER, 1 custom PEM, 2 PKCS#8, 3 SPKI. */
} CODEC_CTX;

/** @brief Custom DER representation accepted only by the mock provider. */
static const unsigned char record_der[] = { V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED, 3, V_ASN1_OCTET_STRING, 1, 0x2a };
/** @brief Custom PEM label and contents accepted by the mock provider. */
static const char record_pem[] = "-----BEGIN KEYCODEC TEST KEY-----\n"
                                 "MAMEASo=\n-----END KEYCODEC TEST KEY-----\n";

/** @brief PrivateKeyInfo containing the unregistered mock algorithm OID. */
static const unsigned char record_pkcs8[] = { V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED, 0x14, V_ASN1_INTEGER, 0x01, 0x00, V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED, 0x0c, V_ASN1_OBJECT, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xb2, 0x03, 0xf6, 0x5f, V_ASN1_OCTET_STRING, 0x01, 0x2a };
/** @brief SubjectPublicKeyInfo containing the unregistered mock algorithm OID. */
static const unsigned char record_spki[] = { V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED, 0x12, V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED, 0x0c, V_ASN1_OBJECT, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xb2, 0x03, 0xf6, 0x5f, V_ASN1_BIT_STRING, 0x02, 0x00, 0x2a };

/** @brief Return immutable PKCS#8 (private != 0) or SPKI fixture bytes and length. */
const unsigned char *direct_test_container(int private, size_t *len)
{
    *len = private ? sizeof(record_pkcs8) : sizeof(record_spki);
    return private ? record_pkcs8 : record_spki;
}

static void free_object(void *p) { OPENSSL_free(p); }

static void *key_new(ossl_unused void *prov)
{
    return OPENSSL_zalloc(1);
}

/** @brief Import the single-byte mock key parameter. */
static int key_import(void *key, ossl_unused int selection, const OSSL_PARAM params[])
{
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, "byte");

    if (p == NULL || p->data_type != OSSL_PARAM_OCTET_STRING || p->data_size != 1)
        return 0;
    *(unsigned char *)key = *(unsigned char *)p->data;
    return 1;
}

static const OSSL_PARAM *key_types(ossl_unused int selection)
{
    static const OSSL_PARAM types[] = { OSSL_PARAM_octet_string("byte", NULL, 1), OSSL_PARAM_END };

    return types;
}

/** @brief Export the single-byte mock key through the provider callback. */
static int key_export(void *key, ossl_unused int selection, OSSL_CALLBACK *cb, void *arg)
{
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string("byte", key, 1);
    params[1] = OSSL_PARAM_construct_end();
    return cb(params, arg);
}

static int key_has(ossl_unused const void *key, ossl_unused int selection)
{
    return 1;
}

/** @brief Report the mock key size and security properties. */
static int key_params(ossl_unused void *key, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL && !OSSL_PARAM_set_int(p, 8))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL && !OSSL_PARAM_set_int(p, 0))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_PARAM *key_gettable(ossl_unused void *prov)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL), OSSL_PARAM_END
    };
    return params;
}

/** @brief Load a mock key, clearing its reference to transfer ownership. */
static void *key_load(const void *ref, size_t len)
{
    void *key;

    if (len != sizeof(key))
        return NULL;
    key = *(void **)ref;
    *(void **)ref = NULL;
    return key;
}

static int key_match(const void *a, const void *b, ossl_unused int selection)
{
    return *(const unsigned char *)a == *(const unsigned char *)b;
}

/** @brief Allocate mock codec state for a fixture representation. */
static void *codec_new(void *prov, int pem)
{
    CODEC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx != NULL) {
        ctx->prov = prov;
        ctx->pem = pem;
    }
    return ctx;
}

static unsigned int decoder_contexts;
void direct_test_reset_decoder_contexts(void) { decoder_contexts = 0; }
unsigned int direct_test_decoder_contexts(void) { return decoder_contexts; }
/** @brief Allocate and count a custom DER mock decoder context. */
static void *decode_der_new(void *prov)
{
    decoder_contexts++;
    return codec_new(prov, 0);
}
/** @brief Allocate and count a custom PEM mock decoder context. */
static void *decode_pem_new(void *prov)
{
    decoder_contexts++;
    return codec_new(prov, 1);
}

/** @brief Allocate and count a PKCS#8 mock decoder context. */
static void *decode_pkcs8_new(void *prov)
{
    decoder_contexts++;
    return codec_new(prov, 2);
}
/** @brief Allocate and count a SPKI mock decoder context. */
static void *decode_spki_new(void *prov)
{
    decoder_contexts++;
    return codec_new(prov, 3);
}

/**
 * @brief Publish a temporary key reference for a recognised fixture.
 *
 * A mismatch returns 1 without an object so the decoder chain can continue.
 */
static int decode(void *vctx, OSSL_CORE_BIO *in, ossl_unused int selection,
    OSSL_CALLBACK *cb, void *arg, ossl_unused OSSL_PASSPHRASE_CALLBACK *pw,
    ossl_unused void *pwarg)
{
    CODEC_CTX *ctx = vctx;
    unsigned char buf[sizeof(record_pem)];
    const void *expected = ctx->pem == 2 ? (const void *)record_pkcs8
        : ctx->pem == 3                  ? (const void *)record_spki
        : ctx->pem == 1                  ? (const void *)record_pem
                                         : (const void *)record_der;
    size_t len = ctx->pem == 2 ? sizeof(record_pkcs8)
        : ctx->pem == 3        ? sizeof(record_spki)
        : ctx->pem == 1        ? sizeof(record_pem) - 1
                               : sizeof(record_der);
    size_t off = 0, n;
    void *key = NULL;
    OSSL_PARAM params[4];
    int type = OSSL_OBJECT_PKEY, ok;

    while (off < len) {
        if (!ctx->prov->read(in, buf + off, len - off, &n) || n == 0)
            return 1;
        off += n;
    }
    if (memcmp(buf, expected, len) != 0 || (key = OPENSSL_malloc(1)) == NULL)
        return 1;
    *(unsigned char *)key = 0x2a;
    params[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &type);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, "KEYCODEC-TEST", 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE, &key, sizeof(key));
    params[3] = OSSL_PARAM_construct_end();
    ok = cb(params, arg);
    OPENSSL_free(key);
    return ok;
}

#define FN(id, fn) { OSSL_FUNC_##id, (void (*)(void))fn }
static const OSSL_DISPATCH key_fns[] = {
    FN(KEYMGMT_NEW, key_new), FN(KEYMGMT_FREE, free_object),
    FN(KEYMGMT_IMPORT, key_import), FN(KEYMGMT_IMPORT_TYPES, key_types),
    FN(KEYMGMT_EXPORT, key_export), FN(KEYMGMT_EXPORT_TYPES, key_types),
    FN(KEYMGMT_HAS, key_has), FN(KEYMGMT_LOAD, key_load),
    FN(KEYMGMT_GET_PARAMS, key_params), FN(KEYMGMT_GETTABLE_PARAMS, key_gettable),
    FN(KEYMGMT_MATCH, key_match), { 0, NULL }
};
static const OSSL_DISPATCH dec_der[] = {
    FN(DECODER_NEWCTX, decode_der_new), FN(DECODER_FREECTX, free_object), FN(DECODER_DECODE, decode), { 0, NULL }
};
static const OSSL_DISPATCH dec_pem[] = {
    FN(DECODER_NEWCTX, decode_pem_new), FN(DECODER_FREECTX, free_object), FN(DECODER_DECODE, decode), { 0, NULL }
};
static const OSSL_DISPATCH dec_pkcs8[] = {
    FN(DECODER_NEWCTX, decode_pkcs8_new), FN(DECODER_FREECTX, free_object), FN(DECODER_DECODE, decode), { 0, NULL }
};
static const OSSL_DISPATCH dec_spki[] = {
    FN(DECODER_NEWCTX, decode_spki_new), FN(DECODER_FREECTX, free_object), FN(DECODER_DECODE, decode), { 0, NULL }
};
static const OSSL_ALGORITHM keys[] = {
    { "KEYCODEC-TEST:1.3.6.1.4.1.55555.15199", "provider=keycodec-test,fips=no", key_fns, "test key" }, { NULL, NULL, NULL }
};
static const OSSL_ALGORITHM decoders[] = {
    { "KEYCODEC-TEST:1.3.6.1.4.1.55555.15199", "provider=keycodec-test,fips=no,input=der,structure=PrivateKeyInfo", dec_pkcs8, "test PKCS8" },
    { "KEYCODEC-TEST:1.3.6.1.4.1.55555.15199", "provider=keycodec-test,fips=no,input=der,structure=SubjectPublicKeyInfo", dec_spki, "test SPKI" },
    { "KEYCODEC-TEST", "provider=keycodec-test,fips=no,input=der", dec_der, "test DER" },
    { "KEYCODEC-TEST", "provider=keycodec-test,fips=no,input=pem", dec_pem, "test PEM" }, { NULL, NULL, NULL }
};

/** @brief Return the mock key management and codec algorithm tables. */
static const OSSL_ALGORITHM *query(ossl_unused void *ctx, int op, int *no_cache)
{
    *no_cache = 0;
    switch (op) {
    case OSSL_OP_KEYMGMT:
        return keys;
    case OSSL_OP_DECODER:
        return decoders;
    }
    return NULL;
}

static const OSSL_DISPATCH provider_fns[] = {
    FN(PROVIDER_QUERY_OPERATION, query), FN(PROVIDER_TEARDOWN, free_object), { 0, NULL }
};

OSSL_provider_init_fn direct_test_provider_init;
/** @brief Initialise the mock provider using the core BIO callbacks. */
int direct_test_provider_init(ossl_unused const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **provctx)
{
    TESTPROV *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return 0;
    for (; in->function_id != 0; in++) {
        if (in->function_id == OSSL_FUNC_BIO_READ_EX)
            ctx->read = OSSL_FUNC_BIO_read_ex(in);
    }
    *provctx = ctx;
    *out = provider_fns;
    return 1;
}
