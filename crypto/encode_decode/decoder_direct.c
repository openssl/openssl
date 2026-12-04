/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include "crypto/asn1.h"
#include "crypto/asn1_dsa.h"
#include "crypto/decoder.h"
#include "crypto/ec.h"
#include "crypto/evp.h"
#include "crypto/x509.h"
#include "internal/bio.h"
#include "internal/passphrase.h"
#include "encoder_local.h"

/**
 * @file decoder_direct.c
 * @brief Route recognised PEM/DER key containers to an existing provider decoder.
 *
 * Select an existing codec without building a decoder discovery chain; the
 * codec validates the complete key. Cross-provider export/import allows FIPS
 * key management to use base-provider ASN.1 codecs.
 */

/** @brief State for constructing one key from a decoder's object reference. */
struct key_data {
    EVP_KEYMGMT *keymgmt; /**< Owned target key management reference. */
    OSSL_DECODER *decoder; /**< Owned OID-selected decoder reference. */
    void *decoderctx; /**< Owned decoder context, released through freectx. */
    EVP_PKEY *pkey; /**< Owned result until transferred to the caller. */
    int selection; /**< Key components requested from the decoder and importer. */
    int same_provider; /**< Decoder and key management share an object reference format. */
    int harderr; /**< Load/import failure that prohibits compatibility retry. */
};

/**
 * @brief Load or import the selected decoder's key reference.
 *
 * The reference is borrowed for this callback. A matching provider loads it;
 * other providers transfer key material through export/import. Load/import
 * failures set harderr to prevent a compatibility retry.
 *
 * @param params provider object type, data type and opaque reference
 * @param arg key_data receiving the owned key
 * @returns 1 if a matching key was constructed, 0 otherwise.
 */
static int construct_key(const OSSL_PARAM params[], void *arg)
{
    struct key_data *data = arg;
    const OSSL_PARAM *p;
    const char *type = NULL;
    void *keydata;
    int object_type;

    if (data->pkey != NULL
        || (p = OSSL_PARAM_locate_const(params, OSSL_OBJECT_PARAM_TYPE)) == NULL
        || !OSSL_PARAM_get_int(p, &object_type)
        || object_type != OSSL_OBJECT_PKEY
        || (p = OSSL_PARAM_locate_const(params, OSSL_OBJECT_PARAM_DATA_TYPE)) == NULL
        || !OSSL_PARAM_get_utf8_string_ptr(p, &type)
        || !EVP_KEYMGMT_is_a(data->keymgmt, type)
        || (p = OSSL_PARAM_locate_const(params, OSSL_OBJECT_PARAM_REFERENCE)) == NULL
        || p->data_type != OSSL_PARAM_OCTET_STRING
        || p->data == NULL || p->data_size == 0)
        return 0;

    if (data->same_provider) {
        keydata = evp_keymgmt_load(data->keymgmt, p->data, p->data_size);
    } else {
        struct evp_keymgmt_util_try_import_data_st imported;
        int exported;

        imported.keymgmt = data->keymgmt;
        imported.keydata = NULL;
        imported.selection = data->selection;
        exported = data->decoder->export_object(data->decoderctx,
            p->data, p->data_size, evp_keymgmt_util_try_import, &imported);
        keydata = imported.keydata;
        if (!exported) {
            evp_keymgmt_freedata(data->keymgmt, keydata);
            data->harderr = 1;
            return 0;
        }
    }
    if (keydata == NULL) {
        data->harderr = 1;
        return 0;
    }
    if (!evp_keymgmt_has(data->keymgmt, keydata,
            data->selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
        || (data->pkey = evp_keymgmt_util_make_pkey(data->keymgmt, keydata)) == NULL) {
        evp_keymgmt_freedata(data->keymgmt, keydata);
        data->harderr = 1;
        return 0;
    }
    return 1;
}

/**
 * @brief Decline password requests from a plaintext key decoder.
 *
 * @param pass unused password buffer
 * @param size unused buffer capacity
 * @param len output password length, set to zero
 * @param params unused callback parameters
 * @param arg unused callback argument
 * @returns 0; custom password processing uses the compatibility path.
 */
static int no_password(ossl_unused char *pass, ossl_unused size_t size,
    size_t *len, ossl_unused const OSSL_PARAM params[], ossl_unused void *arg)
{
    *len = 0;
    return 0;
}

int ossl_decoder_try_decode_direct(OSSL_LIB_CTX *libctx, const char *propq,
    const X509_ALGOR *alg, const unsigned char *der, size_t len,
    int selection, const char *structure, const char *keytype, EVP_PKEY **out)
{
    struct key_data data = { 0 };
    OSSL_CORE_BIO *cbio = NULL;
    BIO *bio = NULL;
    char type[128], *allocated_query = NULL;
    const char *query;
    void *provctx;
    int n, nid, ret = OSSL_DECODER_DIRECT_FALLBACK, marked = ERR_set_mark();

    if (len == 0 || len > INT_MAX)
        goto end;
    nid = OBJ_obj2nid(alg->algorithm);
    n = OBJ_obj2txt(type, sizeof(type), alg->algorithm, 1);
    if (n <= 0 || (size_t)n >= sizeof(type))
        goto end;
#ifndef OPENSSL_NO_EC
    if (nid == NID_X9_62_id_ecPublicKey && ossl_x509_algor_is_sm2(alg))
        OPENSSL_strlcpy(type, "SM2", sizeof(type));
#endif
    if (selection == EVP_PKEY_PUBLIC_KEY && nid == NID_rsaesOaep)
        OPENSSL_strlcpy(type, "RSA", sizeof(type));
    if (strcmp(structure, "SubjectPublicKeyInfo") == 0)
        query = "input=der,structure=SubjectPublicKeyInfo";
    else if (strcmp(structure, "PrivateKeyInfo") == 0)
        query = "input=der,structure=PrivateKeyInfo";
    else
        goto end;
    data.selection = selection;
    data.keymgmt = EVP_KEYMGMT_fetch(libctx, type, propq);
    if (data.keymgmt == NULL
        || (keytype != NULL && !EVP_KEYMGMT_is_a(data.keymgmt, keytype)))
        goto end;
    if (propq != NULL && *propq != '\0') {
        size_t querylen = strlen(query), proplen = strlen(propq);

        if (proplen > SIZE_MAX - querylen - 2)
            goto end;
        if ((allocated_query = OPENSSL_malloc(querylen + proplen + 2)) == NULL) {
            ret = 0;
            goto end;
        }
        memcpy(allocated_query, query, querylen);
        allocated_query[querylen] = ',';
        memcpy(allocated_query + querylen + 1, propq, proplen + 1);
        query = allocated_query;
    }
    data.decoder = OSSL_DECODER_fetch(libctx, type, query);
    if (data.decoder == NULL)
        goto end;
    data.same_provider = EVP_KEYMGMT_get0_provider(data.keymgmt)
        == OSSL_DECODER_get0_provider(data.decoder);
    provctx = OSSL_PROVIDER_get0_provider_ctx(OSSL_DECODER_get0_provider(data.decoder));
    if ((data.decoder->does_selection != NULL
            && !data.decoder->does_selection(provctx, selection))
        || (data.same_provider ? !evp_keymgmt_has_load(data.keymgmt)
                               : data.decoder->export_object == NULL))
        goto end;
    if ((data.decoderctx = data.decoder->newctx(provctx)) == NULL) {
        ret = 0;
        goto end;
    }
    if (propq != NULL && data.decoder->set_ctx_params != NULL) {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DECODER_PARAM_PROPERTIES,
            (char *)propq, 0);
        params[1] = OSSL_PARAM_construct_end();
        if (!data.decoder->set_ctx_params(data.decoderctx, params))
            goto end;
    }
    if ((bio = BIO_new_mem_buf(der, (int)len)) == NULL
        || (cbio = ossl_core_bio_new_from_bio(bio)) == NULL) {
        ret = 0;
        goto end;
    }
    if (data.decoder->decode(data.decoderctx, cbio, selection,
            construct_key, &data, no_password, NULL)
        && data.pkey != NULL && BIO_ctrl_pending(bio) == 0) {
        EVP_PKEY_free(*out);
        *out = data.pkey;
        data.pkey = NULL;
        ret = 1;
    } else if (data.harderr) {
        ret = 0;
    }
end:
    EVP_PKEY_free(data.pkey);
    ossl_core_bio_free(cbio);
    BIO_free(bio);
    if (data.decoderctx != NULL)
        data.decoder->freectx(data.decoderctx);
    OSSL_DECODER_free(data.decoder);
    EVP_KEYMGMT_free(data.keymgmt);
    OPENSSL_free(allocated_query);
    if (ret == 1 || ret == OSSL_DECODER_DIRECT_FALLBACK) {
        if (marked)
            ERR_pop_to_mark();
        else
            ERR_clear_error();
    } else if (marked) {
        ERR_clear_last_mark();
    }
    return ret;
}

/**
 * @brief Read a tagged field with the shared PACKET DER-length reader.
 *
 * The shared reader accepts short lengths and up to two length octets.
 * Longer encodings and indefinite lengths retain compatibility fallback.
 * This limits direct routing, not the key sizes accepted through fallback.
 *
 * @param input input cursor, advanced to the field end on success
 * @param end exclusive input boundary
 * @param expected expected tag including class and constructed bits
 * @param body output start of the field contents within the input buffer
 * @param after output exclusive end of the field contents
 * @returns 1 on success, 0 for unsupported, truncated or mismatched framing.
 */
static int read_tlv(const unsigned char **input, const unsigned char *end,
    int expected, const unsigned char **body, const unsigned char **after)
{
    PACKET packet, contents;
    unsigned int tag;

    if (!PACKET_buf_init(&packet, *input, end - *input)
        || !PACKET_get_1(&packet, &tag) || tag != (unsigned int)expected
        || !ossl_decode_der_length(&packet, &contents))
        return 0;
    *body = PACKET_data(&contents);
    *after = *body + PACKET_remaining(&contents);
    *input = PACKET_data(&packet);
    return 1;
}

/** @brief Container shapes recognised by the routing layer. */
enum container_kind {
    CONTAINER_SPKI = 1, /**< SubjectPublicKeyInfo. */
    CONTAINER_PKCS8, /**< Plaintext PrivateKeyInfo. */
    CONTAINER_ENCRYPTED /**< EncryptedPrivateKeyInfo. */
};

/** @brief Input buffer boundaries shared by classification and algorithm inspection. */
struct key_envelope {
    const unsigned char *end; /**< End of the first encoded container. */
    const unsigned char *algbody; /**< Start of AlgorithmIdentifier contents. */
    const unsigned char *algend; /**< End of AlgorithmIdentifier contents. */
    int kind; /**< Recognised container kind, or zero if unrecognised. */
    int simple_version; /**< PKCS#8 version is the single byte zero. */
};

/** @brief Active member of key_container.data. */
enum container_storage {
    STORAGE_NONE, /**< No container data. */
    STORAGE_ALGORITHM_IDENTIFIER, /**< AlgorithmIdentifier stored directly. */
    STORAGE_PKCS8, /**< Allocated PrivateKeyInfo. */
    STORAGE_SPKI, /**< Allocated SubjectPublicKeyInfo. */
    STORAGE_ENCRYPTED /**< Allocated EncryptedPrivateKeyInfo. */
};

/**
 * @brief AlgorithmIdentifier and parameters used to select a key decoder.
 *
 * OID bytes point into the input buffer, which must remain valid until decoding
 * finishes. These structures and OID bytes must not be freed separately.
 */
struct algorithm_identifier {
    X509_ALGOR alg; /**< Algorithm OID and optional parameters. */
    ASN1_TYPE parameter; /**< NULL or OID parameter, when present. */
    ASN1_OBJECT parameter_oid; /**< Parameter OID whose bytes are in the input. */
    ASN1_OBJECT oid; /**< Algorithm OID whose bytes are in the input. */
};

/** @brief Key container data and the AlgorithmIdentifier used for decoding. */
struct key_container {
    enum container_storage storage; /**< Active data member and cleanup method. */
    const X509_ALGOR *alg; /**< AlgorithmIdentifier from the active data member; not freed separately. */
    union {
        struct algorithm_identifier algorithm_identifier; /**< Algorithm OID and parameters. */
        PKCS8_PRIV_KEY_INFO *pkcs8; /**< Owned template-decoded private-key container. */
        X509_PUBKEY *spki; /**< Owned public-key container without key construction. */
        X509_SIG *encrypted; /**< Owned encrypted PKCS#8 envelope. */
    } data; /**< Alternative representations of the current container. */
};

/**
 * @brief Free the active container object and reset its AlgorithmIdentifier.
 *
 * @param container routing state to clear; its storage remains caller-owned
 */
static void key_container_clear(struct key_container *container)
{
    switch (container->storage) {
    case STORAGE_PKCS8:
        PKCS8_PRIV_KEY_INFO_free(container->data.pkcs8);
        break;
    case STORAGE_SPKI:
        ossl_X509_PUBKEY_INTERNAL_free(container->data.spki);
        break;
    case STORAGE_ENCRYPTED:
        X509_SIG_free(container->data.encrypted);
        break;
    case STORAGE_NONE:
    case STORAGE_ALGORITHM_IDENTIFIER:
        break;
    }
    memset(container, 0, sizeof(*container));
}

/**
 * @brief Frame and classify the first definite-length key container; traditional
 * keys are not handled and use compatibility fallback.
 *
 * The recognised containers have these ASN.1 layouts:
 * @verbatim
 * PrivateKeyInfo:
 *   SEQUENCE { version INTEGER, algorithm AlgorithmIdentifier,
 *              privateKey OCTET STRING, ... }
 * SubjectPublicKeyInfo:
 *   SEQUENCE { algorithm AlgorithmIdentifier, publicKey BIT STRING }
 * EncryptedPrivateKeyInfo:
 *   SEQUENCE { encryptionAlgorithm AlgorithmIdentifier,
 *              encryptedData OCTET STRING }
 * AlgorithmIdentifier:
 *   SEQUENCE { algorithm OBJECT IDENTIFIER, parameters OPTIONAL }
 * @endverbatim
 *
 * An INTEGER followed by an AlgorithmIdentifier SEQUENCE selects PKCS#8.
 * Otherwise, the tag following the AlgorithmIdentifier distinguishes SPKI
 * (BIT STRING) from encrypted PKCS#8 (OCTET STRING). In encrypted PKCS#8,
 * the algorithm identifies the encryption scheme; the key algorithm is in
 * the plaintext recovered by decryption.
 *
 * The probe checks framing and the tags needed for classification. Algorithm
 * OIDs, parameters, version validity and key contents are checked during
 * subsequent inspection and decoding.
 *
 * Save the AlgorithmIdentifier boundaries for inspection without rereading its
 * header. PKCS#8 with unsupported algorithm framing uses template inspection
 * instead; its AlgorithmIdentifier boundaries remain NULL.
 *
 * @param der input buffer, possibly containing concatenated encoded objects
 * @param len number of available bytes
 * @param envelope output boundaries within the input buffer and container kind
 * @returns 1 for recognised framing, 0 for unsupported or invalid framing.
 */
static int probe(const unsigned char *der, long len,
    struct key_envelope *envelope)
{
    const unsigned char *cursor = der, *body, *end, *after;

    memset(envelope, 0, sizeof(*envelope));
    if (len <= 0
        || !read_tlv(&cursor, der + len, V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED,
            &body, &end)
        || body == end)
        return 0;
    envelope->end = end;
    cursor = body;
    if (*cursor == V_ASN1_INTEGER) {
        if (!read_tlv(&cursor, end, V_ASN1_INTEGER, &body, &after)
            || cursor == end || *cursor != (V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED))
            return 0;
        envelope->kind = CONTAINER_PKCS8;
        envelope->simple_version = after - body == 1 && *body == 0;
    }
    if (!read_tlv(&cursor, end, V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED,
            &envelope->algbody, &envelope->algend))
        return envelope->kind == CONTAINER_PKCS8;
    if (envelope->kind == CONTAINER_PKCS8)
        return 1;
    if (cursor == end)
        return 0;
    if (*cursor == V_ASN1_BIT_STRING)
        envelope->kind = CONTAINER_SPKI;
    else if (*cursor == V_ASN1_OCTET_STRING)
        envelope->kind = CONTAINER_ENCRYPTED;
    else
        return 0;
    return 1;
}

/**
 * @brief Inspect a key envelope with the existing d2i ASN.1 decoders.
 *
 * The decoded ASN.1 object belongs to container until key_container_clear().
 * Its AlgorithmIdentifier is stored in container->alg; no EVP_PKEY is constructed.
 *
 * @param der input buffer containing the complete encoded container
 * @param len number of encoded bytes
 * @param kind previously recognised container kind
 * @param container cleared routing state receiving the parsed data
 * @returns 1 on success, 0 for an unsupported or invalid container.
 */
static int inspect_d2i(const unsigned char *der, long len,
    int kind, struct key_container *container)
{
    const unsigned char *p = der, *encoded;
    const X509_ALGOR *a = NULL;
    int n;

    if (kind == CONTAINER_ENCRYPTED) {
        container->storage = STORAGE_ENCRYPTED;
        container->data.encrypted = d2i_X509_SIG(NULL, &p, len);
        return container->data.encrypted != NULL && p == der + len;
    }
    if (kind == CONTAINER_PKCS8) {
        int64_t version;

        container->storage = STORAGE_PKCS8;
        if ((container->data.pkcs8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, len)) == NULL
            || p != der + len
            || !PKCS8_pkey_get0(NULL, &encoded, &n, &a, container->data.pkcs8))
            return 0;
        if (!ASN1_INTEGER_get_int64(&version, container->data.pkcs8->version)
            || (version != 0 && version != 1)) {
            ERR_raise(ERR_LIB_ASN1, ASN1_R_ASN1_PARSE_ERROR);
            return 0;
        }
    } else {
        X509_ALGOR *mutable_alg = NULL;

        container->storage = STORAGE_SPKI;
        container->data.spki = ossl_d2i_X509_PUBKEY_INTERNAL(&p, len, NULL, NULL);
        if (container->data.spki == NULL || p != der + len
            || !X509_PUBKEY_get0_param(NULL, &encoded, &n, &mutable_alg, container->data.spki))
            return 0;
        a = mutable_alg;
    }
    if (n <= 0)
        return 0;
    container->alg = a;
    return 1;
}

/**
 * @brief Read a simple AlgorithmIdentifier without allocating a container.
 *
 * Only absent, NULL and OID parameters use this route. The provider decoder
 * validates the complete key representation. OID bytes remain in the input buffer.
 *
 * @param envelope previously classified container and AlgorithmIdentifier bounds
 * @param container cleared routing state receiving the parsed data
 * @returns 1 for supported SPKI/PKCS#8 algorithm data, 0 if templates are needed.
 */
static int inspect_algorithm_identifier(const struct key_envelope *envelope,
    struct key_container *container)
{
    const unsigned char *algbody = envelope->algbody, *algend = envelope->algend;
    const unsigned char *end = envelope->end, *p = algend, *body, *after;
    const unsigned char *oidbody, *oidend, *payload, *payloadend, *ap;
    ASN1_OBJECT oid = { 0 }, parameter_oid = { 0 };
    struct algorithm_identifier *algorithm_identifier;
    int private = envelope->kind == CONTAINER_PKCS8;
    int nid, param_type = V_ASN1_UNDEF;

    if (algbody == NULL || envelope->kind == CONTAINER_ENCRYPTED
        || (private && !envelope->simple_version))
        return 0;
    ap = algbody;
    if (!read_tlv(&ap, algend, V_ASN1_OBJECT, &oidbody, &oidend)
        || oidend == oidbody || oidend - oidbody > INT_MAX)
        return 0;
    oid.data = oidbody;
    oid.length = (int)(oidend - oidbody);
    nid = OBJ_obj2nid(&oid);
    if (ap != algend) {
        param_type = *ap;
        if (param_type != V_ASN1_NULL && param_type != V_ASN1_OBJECT)
            return 0;
        if (!read_tlv(&ap, algend, param_type, &body, &after)
            || ap != algend)
            return 0;
        if (param_type == V_ASN1_NULL) {
            if (body != after)
                return 0;
        } else {
            if (body == after || after - body > INT_MAX)
                return 0;
            parameter_oid.data = body;
            parameter_oid.length = (int)(after - body);
        }
    }
    if (!read_tlv(&p, end, private ? V_ASN1_OCTET_STRING : V_ASN1_BIT_STRING,
            &payload, &payloadend)
        || p != end || payload == payloadend)
        return 0;
    if (!private) {
        if (*payload != 0 || payloadend - payload < 2)
            return 0;
        payload++;
    }
    /* Populate the union only after all simple-container checks succeed. */
    algorithm_identifier = &container->data.algorithm_identifier;
    algorithm_identifier->oid = oid;
    algorithm_identifier->alg.algorithm = nid == NID_undef
        ? &algorithm_identifier->oid
        : OBJ_nid2obj(nid);
    if (param_type != V_ASN1_UNDEF) {
        algorithm_identifier->parameter.type = param_type;
        if (param_type == V_ASN1_OBJECT) {
            algorithm_identifier->parameter_oid = parameter_oid;
            algorithm_identifier->parameter.value.object
                = &algorithm_identifier->parameter_oid;
        }
        algorithm_identifier->alg.parameter = &algorithm_identifier->parameter;
    }
    container->storage = STORAGE_ALGORITHM_IDENTIFIER;
    container->alg = &algorithm_identifier->alg;
    return 1;
}

/**
 * @brief Inspect a key envelope for its AlgorithmIdentifier or encryption data.
 *
 * Discard errors from simple inspection before attempting template inspection.
 *
 * @param der input buffer containing the complete encoded container
 * @param envelope previously classified container and input buffer boundaries
 * @param container zero-initialised or previously initialised routing state
 * @returns 1 on success, 0 for an unsupported or invalid container.
 */
static int inspect(const unsigned char *der,
    const struct key_envelope *envelope, struct key_container *container)
{
    int marked = ERR_set_mark();

    key_container_clear(container);
    if (inspect_algorithm_identifier(envelope, container)) {
        ERR_clear_last_mark();
        return 1;
    }
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
    return inspect_d2i(der, envelope->end - der, envelope->kind, container);
}

/** @brief BIO_gets() result for a source without line-reading support. */
#define GETS_UNSUPPORTED (-2)

/** @brief Line-reading state for a bounded, caller-owned PEM input BIO. */
typedef struct {
    BIO *source; /**< Borrowed input BIO; not linked into the private filter. */
    size_t remaining; /**< Number of bytes still allowed from the input. */
    int gets_mode; /**< 0: unprobed, 1: BIO_gets supported, -1: byte-read fallback. */
} PEM_READER;

/**
 * @brief Read one bounded PEM line without consuming the following record.
 *
 * BIOs without BIO_gets support use byte reads. Errors from the initial
 * capability probe are discarded without removing earlier caller errors.
 *
 * @param bio private filter holding PEM_READER state
 * @param buf output line buffer
 * @param size output capacity including the terminating NUL
 * @returns number of bytes read, 0 at EOF/the input limit, or a negative BIO error.
 */
static int pem_gets(BIO *bio, char *buf, int size)
{
    PEM_READER *reader = BIO_get_data(bio);
    int ret;

    if (size <= 1 || reader->remaining == 0)
        return 0;
    if ((size_t)size - 1 > reader->remaining)
        size = (int)reader->remaining + 1;
    if (reader->gets_mode >= 0) {
        int marked = reader->gets_mode == 0 ? ERR_set_mark() : 0;

        ret = BIO_gets(reader->source, buf, size);
        if (ret == GETS_UNSUPPORTED) {
            reader->gets_mode = -1;
            if (marked)
                ERR_pop_to_mark();
            else
                ERR_clear_error();
        } else {
            if (reader->gets_mode == 0)
                ERR_clear_last_mark();
            reader->gets_mode = 1;
        }
    }
    if (reader->gets_mode < 0) {
        size_t n;

        /* Streams without gets need line reads without consuming the next record. */
        for (ret = 0; ret < size - 1; ret++) {
            if (!BIO_read_ex(reader->source, buf + ret, 1, &n) || n == 0)
                break;
            if (buf[ret] == '\n') {
                ret++;
                break;
            }
        }
        buf[ret] = '\0';
    }
    if (ret > 0)
        reader->remaining -= (size_t)ret;
    return ret;
}

/** @brief Immutable method for the private bounded PEM line reader. */
static const BIO_METHOD pem_input_method = {
    .type = BIO_TYPE_FILTER,
    .name = "key decoder PEM input",
    .bgets = pem_gets
};

/**
 * @brief Free a PEM record using its allocation mode and clear its DER data.
 *
 * A public-key read can skip private-key records in a mixed PEM stream, so DER
 * data is cleared even when the record was read into ordinary memory.
 *
 * @param label allocated PEM label, or NULL
 * @param header allocated PEM header, or NULL
 * @param der allocated DER buffer, or NULL
 * @param len number of DER bytes to clear
 * @param secure nonzero if PEM_FLAG_SECURE was used to read this record
 */
static void free_pem_record(char *label, char *header, unsigned char *der,
    size_t len, int secure)
{
    if (secure) {
        OPENSSL_secure_free(label);
        OPENSSL_secure_free(header);
        OPENSSL_secure_clear_free(der, len);
    } else {
        OPENSSL_free(label);
        OPENSSL_free(header);
        OPENSSL_clear_free(der, len);
    }
}

int ossl_decoder_try_read_pem_direct(BIO *in, int selection,
    OSSL_LIB_CTX *libctx, const char *propq,
    pem_password_cb *cb, void *arg, EVP_PKEY **out)
{
    const OSSL_PARAM empty[] = { OSSL_PARAM_END };
    PEM_READER reader = { in, INT_MAX, 0 };
    BIO *limited = NULL;
    struct ossl_passphrase_data_st pwdata = { 0 };
    struct key_container container = { 0 };
    struct key_envelope envelope;
    unsigned char *der = NULL, *plain = NULL;
    char *label = NULL, *header = NULL, pass[1024];
    const X509_ALGOR *pbe;
    const ASN1_OCTET_STRING *octets;
    EVP_PKEY *key = NULL;
    long derlen = 0;
    size_t passlen = 0;
    int private = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    unsigned int pem_flags = PEM_FLAG_EAY_COMPATIBLE | (private ? PEM_FLAG_SECURE : 0);
    int expected, plainlen = 0, ret = OSSL_DECODER_DIRECT_FALLBACK, marked = ERR_set_mark();

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        goto end;
    if ((limited = BIO_new(&pem_input_method)) == NULL) {
        ret = 0;
        goto end;
    }
    BIO_set_data(limited, &reader);
    BIO_set_init(limited, 1);
    /* The high-level caller supplies its existing cached PEM callback. */
    if (cb != NULL && !ossl_pw_set_pem_password_cb(&pwdata, cb, arg)) {
        ret = 0;
        goto end;
    }
    for (;;) {
        if (!PEM_read_bio_ex(limited, &label, &header, &der, &derlen, pem_flags))
            goto end;
        if (*header != '\0')
            goto end; /* Traditional encrypted PEM retains compatibility. */
        if (strcmp(label, PEM_STRING_PUBLIC) == 0)
            expected = CONTAINER_SPKI;
        else if (strcmp(label, PEM_STRING_PKCS8INF) == 0)
            expected = CONTAINER_PKCS8;
        else if (strcmp(label, PEM_STRING_PKCS8) == 0)
            expected = CONTAINER_ENCRYPTED;
        else
            goto end;
        if (private == (expected != CONTAINER_SPKI))
            break;
        /* Preserve high-level selection when a PEM stream contains both. */
        free_pem_record(label, header, der, (size_t)derlen, private);
        label = NULL;
        header = NULL;
        der = NULL;
        derlen = 0;
    }
    if (!probe(der, derlen, &envelope)
        || envelope.end != der + derlen || envelope.kind != expected
        || !inspect(der, &envelope, &container))
        goto end;
    ret = 0;
    if (envelope.kind == CONTAINER_ENCRYPTED) {
        if (container.data.encrypted == NULL || pwdata.type == 0
            || !ossl_pw_get_passphrase(pass, sizeof(pass), &passlen, empty, 0, &pwdata)
            || passlen > sizeof(pass))
            goto end;
        X509_SIG_get0(container.data.encrypted, &pbe, &octets);
        if (!PKCS12_pbe_crypt_ex(pbe, pass, (int)passlen,
                ASN1_STRING_get0_data(octets), ASN1_STRING_get_length(octets),
                &plain, &plainlen, 0, libctx, propq))
            goto end;
        OPENSSL_cleanse(pass, sizeof(pass));
        if (plainlen <= 0 || !probe(plain, plainlen, &envelope)
            || envelope.end != plain + plainlen || envelope.kind != CONTAINER_PKCS8
            || !inspect(plain, &envelope, &container))
            goto end;
    }
    ret = ossl_decoder_try_decode_direct(libctx, propq, container.alg,
        plain != NULL ? plain : der, plain != NULL ? (size_t)plainlen : (size_t)derlen,
        private ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
        envelope.kind == CONTAINER_SPKI ? "SubjectPublicKeyInfo" : "PrivateKeyInfo",
        NULL, &key);
    if (ret == 1) {
        EVP_PKEY_free(*out);
        *out = key;
        key = NULL;
    }
end:
    EVP_PKEY_free(key);
    key_container_clear(&container);
    BIO_free(limited);
    ossl_pw_clear_passphrase_data(&pwdata);
    OPENSSL_cleanse(pass, sizeof(pass));
    OPENSSL_clear_free(plain, plainlen > 0 ? (size_t)plainlen : 0);
    free_pem_record(label, header, der, derlen > 0 ? (size_t)derlen : 0, private);
    if (ret == 1 || ret == OSSL_DECODER_DIRECT_FALLBACK) {
        if (marked)
            ERR_pop_to_mark();
        else
            ERR_clear_error();
    } else {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        if (marked)
            ERR_clear_last_mark();
    }
    return ret;
}

int ossl_decoder_try_read_pkcs8_der_direct(EVP_PKEY **out, const unsigned char **in, long len,
    const char *keytype, OSSL_LIB_CTX *libctx, const char *propq)
{
    struct key_container container = { 0 };
    struct key_envelope envelope;
    EVP_PKEY *key = NULL;
    long total;
    int ret = OSSL_DECODER_DIRECT_FALLBACK, marked;

    if (in == NULL || *in == NULL || len <= 0 || len > INT_MAX)
        return OSSL_DECODER_DIRECT_FALLBACK;
    marked = ERR_set_mark();
    if (!probe(*in, len, &envelope))
        goto end;
    if (envelope.kind != CONTAINER_PKCS8)
        goto end;
    /* The input may contain concatenated DER objects. Inspect and decode only
     * the first container, advancing the caller's cursor only on success.
     */
    total = envelope.end - *in;
    ret = 0;
    if (!inspect(*in, &envelope, &container))
        goto end;
    ret = ossl_decoder_try_decode_direct(libctx, propq, container.alg, *in, total,
        EVP_PKEY_KEYPAIR, "PrivateKeyInfo", keytype, &key);
    if (ret == 1) {
        EVP_PKEY_free(*out);
        *out = key;
        key = NULL;
        *in += total;
    }
end:
    EVP_PKEY_free(key);
    key_container_clear(&container);
    if (ret == 1 || ret == OSSL_DECODER_DIRECT_FALLBACK) {
        if (marked)
            ERR_pop_to_mark();
        else
            ERR_clear_error();
    } else if (marked) {
        ERR_clear_last_mark();
    }
    return ret;
}
