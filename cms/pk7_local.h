/*
 * Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_LIBCRYPTO_PKCS7_PK7_LOCAL_H)
#define OSSL_LIBCRYPTO_PKCS7_PK7_LOCAL_H

#include "crypto/pkcs7.h"

/*
 * The public PKCS7 state field once held PKCS7_S_HEADER/BODY/TAIL; those
 * values are no longer used but remain public.  Use a separate bit of the
 * field, clear of the public values, as an internal flag.
 *
 * Set when streaming is set up, where the encoder writes the content out.
 * When it is not set and the content is not detached, the content octet
 * string is filled at dataFinal time from the memory BIO PKCS7_dataInit()
 * creates.
 */
#define PKCS7_STATE_STREAMING 0x100

/**
 * @brief Get the octet string that holds the content of p7 when streaming.
 * For the enveloped types it is created if it is not already present.
 * @param p7 the PKCS7 to get the content octet string of
 * @returns the octet string, owned by p7, or NULL if the type of p7 or of its
 * content is not supported, or on failure
 */
ASN1_OCTET_STRING *ossl_pkcs7_get0_stream_content(PKCS7 *p7);

/**
 * @brief Prepare the content of p7 for indefinite-length streaming.
 * The content octet string is created if it is not already present, and the
 * content is recorded as a streaming placeholder in the state field.
 * @param p7 the PKCS7 to prepare for streaming
 * @returns 1 on success, 0 on failure
 */
int ossl_pkcs7_stream(PKCS7 *p7);

/**
 * @brief Get the certificates in a signed or signedAndEnveloped PKCS7.
 * @param p7 the PKCS7 to get the certificates of
 * @returns the certificates, owned by p7, or NULL if it has none or is of
 * another type
 */
STACK_OF(X509) *pkcs7_get0_certificates(const PKCS7 *p7);

/**
 * @brief Get the library context and property query holder of p7.
 * @param p7 the PKCS7, which may be NULL
 * @returns the PKCS7_CTX, owned by p7, or NULL if p7 is NULL
 */
const PKCS7_CTX *ossl_pkcs7_get0_ctx(const PKCS7 *p7);

/**
 * @brief Get the library context of a PKCS7_CTX.
 * @param ctx the PKCS7_CTX, which may be NULL
 * @returns the library context, or NULL if ctx is NULL or has none
 */
OSSL_LIB_CTX *ossl_pkcs7_ctx_get0_libctx(const PKCS7_CTX *ctx);

/**
 * @brief Get the property query of a PKCS7_CTX.
 * @param ctx the PKCS7_CTX, which may be NULL
 * @returns the property query, owned by ctx, or NULL if ctx is NULL or has none
 */
const char *ossl_pkcs7_ctx_get0_propq(const PKCS7_CTX *ctx);

/**
 * @brief Set the library context and property query of one PKCS7 on another.
 * The property query is copied, and the signer infos of the target are pointed
 * at its PKCS7_CTX.
 * @param from the PKCS7 to take the library context and property query from
 * @param to the PKCS7 to set them on
 * @returns 1 on success, 0 on failure
 */
int ossl_pkcs7_ctx_propagate(const PKCS7 *from, PKCS7 *to);

#endif /* !defined(OSSL_LIBCRYPTO_PKCS7_PK7_LOCAL_H) */
