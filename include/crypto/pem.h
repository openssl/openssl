/*
 * Copyright 2018-2025 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_PEM_H
#define OSSL_INTERNAL_PEM_H
#pragma once

#include <openssl/pem.h>
#include "crypto/types.h"
#include "internal/packet.h"

/* Found in crypto/pem/pvkfmt.c */

/* Maximum length of a blob after header */
#define BLOB_MAX_LENGTH 102400

/**
 * @brief Parse the 16 byte header of an MSBLOB key blob.
 *
 * Reads bType, bVersion, reserved, aiKeyAlg, magic and bitlen from @p pkt
 * and checks them against what the caller expects.
 *
 * @param pkt packet positioned at the start of the blob; on success it is
 *            left just past the header
 * @param pmagic set to the blob magic number
 * @param pbitlen set to the key size in bits
 * @param pisdss 1 to expect DSA, 0 to expect RSA, -1 for either; set to the
 *               type found
 * @param pispub 1 to expect a public key, 0 a private key, -1 for either;
 *               set to the kind found
 * @returns 1 on success, 0 on a parse or type error, -1 on an unknown magic
 */
int ossl_do_blob_header(PACKET *pkt, unsigned int *pmagic,
    unsigned int *pbitlen, int *pisdss, int *pispub);
unsigned int ossl_blob_length(unsigned bitlen, int isdss, int ispub);
/**
 * @brief Parse the header of a PVK file.
 *
 * @param pkt packet positioned at the start of the header; on success it is
 *            left just past the header
 * @param skip_magic nonzero if the magic number was already consumed
 * @param isdss 1 to expect DSA, 0 to expect RSA, -1 for either; set to the
 *              type found
 * @param psaltlen set to the salt length
 * @param pkeylen set to the key blob length
 * @returns 1 on success, 0 on failure
 */
int ossl_do_PVK_header(PACKET *pkt, int skip_magic, int *isdss,
    unsigned int *psaltlen, unsigned int *pkeylen);
#ifndef OPENSSL_NO_DEPRECATED_3_0
#ifndef OPENSSL_NO_DSA
/**
 * @brief Decode the DSA key that follows an MSBLOB header.
 *
 * @param pkt packet positioned just past the blob header; on success it is
 *            left just past the key components read
 * @param bitlen key size in bits, from the header
 * @param ispub 1 for a public key blob, 0 for a private key blob
 * @returns the new DSA key, or NULL if @p pkt is too short or on error
 */
DSA *ossl_b2i_DSA_after_header(PACKET *pkt, unsigned int bitlen, int ispub);
#endif
/**
 * @brief Decode the RSA key that follows an MSBLOB header.
 *
 * @param pkt packet positioned just past the blob header; on success it is
 *            left just past the key components read
 * @param bitlen key size in bits, from the header
 * @param ispub 1 for a public key blob, 0 for a private key blob
 * @returns the new RSA key, or NULL if @p pkt is too short or on error
 */
RSA *ossl_b2i_RSA_after_header(PACKET *pkt, unsigned int bitlen, int ispub);
#endif
EVP_PKEY *ossl_b2i(const unsigned char **in, unsigned int length, int *ispub);
EVP_PKEY *ossl_b2i_bio(BIO *in, int *ispub);

#ifndef OPENSSL_NO_DEPRECATED_3_0
#ifndef OPENSSL_NO_DSA
DSA *b2i_DSA_PVK_bio(BIO *in, pem_password_cb *cb, void *u);
DSA *b2i_DSA_PVK_bio_ex(BIO *in, pem_password_cb *cb, void *u,
    OSSL_LIB_CTX *libctx, const char *propq);
#endif
RSA *b2i_RSA_PVK_bio(BIO *in, pem_password_cb *cb, void *u);
RSA *b2i_RSA_PVK_bio_ex(BIO *in, pem_password_cb *cb, void *u,
    OSSL_LIB_CTX *libctx, const char *propq);
#endif

#endif
