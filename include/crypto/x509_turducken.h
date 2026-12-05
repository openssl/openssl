/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/**
 * @file x509_turducken.h
 * Reconstruction of the alternate certificates embedded in an outer
 * certificate.
 * @see https://datatracker.ietf.org/doc/draft-davidben-lamps-turducken-certs-02/
 */

#if !defined(OSSL_CRYPTO_X509_TURDUCKEN_H)
#define OSSL_CRYPTO_X509_TURDUCKEN_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/x509.h>
#include "internal/bytestring.h"

/**
 * @struct ossl_x509_turducken_st
 * @brief An iterator over the alternate certificates embedded in an outer
 * certificate (draft-davidben-lamps-turducken-certs-02 section 5). It points
 * into the DER of the outer TBSCertificate, which must outlive it.
 */
typedef struct ossl_x509_turducken_st {
    CBS issuer_fields; /**< The outer serialNumber, signature and issuer */
    CBS subject_fields; /**< The outer validity, subject and subjectPublicKeyInfo */
    CBS extensions; /**< The outer extensions, without the final one */
    size_t extensions_count; /**< The number of extensions in extensions */
    CBS scts; /**< The unread entries of the SignedCertificateTimestampList */
} OSSL_X509_TURDUCKEN;

/**
 * @brief Start iterating over the alternate certificates embedded in an outer
 * certificate.
 *
 * Fails unless tbs is exactly one v3 TBSCertificate with no unique
 * identifiers whose final extension is id-ce-embeddedSCT-CTv1 (section 5.1
 * step 1).  The caller checks that the outer certificate's signatureAlgorithm
 * equals the signature field of tbs.
 *
 * @param turducken the iterator to initialise
 * @param tbs the DER of the outer certificate's TBSCertificate
 * @param tbs_len the length of tbs
 * @returns 1 if the outer certificate can hold alternate certificates, 0
 *          otherwise.
 */
int ossl_x509_turducken_init(OSSL_X509_TURDUCKEN *turducken,
    const uint8_t *tbs, size_t tbs_len);

/**
 * @brief Start iterating over the alternate certificates embedded in an outer
 * certificate.
 *
 * Fails unless x was decoded from DER and not modified since, its
 * signatureAlgorithm equals the signature field of its TBSCertificate, and
 * ossl_x509_turducken_init() accepts its TBSCertificate (section 5.1 step 1).
 *
 * @param turducken the iterator to initialise
 * @param x the outer certificate, which must outlive the iterator and not be
 *        modified while it is in use
 * @returns 1 if the outer certificate can hold alternate certificates, 0
 *          otherwise.
 */
int ossl_x509_turducken_init_x509(OSSL_X509_TURDUCKEN *turducken,
    const X509 *x);

/**
 * @brief Reconstruct the alternate certificate of the next
 * alternate_issuer_info entry (section 5.1).
 *
 * If the entry does not decode, does not fit the outer certificate, or
 * carries a forbidden issuer-specific extension (section 5.2), it is
 * consumed and *out_der is set to NULL.
 *
 * @param turducken the iterator
 * @param out_sig_alg set to the alternate certificate's signatureAlgorithm,
 *        pointing into the outer TBSCertificate
 * @param out_der set to the DER of the alternate certificate, which the caller
 *        frees with OPENSSL_free(), or to NULL if the entry was not usable
 * @param out_der_len set to the length of *out_der
 * @returns 1 if an alternate_issuer_info entry was consumed, 0 when there are
 *          no more or on allocation failure.
 */
int ossl_x509_turducken_next(OSSL_X509_TURDUCKEN *turducken, CBS *out_sig_alg,
    uint8_t **out_der, size_t *out_der_len);

#endif /* !defined(OSSL_CRYPTO_X509_TURDUCKEN_H) */
