/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_CRYPTO_OCSP_H)
#define OSSL_CRYPTO_OCSP_H
#pragma once

#include <openssl/ocsp.h>

#ifndef OPENSSL_NO_OCSP
/* OCSP_check_validity() with the time |now| instead of the current time */
int ossl_ocsp_check_validity(ASN1_GENERALIZEDTIME *thisupd,
    ASN1_GENERALIZEDTIME *nextupd, long nsec, long maxsec, int64_t now);
/* OCSP_basic_verify() that uses the verification time of |vpm|, if it has one */
int ossl_ocsp_basic_verify(OCSP_BASICRESP *bs, const STACK_OF(X509) *certs,
    X509_STORE *st, unsigned long flags, const X509_VERIFY_PARAM *vpm);
#endif

#endif
