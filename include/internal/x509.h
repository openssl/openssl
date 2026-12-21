/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_X509_H
#define OSSL_INTERNAL_X509_H
#pragma once

#include <openssl/bio.h>
#include <openssl/e_os2.h>

/**
 * @brief Print a certificate alias with control characters escaped.
 *
 * The alias is unsigned side data read from the input file; printing it
 * raw would let a crafted alias inject extra lines (e.g. a whole PEM
 * block) into the output of "openssl x509 -text" or "openssl x509
 * -alias".  Control characters (including newline), DEL and backslash
 * are printed as \XX; all other bytes, including UTF-8, are unchanged.
 *
 * This is a static inline so that both libcrypto (X509_aux_print()) and
 * the x509 app can share it: apps cannot call libcrypto-internal
 * symbols, and this does not warrant a new exported symbol.
 *
 * @param out   BIO to print to.
 * @param alias Alias bytes, not necessarily NUL-terminated.
 * @param len   Number of alias bytes to print.
 * @return 1 on success, 0 if writing to @p out fails.
 */
static ossl_inline int ossl_x509_aux_print_alias(BIO *out,
    const unsigned char *alias, int len)
{
    int i;

    for (i = 0; i < len; i++) {
        unsigned char c = alias[i];

        if (c < 0x20 || c == 0x7f || c == '\\') {
            if (BIO_printf(out, "\\%02X", c) <= 0)
                return 0;
        } else if (BIO_write(out, &c, 1) != 1) {
            return 0;
        }
    }
    return 1;
}

#endif
