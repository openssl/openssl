/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_SECURITY_LEVEL_H
#define OSSL_INTERNAL_SECURITY_LEVEL_H
#pragma once

#include <stddef.h>
#include <openssl/e_os2.h>
#include "internal/nelem.h"

/* Map TLS security levels and X.509 authentication levels to security bits. */
static ossl_inline int ossl_security_level_bits(int level, int *levelp)
{
    static const int minbits_table[] = { 0, 80, 112, 128, 192, 256 };
    const int max_level = (int)OSSL_NELEM(minbits_table) - 1;

    if (level > max_level)
        level = max_level;
    else if (level < 0)
        level = 0;

    if (levelp != NULL)
        *levelp = level;

    return minbits_table[level];
}
#endif
