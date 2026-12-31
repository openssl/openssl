/*
 * Copyright 2016-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_CRYPTO_OBJECTS_H)
#define OSSL_CRYPTO_OBJECTS_H

#include <openssl/objects.h>

void ossl_obj_cleanup_int(void);

/**
 * @brief Looks up a NID by short name in the static object tables only.
 *
 * Unlike OBJ_sn2nid() this function does not consult the dynamically
 * added object database and therefore never triggers implicit config
 * loading, which makes it safe to call from low-level fetch paths
 * (such as legacy NID resolution for provider-fetched algorithms).
 *
 * @param s The short name to look up.
 *
 * @returns The matching NID, or NID_undef if no static object with
 *          the given short name exists.
 */
int ossl_obj_sn2nid_static(const char *s);

/**
 * @brief Looks up a NID by long name in the static object tables only.
 *
 * Unlike OBJ_ln2nid() this function does not consult the dynamically
 * added object database and therefore never triggers implicit config
 * loading, which makes it safe to call from low-level fetch paths
 * (such as legacy NID resolution for provider-fetched algorithms).
 *
 * @param s The long name to look up.
 *
 * @returns The matching NID, or NID_undef if no static object with
 *          the given long name exists.
 */
int ossl_obj_ln2nid_static(const char *s);

#endif /* !defined(OSSL_CRYPTO_OBJECTS_H) */
