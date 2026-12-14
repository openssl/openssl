/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * The trust anchor state of an X509_STORE, read by libssl to build the
 * trust_anchors extension.  libssl builds its own copy of this file (see
 * ssl/build.info), as libcrypto does not export these functions.
 */

#include <openssl/x509.h>

#include "crypto/x509.h"
#include "internal/packet.h"
#include "x509_local.h"

int ossl_x509_store_has_trust_anchor_ids(X509_STORE *store)
{
    int ret;

    if (store == NULL || !CRYPTO_THREAD_read_lock(store->lock))
        return 0;
    ret = sk_OSSL_MTC_CA_num(store->mtc_cas) > 0
        || store->trust_anchor_ids_len > 0;
    CRYPTO_THREAD_unlock(store->lock);
    return ret;
}

int ossl_x509_store_put_trust_anchor_ids(X509_STORE *store, WPACKET *pkt)
{
    int i, ret = 0;

    if (store == NULL)
        return 1;
    if (!CRYPTO_THREAD_read_lock(store->lock))
        return 0;
    for (i = 0; i < sk_OSSL_MTC_CA_num(store->mtc_cas); i++) {
        if (!ossl_mtc_ca_put_advertised_ids(
                sk_OSSL_MTC_CA_value(store->mtc_cas, i), pkt))
            goto err;
    }
    ret = WPACKET_memcpy(pkt, store->trust_anchor_ids,
        store->trust_anchor_ids_len);
err:
    CRYPTO_THREAD_unlock(store->lock);
    return ret;
}
