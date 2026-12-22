/*
 * Copyright 2002-2021 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <openssl/crypto.h>
#include "internal/cryptlib.h"
#include <openssl/conf.h>
#include <openssl/x509.h>
#include <openssl/asn1.h>
#include "internal/provider.h"
#include <openssl/trace.h>
#include "crypto/rand.h"
#include "internal/upki.h"
#include "conf_local.h"

#if defined(OPENSSL_NO_UPKI)
static int upki_absent_conf_init(CONF_IMODULE *md, const CONF *cnf)
{
    OSSL_TRACE(CONF, "Ignoring UPKI module: this build has no UPKI\n");
    return 1;
}

/*
 * A build without UPKI accepts an upki section and does nothing with it,
 * so that a configuration file written for a build that has UPKI leaves
 * the modules named after it in the initialization section loadable.
 */
void ossl_upki_add_conf_module(void)
{
    CONF_module_add("upki_section", upki_absent_conf_init, NULL);
}
#endif /* defined(OPENSSL_NO_UPKI) */

/* Load all OpenSSL builtin modules */

void OPENSSL_load_builtin_modules(void)
{
    /* Add builtin modules here */
    ASN1_add_oid_module();
    ASN1_add_stable_module();
    EVP_add_alg_module();
    ossl_config_add_ssl_module();
    ossl_provider_add_conf_module();
    ossl_random_add_conf_module();
    ossl_upki_add_conf_module();
}
