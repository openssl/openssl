/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Demo: query a certificate's signature algorithm parameters through
 * X509_get_signature_info_ex().
 *
 * Usage: x509_sig_params <cert.pem> [param-name]
 *
 * With <param-name>, the value of that parameter is printed.  Without it,
 * all available parameters are listed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/err.h>

static X509 *load_cert(const char *file)
{
    BIO *bio = BIO_new_file(file, "r");
    X509 *x = NULL;

    if (bio != NULL)
        x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return x;
}

static void print_param(const OSSL_PARAM *p)
{
    switch (p->data_type) {
    case OSSL_PARAM_UTF8_STRING:
        printf("%s = %s\n", p->key, (const char *)p->data);
        break;
    case OSSL_PARAM_OCTET_STRING: {
        const unsigned char *d = p->data;
        size_t i;

        printf("%s = ", p->key);
        for (i = 0; i < p->data_size; i++)
            printf("%02X", d[i]);
        printf("\n");
        break;
    }
    case OSSL_PARAM_INTEGER: {
        int64_t v;

        if (OSSL_PARAM_get_int64(p, &v))
            printf("%s = %lld\n", p->key, (long long)v);
        break;
    }
    case OSSL_PARAM_UNSIGNED_INTEGER: {
        uint64_t v;

        if (OSSL_PARAM_get_uint64(p, &v))
            printf("%s = %llu\n", p->key, (unsigned long long)v);
        break;
    }
    default:
        printf("%s = <unprintable type>\n", p->key);
        break;
    }
}

int main(int argc, char *argv[])
{
    const char *certfile, *wanted = NULL;
    X509 *x = NULL;
    EVP_SIGNATURE *sig = NULL;
    char **keytypes = NULL, **kt;
    OSSL_PARAM *params = NULL, *p;
    int ret = EXIT_FAILURE;

    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: %s <cert.pem> [param-name]\n", argv[0]);
        return EXIT_FAILURE;
    }
    certfile = argv[1];
    if (argc == 3)
        wanted = argv[2];

    if ((x = load_cert(certfile)) == NULL) {
        fprintf(stderr, "Cannot load certificate from %s\n", certfile);
        goto end;
    }

    if (!X509_get_signature_info_ex(x, NULL, NULL, &sig, &keytypes, &params)) {
        fprintf(stderr, "Cannot get signature info\n");
        goto end;
    }

    printf("Signature algorithm: %s\n", EVP_SIGNATURE_get0_name(sig));
    printf("Key types:");
    if (keytypes != NULL)
        for (kt = keytypes; *kt != NULL; kt++)
            printf(" %s", *kt);
    printf("\n");

    if (wanted != NULL) {
        if ((p = OSSL_PARAM_locate(params, wanted)) == NULL) {
            fprintf(stderr, "Parameter '%s' not available\n", wanted);
            goto end;
        }
        print_param(p);
    } else if (params != NULL) {
        for (p = params; p->key != NULL; p++)
            print_param(p);
    }
    ret = EXIT_SUCCESS;
 end:
    if (ret != EXIT_SUCCESS)
        ERR_print_errors_fp(stderr);
    OSSL_PARAM_free(params);
    OPENSSL_free(keytypes);
    EVP_SIGNATURE_free(sig);
    X509_free(x);
    return ret;
}
