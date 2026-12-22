/*
 * Copyright 2018-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdint.h>
#include <string.h>

#include <openssl/pem.h>
#include <openssl/cms.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/rsa.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include "../crypto/cms/cms_local.h" /* for d.signedData and d.envelopedData */

#include "testutil.h"

static X509 *cert = NULL;
static EVP_PKEY *privkey = NULL;
static X509 *ed448_cert = NULL;
static EVP_PKEY *ed448_privkey = NULL;
static X509 *cert2 = NULL;
static EVP_PKEY *privkey2 = NULL;
static char *derin = NULL;
static char *too_long_iv_cms_in = NULL;
static char *pwri_kek_oob_der_in = NULL;
static char *pwri_kek_no_iv_in = NULL;
static char *ec_recip_in = NULL;

/*
 * This is our bad cms data, it contains an AuthEnvelopedData field
 * with a CIPHER OID set to AES-256-OFB
 */
static const unsigned char bad_cms_der[452] = {
    0x30, 0x82, 0x01, 0xc0, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x01, 0x09, 0x10, 0x01, 0x17, 0xa0, 0x82, 0x01, 0xaf, 0x30, 0x82, 0x01,
    0xab, 0x02, 0x01, 0x00, 0x31, 0x82, 0x01, 0x44, 0x30, 0x82, 0x01, 0x40,
    0x02, 0x01, 0x00, 0x30, 0x28, 0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x05, 0x52, 0x65, 0x63, 0x69, 0x70, 0x02,
    0x14, 0x1a, 0x5c, 0x04, 0x9b, 0x3a, 0x64, 0xff, 0xd4, 0x63, 0xde, 0x4f,
    0x90, 0xe5, 0x76, 0xe2, 0x18, 0xe8, 0x5c, 0x9e, 0xd7, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x04, 0x82, 0x01, 0x00, 0x18, 0xcf, 0x9f, 0x44, 0x95, 0x79, 0xe9, 0x96,
    0x7d, 0x0f, 0xd1, 0xb4, 0xc2, 0x38, 0xb0, 0xc9, 0x76, 0xd5, 0xba, 0x08,
    0x5c, 0xbf, 0xc3, 0x30, 0xea, 0x3a, 0x68, 0xa4, 0xba, 0x99, 0x4c, 0x70,
    0x97, 0xb8, 0xa9, 0xce, 0x71, 0x4c, 0x54, 0xa3, 0xfd, 0x81, 0x9e, 0x15,
    0x63, 0xb7, 0x23, 0x46, 0x17, 0x69, 0xaf, 0x8f, 0xbd, 0xa3, 0x54, 0x23,
    0xf3, 0xf5, 0x35, 0xa8, 0xd4, 0x9c, 0xec, 0xe1, 0x17, 0x2c, 0x6d, 0x0b,
    0xad, 0xc0, 0xe9, 0x1d, 0xd1, 0x8d, 0x59, 0xd5, 0x29, 0xc6, 0x40, 0xc4,
    0xcd, 0x4e, 0x87, 0x70, 0x19, 0x5d, 0x88, 0x50, 0xbd, 0x4a, 0x13, 0xb3,
    0xef, 0x0c, 0x6d, 0x6a, 0xc5, 0x51, 0xbb, 0x5c, 0x39, 0x17, 0xda, 0xb1,
    0x71, 0x17, 0x88, 0xfb, 0x6a, 0xef, 0x7f, 0x85, 0xa7, 0x04, 0x71, 0xc7,
    0x83, 0x91, 0xb3, 0x30, 0x1b, 0x3d, 0x18, 0x7f, 0x63, 0xbf, 0x42, 0x7c,
    0xae, 0x6f, 0xae, 0xa1, 0x17, 0x84, 0xfd, 0x67, 0x2a, 0x4f, 0x4c, 0xe9,
    0x05, 0x26, 0x2c, 0xd5, 0xab, 0x0c, 0xcf, 0xdc, 0x3f, 0x24, 0xcf, 0x71,
    0x26, 0x7a, 0x1f, 0xf7, 0xc9, 0x92, 0x5e, 0xb6, 0x3d, 0x7f, 0xc3, 0x08,
    0xd3, 0xad, 0xc0, 0xc8, 0x4f, 0x42, 0x0c, 0xf3, 0xac, 0x23, 0x11, 0xdf,
    0x75, 0x84, 0x69, 0x8c, 0xa6, 0x59, 0x43, 0xfb, 0xf7, 0x6b, 0x62, 0xf0,
    0xf7, 0x35, 0x07, 0xc4, 0xf8, 0xd5, 0x12, 0x4a, 0x16, 0x62, 0xbc, 0x04,
    0xaa, 0x9a, 0x2e, 0xb2, 0x1a, 0xfa, 0x4c, 0x82, 0xce, 0x9e, 0xa8, 0x6d,
    0xc1, 0x29, 0x59, 0xe0, 0x33, 0xb5, 0xa6, 0x47, 0x09, 0x2e, 0xbf, 0x60,
    0xa6, 0xb3, 0x21, 0xa0, 0x15, 0xac, 0x92, 0x29, 0xb5, 0xe6, 0xe0, 0xd4,
    0x8b, 0xd8, 0x21, 0xe2, 0x17, 0x98, 0xd1, 0x11, 0x5d, 0xc5, 0xae, 0x24,
    0xe8, 0x92, 0xdb, 0x96, 0xa3, 0x5b, 0x58, 0xa7, 0x30, 0x4c, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2b, 0x04, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x80, 0x20, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/*
 * This array represents a der encoded contentinfo structure addressed to
 * servercert.pem, with the tag value of the aes-256-gcm cipher used to encrypt
 * the contents of the mssages down to 1 byte.  Decoding it should fail
 */
static const unsigned char one_byte_mac_cms_der[423] = {
    0x30, 0x82, 0x01, 0xa3, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x01, 0x09, 0x10, 0x01, 0x17, 0xa0, 0x82, 0x01, 0x92, 0x30, 0x82, 0x01,
    0x8e, 0x02, 0x01, 0x00, 0x31, 0x82, 0x01, 0x33, 0x30, 0x82, 0x01, 0x2f,
    0x02, 0x01, 0x00, 0x30, 0x17, 0x30, 0x12, 0x31, 0x10, 0x30, 0x0e, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x07, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43,
    0x41, 0x02, 0x01, 0x02, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x82, 0x01, 0x00, 0x10,
    0x3a, 0x8c, 0xee, 0x4e, 0xe2, 0x1f, 0xfe, 0xcc, 0x28, 0x39, 0x9e, 0x46,
    0xbe, 0xa7, 0xd5, 0x02, 0x2a, 0x53, 0x06, 0x5f, 0x94, 0x6b, 0x69, 0x6d,
    0x2d, 0xe8, 0x44, 0xa6, 0x43, 0x52, 0x82, 0x89, 0x2d, 0xf1, 0x9b, 0xb9,
    0x9e, 0xa4, 0x8d, 0x77, 0xf1, 0xd2, 0x8e, 0x86, 0x79, 0x06, 0x3e, 0x90,
    0xf0, 0xca, 0x9e, 0xb5, 0x35, 0xd5, 0x89, 0xf0, 0x7c, 0x06, 0xa0, 0x91,
    0xbf, 0xf4, 0x61, 0xaa, 0x5c, 0x99, 0xa3, 0x64, 0x15, 0xfd, 0xf9, 0x90,
    0xf0, 0xf3, 0x25, 0x5b, 0x48, 0xa1, 0xfb, 0x7a, 0xce, 0x63, 0xdc, 0xa9,
    0xfe, 0x7c, 0xbe, 0x9c, 0xaa, 0xd3, 0x42, 0x0e, 0x4a, 0xc3, 0x4b, 0x4e,
    0x76, 0x6d, 0x52, 0x54, 0x85, 0x4e, 0xab, 0x50, 0x2c, 0x5f, 0xc2, 0x8b,
    0x9f, 0x1f, 0x0f, 0x8a, 0x7c, 0xb3, 0x0a, 0xde, 0x50, 0x9b, 0xef, 0x89,
    0xf2, 0xea, 0x07, 0xca, 0x11, 0x76, 0x29, 0xaf, 0xe4, 0x59, 0x28, 0x19,
    0x48, 0x96, 0x67, 0xdd, 0xdd, 0x01, 0xf0, 0x14, 0xbe, 0x3d, 0xa5, 0xa3,
    0x83, 0x21, 0x39, 0x29, 0xb7, 0x8f, 0xb7, 0xf4, 0x85, 0x05, 0xee, 0xca,
    0xbb, 0xbd, 0xc0, 0xaf, 0x0d, 0xf1, 0xef, 0x5f, 0x06, 0x05, 0xeb, 0x0e,
    0x55, 0xf0, 0x7e, 0x13, 0x1a, 0x2a, 0x37, 0xd4, 0xba, 0x26, 0xc8, 0x2e,
    0x6b, 0xc3, 0xe1, 0xcf, 0x28, 0xab, 0x0d, 0xab, 0xdd, 0xa7, 0xf4, 0xd3,
    0x59, 0xcd, 0xc7, 0x2d, 0xa1, 0x56, 0x5f, 0x47, 0x77, 0x27, 0x17, 0x71,
    0xae, 0x75, 0xc8, 0x71, 0x58, 0xf9, 0xab, 0x67, 0xda, 0x23, 0x62, 0xa0,
    0x6d, 0xe5, 0x2d, 0x06, 0xb8, 0xc0, 0xac, 0xaa, 0x38, 0xa4, 0x0d, 0xb5,
    0xb2, 0xce, 0xa7, 0x26, 0x0d, 0x3a, 0x88, 0x2f, 0x8d, 0x6c, 0xa0, 0xf6,
    0x94, 0xf2, 0x2c, 0x37, 0x03, 0xaf, 0x67, 0x5c, 0xf3, 0x2c, 0xfb, 0xe8,
    0x16, 0x9e, 0x55, 0x30, 0x4f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x07, 0x01, 0x30, 0x1e, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x01, 0x2e, 0x30, 0x11, 0x04, 0x0c, 0x6b, 0x1d, 0xe5,
    0xb2, 0x38, 0x0e, 0x17, 0x91, 0x9c, 0x9c, 0x40, 0x35, 0x02, 0x01, 0x10,
    0x80, 0x22, 0xa0, 0x90, 0x75, 0x74, 0xdf, 0x2d, 0xba, 0x4f, 0xce, 0x4e,
    0x7e, 0x52, 0xb0, 0x2e, 0x5f, 0xe0, 0x84, 0x01, 0xb1, 0x49, 0x0b, 0x69,
    0xc7, 0x61, 0x63, 0x84, 0x3a, 0xfc, 0xaa, 0x86, 0xfc, 0x96, 0x4e, 0x6c,
    0x04, 0x01, 0x92
};

static int test_short_mac_on_auth_envelope_data(void)
{
    int ret = 0;
    const unsigned char *derptr = one_byte_mac_cms_der;
    BIO *outmsgbio = BIO_new(BIO_s_mem());
    CMS_ContentInfo *content = d2i_CMS_ContentInfo(NULL, &derptr, OSSL_NELEM(one_byte_mac_cms_der));

    if (!TEST_ptr(content))
        goto end;

    /*
     * We expect this to fail, as the tag value in the authEnvelopedData parameter is
     * a single byte
     */
    if (!TEST_false(CMS_decrypt(content, privkey, cert, NULL, outmsgbio, CMS_TEXT)))
        goto end;

    ret = 1;
end:
    BIO_free(outmsgbio);
    CMS_ContentInfo_free(content);
    return ret;
}

static int test_non_aead_on_auth_envelope_dec(void)
{
    int ret = 0;
    const unsigned char *derptr = bad_cms_der;
    BIO *outmsgbio = BIO_new(BIO_s_mem());
    CMS_ContentInfo *content = d2i_CMS_ContentInfo(NULL, &derptr, OSSL_NELEM(bad_cms_der));

    if (!TEST_ptr(content))
        goto end;

    /*
     * We expect this to fail
     */
    if (!TEST_false(CMS_decrypt(content, privkey, cert, NULL, outmsgbio,
            CMS_TEXT)))
        goto end;

    ret = 1;
end:
    BIO_free(outmsgbio);
    CMS_ContentInfo_free(content);
    return ret;
}

static int test_non_aead_on_auth_envelope_enc(void)
{
    CMS_ContentInfo *content = NULL;
    STACK_OF(X509) *certstack = sk_X509_new_null();
    const EVP_CIPHER *cipher = EVP_aes_128_cbc();
    const char *msg = "Hello world";
    BIO *msgbio = BIO_new_mem_buf(msg, (int)strlen(msg));
    BIO *outmsgbio = BIO_new(BIO_s_mem());
    X509 *recip;
    int i;
    int ret = 0;

    if (!TEST_ptr(certstack) || !TEST_ptr(msgbio) || !TEST_ptr(outmsgbio))
        goto end;

    if (!TEST_int_gt(sk_X509_push(certstack, cert), 0))
        goto end;

    /*
     * Emulate CMS_encrypt here, but use a non AEAD cipher
     */
    content = CMS_AuthEnvelopedData_create_ex(cipher, NULL, NULL);

    if (!TEST_ptr(content))
        goto end;

    for (i = 0; i < sk_X509_num(certstack); i++) {
        recip = sk_X509_value(certstack, i);
        if (!TEST_ptr(CMS_add1_recipient_cert(content, recip, CMS_TEXT)))
            goto end;
    }

    /*
     * We expect this to fail as we are using a non-AEAD cipher on
     * AuthEnvelopedData
     */
    if (!TEST_int_eq(CMS_final(content, msgbio, NULL, CMS_TEXT), 0))
        goto end;

    ret = 1;
end:
    sk_X509_free(certstack);
    BIO_free(msgbio);
    BIO_free(outmsgbio);
    CMS_ContentInfo_free(content);
    return ret;
}

static int test_encrypt_decrypt(const EVP_CIPHER *cipher)
{
    int testresult = 0;
    STACK_OF(X509) *certstack = sk_X509_new_null();
    const char *msg = "Hello world";
    BIO *msgbio = BIO_new_mem_buf(msg, (int)strlen(msg));
    BIO *outmsgbio = BIO_new(BIO_s_mem());
    CMS_ContentInfo *content = NULL;
    BIO *contentbio = NULL;
    char buf[80];

    if (!TEST_ptr(certstack) || !TEST_ptr(msgbio) || !TEST_ptr(outmsgbio))
        goto end;

    if (!TEST_int_gt(sk_X509_push(certstack, cert), 0))
        goto end;

    content = CMS_encrypt(certstack, msgbio, cipher, CMS_TEXT);
    if (!TEST_ptr(content))
        goto end;

    if (!TEST_true(CMS_decrypt(content, privkey, cert, NULL, outmsgbio,
            CMS_TEXT)))
        goto end;

    if (!(EVP_CIPHER_get_flags(cipher) & EVP_CIPH_FLAG_AEAD_CIPHER)
        && !TEST_ptr(contentbio = CMS_EnvelopedData_decrypt(content->d.envelopedData,
                         NULL, privkey, cert, NULL,
                         CMS_TEXT, NULL, NULL)))
        goto end;

    /* Check we got the message we first started with */
    if (!TEST_int_eq(BIO_gets(outmsgbio, buf, sizeof(buf)), (int)strlen(msg))
        || !TEST_int_eq(strcmp(buf, msg), 0))
        goto end;

    testresult = 1;
end:
    BIO_free(contentbio);
    sk_X509_free(certstack);
    BIO_free(msgbio);
    BIO_free(outmsgbio);
    CMS_ContentInfo_free(content);

    return testresult && TEST_int_eq(ERR_peek_error(), 0);
}

static int test_encrypt_decrypt_aes_cbc(void)
{
    return test_encrypt_decrypt(EVP_aes_128_cbc());
}

static int test_encrypt_decrypt_aes_128_gcm(void)
{
    return test_encrypt_decrypt(EVP_aes_128_gcm());
}

static int test_encrypt_decrypt_aes_192_gcm(void)
{
    return test_encrypt_decrypt(EVP_aes_192_gcm());
}

static int test_encrypt_decrypt_aes_256_gcm(void)
{
    return test_encrypt_decrypt(EVP_aes_256_gcm());
}

static int smimecap_has_nid(STACK_OF(X509_ALGOR) *smcap, int nid)
{
    int i;

    for (i = 0; i < sk_X509_ALGOR_num(smcap); i++) {
        X509_ALGOR *alg = sk_X509_ALGOR_value(smcap, i);
        if (OBJ_obj2nid(alg->algorithm) == nid)
            return 1;
    }
    return 0;
}

static int test_CMS_add_standard_smimecap_ex(void)
{
    STACK_OF(X509_ALGOR) *smcap = NULL;
    int ret = 0;

    if (!TEST_true(CMS_add_standard_smimecap_ex(&smcap, NULL, NULL))
        || !TEST_int_eq(ERR_peek_error(), 0))
        goto end;

    /* AES ciphers must be present with the default provider */
    if (!TEST_true(smimecap_has_nid(smcap, NID_aes_256_cbc))
        || !TEST_true(smimecap_has_nid(smcap, NID_aes_192_cbc))
        || !TEST_true(smimecap_has_nid(smcap, NID_aes_128_cbc)))
        goto end;

    /* RC2, DES, and GOST must NOT be present with just the default provider */
    if (!TEST_false(smimecap_has_nid(smcap, NID_rc2_cbc))
        || !TEST_false(smimecap_has_nid(smcap, NID_des_cbc))
        || !TEST_false(smimecap_has_nid(smcap, NID_id_Gost28147_89)))
        goto end;

    ret = 1;
end:
    sk_X509_ALGOR_pop_free(smcap, X509_ALGOR_free);
    return ret;
}

static int test_decrypt_with_wrong_key(void)
{
    int testresult = 0;
    STACK_OF(X509) *certstack = sk_X509_new_null();
    const char *msg = "Hello world";
    BIO *msgbio = BIO_new_mem_buf(msg, (int)strlen(msg));
    BIO *outmsgbio;
    CMS_ContentInfo *content = NULL;
    BIO *contentbio = NULL;
    const EVP_CIPHER *cipher = EVP_aes_128_cbc();

    if (!TEST_ptr(certstack) || !TEST_ptr(msgbio))
        goto end;

    if (!TEST_int_gt(sk_X509_push(certstack, cert), 0))
        goto end;

    content = CMS_encrypt(certstack, msgbio, cipher, 0);
    if (!TEST_ptr(content))
        goto end;

    for (int i = 0; i < 1000; ++i) {
        outmsgbio = BIO_new(BIO_s_mem());
        if (!TEST_false(CMS_decrypt(content, privkey2, cert, NULL, outmsgbio,
                            0)
                == 1)) {
            BIO_free(outmsgbio);
            goto end;
        }
        BIO_free(outmsgbio);
    }

    ERR_clear_error();

    testresult = 1;
end:
    BIO_free(contentbio);
    sk_X509_free(certstack);
    BIO_free(msgbio);
    CMS_ContentInfo_free(content);

    return testresult;
}

/* Exercise the key-length filter through both decryption API sequences. */
static int test_decrypt_key_length(int idx)
{
    static const char msg[] = "CMS content key length check";
    static const unsigned char wrongkey[17] = { 0 };
    const EVP_CIPHER *cipher = EVP_aes_128_gcm();
    OSSL_PROVIDER *legacy = NULL;
    STACK_OF(X509) *recips = NULL;
    CMS_ContentInfo *cms = NULL, *decoded = NULL;
    CMS_RecipientInfo *ri;
    EVP_PKEY_CTX *pctx = NULL;
    X509 *second = NULL;
    BIO *in = NULL, *out = NULL;
    unsigned char *ek = NULL;
    size_t eklen = 0;
    char *plaintext;
    long plaintextlen;
    int ret = 0, run, staged = idx % 2;

    if (idx / 2 != 0) {
        if (idx / 2 == 3) {
#ifndef OPENSSL_NO_RC4
            cipher = EVP_rc4_40();
#else
            return TEST_skip("RC4 is disabled");
#endif
        } else {
#ifndef OPENSSL_NO_RC2
            cipher = idx / 2 == 1 ? EVP_rc2_40_cbc() : EVP_rc2_64_cbc();
#else
            return TEST_skip("RC2 is disabled");
#endif
        }
        legacy = OSSL_PROVIDER_try_load(NULL, "legacy", 1);
        if (legacy == NULL) {
            ERR_clear_error();
            return TEST_skip("The legacy provider is unavailable");
        }
    }

    if (!TEST_ptr(recips = sk_X509_new_null())
        || !TEST_int_gt(sk_X509_push(recips, cert), 0)
        || !TEST_ptr(in = BIO_new_mem_buf(msg, sizeof(msg) - 1))
        || !TEST_ptr(cms = CMS_encrypt(recips, in, cipher, CMS_BINARY)))
        goto end;

    if (idx / 2 == 0) {
        /* Keep the valid AES key when a later recipient has the wrong length. */
        if (!TEST_ptr(second = X509_dup(cert))
            || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(second),
                ASN1_INTEGER_get(X509_get0_serialNumber(cert)) + 1))
            || !TEST_ptr(ri = CMS_add1_recipient_cert(cms, second, 0))
            || !TEST_ptr(pctx = EVP_PKEY_CTX_new_from_pkey(NULL,
                             X509_get0_pubkey(cert), NULL))
            || !TEST_int_gt(EVP_PKEY_encrypt_init(pctx), 0)
            || !TEST_int_gt(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING), 0)
            || !TEST_int_gt(EVP_PKEY_encrypt(pctx, NULL, &eklen,
                                wrongkey, sizeof(wrongkey)),
                0)
            || !TEST_ptr(ek = OPENSSL_malloc(eklen))
            || !TEST_int_gt(EVP_PKEY_encrypt(pctx, ek, &eklen,
                                wrongkey, sizeof(wrongkey)),
                0)
            || !TEST_true(ASN1_OCTET_STRING_set(ri->d.ktri->encryptedKey,
                ek, (int)eklen)))
            goto end;
    }

    /* Start from a decoded object, with the genuine recipient ordered first. */
    if (!TEST_ptr(decoded = ASN1_item_dup(ASN1_ITEM_rptr(CMS_ContentInfo), cms)))
        goto end;
    ri = sk_CMS_RecipientInfo_value(CMS_get0_RecipientInfos(decoded), 0);
    if (!TEST_int_eq(CMS_RecipientInfo_ktri_cert_cmp(ri, cert), 0))
        goto end;

    for (run = 0; run < 2; run++) {
        if (!TEST_ptr(out = BIO_new(BIO_s_mem())))
            goto end;
        if (staged) {
            if (!TEST_true(CMS_decrypt_set1_pkey(decoded, privkey, NULL))
                || !TEST_true(CMS_decrypt(decoded, NULL, NULL, NULL,
                    out, CMS_BINARY)))
                goto end;
        } else if (!TEST_true(CMS_decrypt(decoded, privkey, NULL, NULL,
                       out, CMS_BINARY))) {
            goto end;
        }
        plaintextlen = BIO_get_mem_data(out, &plaintext);
        if (!TEST_mem_eq(plaintext, plaintextlen, msg, sizeof(msg) - 1))
            goto end;
        BIO_free(out);
        out = NULL;
    }
    ret = 1;
end:
    BIO_free(in);
    BIO_free(out);
    CMS_ContentInfo_free(cms);
    CMS_ContentInfo_free(decoded);
    sk_X509_free(recips);
    X509_free(second);
    EVP_PKEY_CTX_free(pctx);
    OPENSSL_free(ek);
    OSSL_PROVIDER_unload(legacy);
    return ret;
}

static int test_CMS_add1_cert(void)
{
    CMS_ContentInfo *cms = NULL;
    int ret = 0;

    ret = TEST_ptr(cms = CMS_ContentInfo_new())
        && TEST_ptr(CMS_add1_signer(cms, cert, privkey, NULL, 0))
        && TEST_true(CMS_add1_cert(cms, cert)); /* add cert again */

    CMS_ContentInfo_free(cms);
    return ret;
}

static int test_CMS_SignerInfo_verify_sigalg_oid(void)
{
    static const char msg[] = "Hello World!\r\n";
    BIO *msgbio = NULL;
    CMS_ContentInfo *cms = NULL;
    CMS_SignerInfo *si;
    X509_ALGOR *dalg = NULL;
    int ret = 0;

    if (!TEST_ptr(msgbio = BIO_new_mem_buf(msg, sizeof(msg) - 1))
        || !TEST_ptr(cms = CMS_sign(NULL, NULL, NULL, NULL, CMS_PARTIAL))
        || !TEST_ptr(si = CMS_add1_signer(cms, cert, privkey, EVP_sha256(), 0))
        || !TEST_true(CMS_final(cms, msgbio, NULL, 0)))
        goto end;

    if (!TEST_int_gt(CMS_SignerInfo_verify(si), 0))
        goto end;

    /* A signature algorithm OID as digestAlgorithm must not verify */
    CMS_SignerInfo_get0_algs(si, NULL, NULL, &dalg, NULL);
    if (!TEST_true(X509_ALGOR_set0(dalg,
            OBJ_nid2obj(NID_sha256WithRSAEncryption),
            V_ASN1_UNDEF, NULL))
        || !TEST_int_le(CMS_SignerInfo_verify(si), 0))
        goto end;

    ret = 1;
end:
    ERR_clear_error();
    CMS_ContentInfo_free(cms);
    BIO_free(msgbio);
    return ret;
}

/*
 * Regression test for GH #32612: when CMS_verify() bails out early because a
 * signer certificate cannot be found, every SignerInfo must report
 * CMS_VERIFY_RESULT == 0.  A two-signer message with no embedded certificates,
 * verified against an empty store, used to leave the trailing signer(s) at 1
 * ("so far, fine") because the cleanup loop only reset the first 'scount'
 * (== signers whose cert was found == 0 here) entries.
 */
static int test_CMS_verify_result_no_signer_cert(void)
{
    CMS_ContentInfo *cms = NULL, *cms2 = NULL;
    BIO *in = NULL, *out = NULL, *der = NULL;
    X509_STORE *store = NULL;
    STACK_OF(CMS_SignerInfo) *sinfos;
    const unsigned char *p;
    unsigned char *derbuf = NULL;
    long derlen;
    int i, ret = 0;

    if (!TEST_ptr(in = BIO_new_mem_buf("Hello World\n", -1))
        || !TEST_ptr(out = BIO_new(BIO_s_mem()))
        || !TEST_ptr(der = BIO_new(BIO_s_mem()))
        || !TEST_ptr(store = X509_STORE_new()))
        goto end;

    /* two signers, neither certificate embedded */
    if (!TEST_ptr(cms = CMS_sign(NULL, NULL, NULL, in,
                      CMS_BINARY | CMS_PARTIAL | CMS_NOCERTS))
        || !TEST_ptr(CMS_add1_signer(cms, cert, privkey, NULL, CMS_NOCERTS))
        || !TEST_ptr(CMS_add1_signer(cms, cert, privkey, NULL, CMS_NOCERTS))
        || !TEST_true(CMS_final(cms, in, NULL, CMS_BINARY)))
        goto end;

    /* round-trip through DER so no in-memory signer cert pointers linger */
    if (!TEST_true(i2d_CMS_bio(der, cms)))
        goto end;
    derlen = BIO_get_mem_data(der, &derbuf);
    p = derbuf;
    if (!TEST_ptr(cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen)))
        goto end;

    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms2, NULL, store, NULL, out,
                         CMS_BINARY | CMS_VERIFY_PARTIAL),
            0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            CMS_R_SIGNER_CERTIFICATE_NOT_FOUND))
        goto end;

    sinfos = CMS_get0_SignerInfos(cms2);
    if (!TEST_int_eq(sk_CMS_SignerInfo_num(sinfos), 2))
        goto end;
    for (i = 0; i < sk_CMS_SignerInfo_num(sinfos); i++) {
        CMS_SignerInfo *si = sk_CMS_SignerInfo_value(sinfos, i);

        if (!TEST_int_eq(CMS_SignerInfo_get_verification_result(si,
                             CMS_VERIFY_RESULT),
                0)
            || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si,
                                CMS_VERIFY_CERT),
                0))
            goto end;
    }

    ret = 1;
end:
    ERR_clear_error();
    CMS_ContentInfo_free(cms);
    CMS_ContentInfo_free(cms2);
    X509_STORE_free(store);
    BIO_free(in);
    BIO_free(out);
    BIO_free(der);
    return ret;
}

/* self-signed throwaway cert for the second signer in the test below */
static X509 *make_self_signed_cert(EVP_PKEY *pkey, const char *cn)
{
    X509 *newcert = NULL, *ret = NULL;
    X509_NAME *name = NULL;
    ASN1_INTEGER *serial = NULL;

    if (!TEST_ptr(newcert = X509_new())
        || !TEST_true(X509_set_version(newcert, X509_VERSION_3)))
        goto err;

    if (!TEST_ptr(serial = ASN1_INTEGER_new())
        || !TEST_true(ASN1_INTEGER_set(serial, 1))
        || !TEST_true(X509_set_serialNumber(newcert, serial)))
        goto err;

    if (!TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(newcert), 0))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(newcert),
            60L * 60L * 24L * 365L)))
        goto err;

    if (!TEST_true(X509_set_pubkey(newcert, pkey)))
        goto err;

    if (!TEST_ptr(name = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (const unsigned char *)cn, -1, -1, 0))
        || !TEST_true(X509_set_subject_name(newcert, name))
        || !TEST_true(X509_set_issuer_name(newcert, name)))
        goto err;

    if (!TEST_int_gt(X509_sign(newcert, pkey, EVP_sha256()), 0))
        goto err;

    ret = newcert;
    newcert = NULL;
err:
    X509_free(newcert);
    X509_NAME_free(name);
    ASN1_INTEGER_free(serial);
    return ret;
}

/*
 * Companion to test_CMS_verify_result_no_signer_cert() above, covering the
 * mixed case (scount == 1): a two-signer message where only *one* signer's
 * certificate is available at verification time.  Both SignerInfos must
 * report verify_result == 0.  Also checks that supplying both certs makes
 * CMS_verify() succeed.
 */
static int test_CMS_verify_result_partial_signer_cert(void)
{
    CMS_ContentInfo *cms = NULL, *cms2 = NULL;
    BIO *in = NULL, *out = NULL, *der = NULL;
    X509_STORE *store = NULL;
    EVP_PKEY *pkey2 = NULL;
    X509 *local_cert2 = NULL;
    STACK_OF(X509) *both_certs = NULL;
    STACK_OF(CMS_SignerInfo) *sinfos;
    const unsigned char *p;
    unsigned char *derbuf = NULL;
    long derlen;
    int i, found_verified = 0, found_unverified = 0, ret = 0;

    if (!TEST_ptr(in = BIO_new_mem_buf("Hello World\n", -1))
        || !TEST_ptr(out = BIO_new(BIO_s_mem()))
        || !TEST_ptr(der = BIO_new(BIO_s_mem()))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_ptr(both_certs = sk_X509_new_null()))
        goto end;

    if (!TEST_ptr(pkey2 = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048))
        || !TEST_ptr(local_cert2 = make_self_signed_cert(pkey2, "second-signer")))
        goto end;

    /* two signers with two *different* certs, neither embedded */
    if (!TEST_ptr(cms = CMS_sign(NULL, NULL, NULL, in,
                      CMS_BINARY | CMS_PARTIAL | CMS_NOCERTS))
        || !TEST_ptr(CMS_add1_signer(cms, cert, privkey, NULL, CMS_NOCERTS))
        || !TEST_ptr(CMS_add1_signer(cms, local_cert2, pkey2, NULL, CMS_NOCERTS))
        || !TEST_true(CMS_final(cms, in, NULL, CMS_BINARY)))
        goto end;

    /* round-trip through DER so no in-memory signer cert pointers linger */
    if (!TEST_true(i2d_CMS_bio(der, cms)))
        goto end;
    derlen = BIO_get_mem_data(der, &derbuf);
    p = derbuf;
    if (!TEST_ptr(cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen)))
        goto end;

    /* only 'cert' (the 1st signer's) is supplied -> scount == 1, not 0 or 2 */
    if (!TEST_int_ge(sk_X509_push(both_certs, cert), 1))
        goto end;

    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms2, both_certs, store, NULL, out,
                         CMS_BINARY | CMS_VERIFY_PARTIAL),
            0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            CMS_R_SIGNER_CERTIFICATE_NOT_FOUND))
        goto end;

    sinfos = CMS_get0_SignerInfos(cms2);
    if (!TEST_int_eq(sk_CMS_SignerInfo_num(sinfos), 2))
        goto end;
    /*
     * Neither signer must report success: CMS_verify() overall failed with
     * CMS_R_SIGNER_CERTIFICATE_NOT_FOUND before any content/attr verification
     * ran, so both entries must still be at verify_result == 0, regardless
     * of whether that particular signer's own cert was found.
     */
    for (i = 0; i < sk_CMS_SignerInfo_num(sinfos); i++) {
        CMS_SignerInfo *si = sk_CMS_SignerInfo_value(sinfos, i);

        if (!TEST_int_eq(CMS_SignerInfo_get_verification_result(si,
                             CMS_VERIFY_RESULT),
                0))
            goto end;
    }

    /* now supply both certs: verification of both signers must succeed */
    if (!TEST_int_ge(sk_X509_push(both_certs, local_cert2), 1))
        goto end;

    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms2, both_certs, store, NULL, out,
                         CMS_BINARY | CMS_VERIFY_PARTIAL
                             | CMS_NO_SIGNER_CERT_VERIFY),
            1))
        goto end;

    for (i = 0; i < sk_CMS_SignerInfo_num(sinfos); i++) {
        CMS_SignerInfo *si = sk_CMS_SignerInfo_value(sinfos, i);
        int r = CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_RESULT);

        if (r)
            found_verified++;
        else
            found_unverified++;
    }
    if (!TEST_int_eq(found_verified, 2) || !TEST_int_eq(found_unverified, 0))
        goto end;

    ret = 1;
end:
    CMS_ContentInfo_free(cms);
    CMS_ContentInfo_free(cms2);
    X509_STORE_free(store);
    /* both_certs does not own cert/local_cert2 (no _UP_REF push), just free the stack */
    sk_X509_free(both_certs);
    X509_free(local_cert2);
    EVP_PKEY_free(pkey2);
    BIO_free(in);
    BIO_free(out);
    BIO_free(der);
    return ret;
}

/*
 * A CMS_ContentInfo that verified successfully once (all four per-SignerInfo
 * fields left at 1) must not keep reporting that state if it is verified
 * again and that second call fails via the early check_content() path at the
 * top of CMS_verify() -- reached when the content turns out to be missing
 * and dcont is NULL.
 */
static int test_CMS_verify_reused_after_check_content_failure(void)
{
    CMS_ContentInfo *cms = NULL;
    BIO *in = NULL, *out = NULL;
    X509_STORE *store = NULL;
    EVP_PKEY *pkey2 = NULL;
    X509 *local_cert2 = NULL;
    CMS_SignerInfo *si;
    STACK_OF(CMS_SignerInfo) *sinfos;
    ASN1_OCTET_STRING *saved_econtent = NULL;
    int ret = 0;

    /*
     * Self-signed cert added directly to the store: chain building succeeds
     * trivially, so the first CMS_verify() below genuinely sets
     * cert_verified (unlike the other two tests above, which use
     * CMS_NO_SIGNER_CERT_VERIFY and never actually exercise that field).
     */
    if (!TEST_ptr(in = BIO_new_mem_buf("Hello World\n", -1))
        || !TEST_ptr(out = BIO_new(BIO_s_mem()))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_ptr(pkey2 = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048))
        || !TEST_ptr(local_cert2 = make_self_signed_cert(pkey2, "reused-cms-signer"))
        || !TEST_true(X509_STORE_add_cert(store, local_cert2)))
        goto end;

    /* one signer, cert embedded, content embedded (not detached) */
    if (!TEST_ptr(cms = CMS_sign(local_cert2, pkey2, NULL, in, CMS_BINARY)))
        goto end;

    /*
     * First verification succeeds on this exact in-memory CMS_ContentInfo
     * (no DER round-trip): 'cert' is directly in the trust store, so
     * verify_result, cert_verified, attr_verified and content_verified all
     * land on 1 for the single signer.
     */
    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms, NULL, store, NULL, out, CMS_BINARY), 1))
        goto end;

    sinfos = CMS_get0_SignerInfos(cms);
    if (!TEST_int_eq(sk_CMS_SignerInfo_num(sinfos), 1))
        goto end;
    si = sk_CMS_SignerInfo_value(sinfos, 0);
    if (!TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_RESULT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_CERT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_ATTR), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_CONTENT), 1))
        goto end;

    /*
     * Corrupt the embedded content in place on the same, still-"verified"
     * object so the next call takes the check_content() early-return path
     * (dcont == NULL and no eContent) instead of the main body / err label.
     */
    saved_econtent = cms->d.signedData->encapContentInfo->eContent;
    cms->d.signedData->encapContentInfo->eContent = NULL;

    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms, NULL, store, NULL, out, CMS_BINARY), 0))
        goto end;

    if (!TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_RESULT), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_CERT), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_ATTR), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si, CMS_VERIFY_CONTENT), 0))
        goto end;

    ret = 1;
end:
    /* put the real content back so CMS_ContentInfo_free() doesn't leak it */
    if (cms != NULL && saved_econtent != NULL)
        cms->d.signedData->encapContentInfo->eContent = saved_econtent;
    CMS_ContentInfo_free(cms);
    X509_STORE_free(store);
    X509_free(local_cert2);
    EVP_PKEY_free(pkey2);
    BIO_free(in);
    BIO_free(out);
    return ret;
}

/*
 * With two independently trusted signers and CMS_VERIFY_PARTIAL, one
 * signer's signature failure must not affect the *other* signer's per-field
 * results -- including once that other signer also fails and the overall
 * call fails too.  Without CMS_VERIFY_PARTIAL, verification must stop at
 * the first failure.
 */
static int test_CMS_verify_result_partial_independence(void)
{
    CMS_ContentInfo *cms = NULL;
    BIO *in = NULL, *out = NULL;
    X509_STORE *store = NULL;
    EVP_PKEY *pkey1 = NULL, *pkey2 = NULL;
    X509 *cert1 = NULL, *local_cert2 = NULL;
    STACK_OF(CMS_SignerInfo) *sinfos;
    STACK_OF(X509) *signers = NULL;
    CMS_SignerInfo *si1, *si2;
    ASN1_OCTET_STRING *sig;
    int ret = 0;

    /*
     * Two independent, self-signed certs added directly to the trust store:
     * chain building for each is trivial (issuer == self, already trusted),
     * so both genuinely get cert_verified == 1, unlike the global 'cert'
     * (issued by a separate test CA whose issuer isn't in this store).
     */
    if (!TEST_ptr(in = BIO_new_mem_buf("Hello World\n", -1))
        || !TEST_ptr(out = BIO_new(BIO_s_mem()))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_ptr(pkey1 = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048))
        || !TEST_ptr(cert1 = make_self_signed_cert(pkey1, "first-independent-signer"))
        || !TEST_ptr(pkey2 = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048))
        || !TEST_ptr(local_cert2 = make_self_signed_cert(pkey2, "second-independent-signer"))
        || !TEST_true(X509_STORE_add_cert(store, cert1))
        || !TEST_true(X509_STORE_add_cert(store, local_cert2)))
        goto end;

    /* two signers, both certs embedded, both directly trusted */
    if (!TEST_ptr(cms = CMS_sign(NULL, NULL, NULL, in, CMS_BINARY | CMS_PARTIAL))
        || !TEST_ptr(CMS_add1_signer(cms, cert1, pkey1, NULL, 0))
        || !TEST_ptr(CMS_add1_signer(cms, local_cert2, pkey2, NULL, 0))
        || !TEST_true(CMS_final(cms, in, NULL, CMS_BINARY)))
        goto end;

    sinfos = CMS_get0_SignerInfos(cms);
    if (!TEST_int_eq(sk_CMS_SignerInfo_num(sinfos), 2))
        goto end;
    si1 = sk_CMS_SignerInfo_value(sinfos, 0);
    si2 = sk_CMS_SignerInfo_value(sinfos, 1);

    /* break signer 1's signature over the signed attributes */
    if (!TEST_ptr(sig = CMS_SignerInfo_get0_signature(si1))
        || !TEST_size_t_gt(ASN1_STRING_get_length(sig), 0))
        goto end;
    ((uint8_t *)ASN1_STRING_get0_data(sig))[0] ^= 0xff;

    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms, NULL, store, NULL, out, CMS_BINARY), 0))
        goto end;

    /*
     * Without CMS_VERIFY_PARTIAL, verification stops at signer 1's failure:
     * signer 2's signed attributes are not checked and the content is not
     * read.
     */
    if (!TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_RESULT), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_CERT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_ATTR), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_RESULT), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_CERT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_ATTR), 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(out), 0))
        goto end;

    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms, NULL, store, NULL, out,
                         CMS_BINARY | CMS_VERIFY_PARTIAL),
            1))
        goto end;

    /*
     * Signer 1 failed and signer 2 succeeded (partial verify), but signer
     * 1's certificate genuinely re-verified during this call and must
     * still report so.
     */
    if (!TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_RESULT), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_CERT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_ATTR), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_RESULT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_CERT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_ATTR), 1)
        || !TEST_size_t_gt(BIO_ctrl_pending(out), 0))
        goto end;

    /* Only the signer whose signature verified may be reported */
    if (!TEST_ptr(signers = CMS_get0_signers(cms))
        || !TEST_int_eq(sk_X509_num(signers), 1)
        || !TEST_int_eq(X509_cmp(sk_X509_value(signers, 0), local_cert2), 0))
        goto end;

    /* now also break signer 2's signature: the overall call must now fail */
    if (!TEST_ptr(sig = CMS_SignerInfo_get0_signature(si2))
        || !TEST_size_t_gt(ASN1_STRING_get_length(sig), 0))
        goto end;
    ((uint8_t *)ASN1_STRING_get0_data(sig))[0] ^= 0xff;

    ERR_clear_error();
    if (!TEST_int_eq(CMS_verify(cms, NULL, store, NULL, out,
                         CMS_BINARY | CMS_VERIFY_PARTIAL),
            0))
        goto end;

    /*
     * Both signers now fail overall (verify_result == 0), but both
     * certificates were genuinely re-verified during this same call: that
     * per-signer fact must not be erased just because the all-vs-partial
     * policy made the whole call fail.
     */
    if (!TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_RESULT), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_CERT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si1, CMS_VERIFY_ATTR), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_RESULT), 0)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_CERT), 1)
        || !TEST_int_eq(CMS_SignerInfo_get_verification_result(si2, CMS_VERIFY_ATTR), 0))
        goto end;

    ret = 1;
end:
    sk_X509_free(signers);
    CMS_ContentInfo_free(cms);
    X509_STORE_free(store);
    X509_free(cert1);
    EVP_PKEY_free(pkey1);
    X509_free(local_cert2);
    EVP_PKEY_free(pkey2);
    BIO_free(in);
    BIO_free(out);
    return ret;
}

static int test_CMS_add1_signer_ed448(const EVP_MD *md, unsigned int flags,
    int expect_success)
{
    CMS_ContentInfo *cms = NULL;
    CMS_SignerInfo *si = NULL;
    int ret = 0;

    if (!TEST_ptr(cms = CMS_ContentInfo_new()))
        goto end;

    si = CMS_add1_signer(cms, ed448_cert, ed448_privkey, md, flags);
    if (expect_success) {
        if (!TEST_ptr(si))
            goto end;
    } else if (!TEST_ptr_null(si)) {
        goto end;
    }

    ret = 1;
end:
    if (!expect_success && ret)
        ERR_clear_error();
    CMS_ContentInfo_free(cms);
    return ret;
}

static int test_CMS_add1_signer_ed448_signed_attrs(void)
{
    return test_CMS_add1_signer_ed448(NULL, 0, 0);
}

static int test_CMS_add1_signer_ed448_signed_attrs_md(void)
{
    return test_CMS_add1_signer_ed448(EVP_shake256(), 0, 0);
}

static int test_CMS_add1_signer_ed448_noattr(void)
{
    return test_CMS_add1_signer_ed448(NULL, CMS_NOATTR, 1);
}

static int test_d2i_CMS_bio_NULL(void)
{
    BIO *bio, *content = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned int flags = CMS_NO_SIGNER_CERT_VERIFY;
    int ret = 0;

    /*
     * Test data generated using:
     * openssl cms -sign -md sha256 -signer ./test/certs/rootCA.pem -inkey \
     * ./test/certs/rootCA.key -nodetach -outform DER -in ./in.txt -out out.der \
     * -nosmimecap
     */
    static const unsigned char cms_data[] = {
        0x30, 0x82, 0x05, 0xc5, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0,
        0x82, 0x05, 0xb6, 0x30, 0x82, 0x05, 0xb2, 0x02,
        0x01, 0x01, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x09,
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, 0x30, 0x1c, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x0f,
        0x04, 0x0d, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20,
        0x57, 0x6f, 0x72, 0x6c, 0x64, 0x0d, 0x0a, 0xa0,
        0x82, 0x03, 0x83, 0x30, 0x82, 0x03, 0x7f, 0x30,
        0x82, 0x02, 0x67, 0xa0, 0x03, 0x02, 0x01, 0x02,
        0x02, 0x09, 0x00, 0x88, 0x43, 0x29, 0xcb, 0xc2,
        0xeb, 0x15, 0x9a, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        0x05, 0x00, 0x30, 0x56, 0x31, 0x0b, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x41,
        0x55, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55,
        0x04, 0x08, 0x0c, 0x0a, 0x53, 0x6f, 0x6d, 0x65,
        0x2d, 0x53, 0x74, 0x61, 0x74, 0x65, 0x31, 0x21,
        0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
        0x18, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x65,
        0x74, 0x20, 0x57, 0x69, 0x64, 0x67, 0x69, 0x74,
        0x73, 0x20, 0x50, 0x74, 0x79, 0x20, 0x4c, 0x74,
        0x64, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0c, 0x06, 0x72, 0x6f, 0x6f, 0x74,
        0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x35,
        0x30, 0x37, 0x30, 0x32, 0x31, 0x33, 0x31, 0x35,
        0x31, 0x31, 0x5a, 0x17, 0x0d, 0x33, 0x35, 0x30,
        0x37, 0x30, 0x32, 0x31, 0x33, 0x31, 0x35, 0x31,
        0x31, 0x5a, 0x30, 0x56, 0x31, 0x0b, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x41,
        0x55, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55,
        0x04, 0x08, 0x0c, 0x0a, 0x53, 0x6f, 0x6d, 0x65,
        0x2d, 0x53, 0x74, 0x61, 0x74, 0x65, 0x31, 0x21,
        0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
        0x18, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x65,
        0x74, 0x20, 0x57, 0x69, 0x64, 0x67, 0x69, 0x74,
        0x73, 0x20, 0x50, 0x74, 0x79, 0x20, 0x4c, 0x74,
        0x64, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0c, 0x06, 0x72, 0x6f, 0x6f, 0x74,
        0x43, 0x41, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01,
        0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82,
        0x01, 0x01, 0x00, 0xc0, 0xf1, 0x6b, 0x77, 0x88,
        0xac, 0x35, 0xdf, 0xfb, 0x73, 0x53, 0x2f, 0x92,
        0x80, 0x2f, 0x74, 0x16, 0x32, 0x4d, 0xf5, 0x10,
        0x20, 0x6f, 0x6c, 0x3a, 0x8e, 0xd1, 0xdc, 0x6b,
        0xe1, 0x2e, 0x3e, 0xc3, 0x04, 0x0f, 0xbf, 0x9b,
        0xc4, 0xc9, 0x12, 0xd1, 0xe4, 0x0b, 0x45, 0x97,
        0xe5, 0x06, 0xcd, 0x66, 0x3a, 0xe1, 0xe0, 0xe2,
        0x2b, 0xdf, 0xa2, 0xc4, 0xec, 0x7b, 0xd3, 0x3d,
        0x3c, 0x8a, 0xff, 0x5e, 0x74, 0xa0, 0xab, 0xa7,
        0x03, 0x6a, 0x16, 0x5b, 0x5e, 0x92, 0xc4, 0x7e,
        0x5b, 0x79, 0x8a, 0x69, 0xd4, 0xbc, 0x83, 0x5e,
        0xae, 0x42, 0x92, 0x74, 0xa5, 0x2b, 0xe7, 0x00,
        0xc1, 0xa9, 0xdc, 0xd5, 0xb1, 0x53, 0x07, 0x0f,
        0x73, 0xf7, 0x8e, 0xad, 0x14, 0x3e, 0x25, 0x9e,
        0xe5, 0x1e, 0xe6, 0xcc, 0x91, 0xcd, 0x95, 0x0c,
        0x80, 0x44, 0x20, 0xc3, 0xfd, 0x17, 0xcf, 0x91,
        0x3d, 0x63, 0x10, 0x1c, 0x14, 0x5b, 0xfb, 0xc3,
        0xa8, 0xc1, 0x88, 0xb2, 0x77, 0xff, 0x9c, 0xdb,
        0xfc, 0x6a, 0x44, 0x44, 0x44, 0xf7, 0x85, 0xec,
        0x08, 0x2c, 0xd4, 0xdf, 0x81, 0xa3, 0x79, 0xc9,
        0xfe, 0x1e, 0x9b, 0x93, 0x16, 0x53, 0xb7, 0x97,
        0xab, 0xbe, 0x4f, 0x1a, 0xa5, 0xe2, 0xfa, 0x46,
        0x05, 0xe4, 0x0d, 0x9c, 0x2a, 0xa4, 0xcc, 0xb9,
        0x1e, 0x21, 0xa0, 0x6c, 0xc4, 0xab, 0x59, 0xb0,
        0x40, 0x39, 0xbb, 0xf9, 0x88, 0xad, 0xfd, 0xdf,
        0x8d, 0xb4, 0x0b, 0xaf, 0x7e, 0x41, 0xe0, 0x21,
        0x3c, 0xc8, 0x33, 0x45, 0x49, 0x84, 0x2f, 0x93,
        0x06, 0xee, 0xfd, 0x4f, 0xed, 0x4f, 0xf3, 0xbc,
        0x9b, 0xde, 0xfc, 0x25, 0x5e, 0x55, 0xd5, 0x75,
        0xd4, 0xc5, 0x7b, 0x3a, 0x40, 0x35, 0x06, 0x9f,
        0xc4, 0x84, 0xb4, 0x6c, 0x93, 0x0c, 0xaf, 0x37,
        0x5a, 0xaf, 0xb6, 0x41, 0x4d, 0x26, 0x23, 0x1c,
        0xb8, 0x02, 0xb3, 0x02, 0x03, 0x01, 0x00, 0x01,
        0xa3, 0x50, 0x30, 0x4e, 0x30, 0x0c, 0x06, 0x03,
        0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01,
        0x01, 0xff, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
        0x0e, 0x04, 0x16, 0x04, 0x14, 0x85, 0x56, 0x89,
        0x35, 0xe2, 0x9f, 0x00, 0x1a, 0xe1, 0x86, 0x03,
        0x0b, 0x4b, 0xaf, 0x76, 0x12, 0x6b, 0x33, 0x6d,
        0xfd, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23,
        0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x85, 0x56,
        0x89, 0x35, 0xe2, 0x9f, 0x00, 0x1a, 0xe1, 0x86,
        0x03, 0x0b, 0x4b, 0xaf, 0x76, 0x12, 0x6b, 0x33,
        0x6d, 0xfd, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
        0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x32, 0x0a,
        0xbf, 0x2a, 0x0a, 0xe2, 0xbb, 0x4f, 0x43, 0xce,
        0x88, 0xda, 0x5a, 0x39, 0x10, 0x37, 0x80, 0xbb,
        0x37, 0x2d, 0x5e, 0x2d, 0x88, 0xdd, 0x26, 0x69,
        0x9c, 0xe7, 0xb4, 0x98, 0x20, 0xb1, 0x25, 0xe6,
        0x61, 0x59, 0x6d, 0x12, 0xec, 0x9b, 0x87, 0xbe,
        0x57, 0xe1, 0x12, 0x05, 0xc5, 0x04, 0xf1, 0x17,
        0xce, 0x14, 0xb8, 0x1c, 0x92, 0xd4, 0x95, 0x95,
        0x2c, 0x5b, 0x28, 0x89, 0xfb, 0x72, 0x9c, 0x20,
        0xd3, 0x32, 0x81, 0xa8, 0x85, 0xec, 0xc8, 0x08,
        0x7b, 0xa8, 0x59, 0x5b, 0x3a, 0x6c, 0x31, 0xab,
        0x52, 0xe2, 0x66, 0xcd, 0x14, 0x49, 0x5c, 0xf3,
        0xd3, 0x3e, 0x62, 0xbc, 0x91, 0x16, 0xb4, 0x1c,
        0xf5, 0xdd, 0x54, 0xaa, 0x3c, 0x61, 0x97, 0x79,
        0xac, 0xe4, 0xc8, 0x43, 0x35, 0xc3, 0x0f, 0xfc,
        0xf3, 0x70, 0x1d, 0xaf, 0xf0, 0x9c, 0x8a, 0x2a,
        0x92, 0x93, 0x48, 0xaa, 0xd0, 0xe8, 0x47, 0xbe,
        0x35, 0xc1, 0xc6, 0x7b, 0x6d, 0xda, 0xfa, 0x5d,
        0x57, 0x45, 0xf3, 0xea, 0x41, 0x8f, 0x36, 0xc1,
        0x3c, 0xf4, 0x52, 0x7f, 0x6e, 0x31, 0xdd, 0xba,
        0x9a, 0xbc, 0x70, 0x56, 0x71, 0x38, 0xdc, 0x49,
        0x57, 0x0c, 0xfd, 0x91, 0x17, 0xc5, 0xea, 0x87,
        0xe5, 0x23, 0x74, 0x19, 0xb2, 0xb6, 0x99, 0x0c,
        0x6b, 0xa2, 0x05, 0xf8, 0x51, 0x68, 0xed, 0x97,
        0xe0, 0xdf, 0x62, 0xf9, 0x7e, 0x7a, 0x3a, 0x44,
        0x71, 0x83, 0x57, 0x28, 0x49, 0x88, 0x69, 0xb5,
        0x14, 0x1e, 0xda, 0x46, 0xe3, 0x6e, 0x78, 0xe1,
        0xcb, 0x8f, 0xb5, 0x98, 0xb3, 0x2d, 0x6e, 0x5b,
        0xb7, 0xf6, 0x93, 0x24, 0x14, 0x1f, 0xa4, 0xf6,
        0x69, 0xbd, 0xff, 0x4c, 0x52, 0x50, 0x02, 0xc5,
        0x43, 0x8d, 0x14, 0xe2, 0xd0, 0x75, 0x9f, 0x12,
        0x5e, 0x94, 0x89, 0xd1, 0xef, 0x77, 0x89, 0x7d,
        0x89, 0xd9, 0x9e, 0x76, 0x99, 0x24, 0x31, 0x82,
        0x01, 0xf7, 0x30, 0x82, 0x01, 0xf3, 0x02, 0x01,
        0x01, 0x30, 0x63, 0x30, 0x56, 0x31, 0x0b, 0x30,
        0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        0x41, 0x55, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03,
        0x55, 0x04, 0x08, 0x0c, 0x0a, 0x53, 0x6f, 0x6d,
        0x65, 0x2d, 0x53, 0x74, 0x61, 0x74, 0x65, 0x31,
        0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x0a,
        0x0c, 0x18, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e,
        0x65, 0x74, 0x20, 0x57, 0x69, 0x64, 0x67, 0x69,
        0x74, 0x73, 0x20, 0x50, 0x74, 0x79, 0x20, 0x4c,
        0x74, 0x64, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x06, 0x72, 0x6f, 0x6f,
        0x74, 0x43, 0x41, 0x02, 0x09, 0x00, 0x88, 0x43,
        0x29, 0xcb, 0xc2, 0xeb, 0x15, 0x9a, 0x30, 0x0b,
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0xa0, 0x69, 0x30, 0x18, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x09, 0x03, 0x31, 0x0b, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30,
        0x1c, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x09, 0x05, 0x31, 0x0f, 0x17, 0x0d,
        0x32, 0x30, 0x31, 0x32, 0x31, 0x31, 0x30, 0x39,
        0x30, 0x30, 0x31, 0x33, 0x5a, 0x30, 0x2f, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x09, 0x04, 0x31, 0x22, 0x04, 0x20, 0xb0, 0x80,
        0x22, 0xd3, 0x15, 0xcf, 0x1e, 0xb1, 0x2d, 0x26,
        0x65, 0xbd, 0xed, 0x0e, 0x6a, 0xf4, 0x06, 0x53,
        0xc0, 0xa0, 0xbe, 0x97, 0x52, 0x32, 0xfb, 0x49,
        0xbc, 0xbd, 0x02, 0x1c, 0xfc, 0x36, 0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x82, 0x01,
        0x00, 0x37, 0x44, 0x39, 0x08, 0xb2, 0x19, 0x52,
        0x35, 0x9c, 0xd0, 0x67, 0x87, 0xae, 0xb8, 0x1c,
        0x80, 0xf4, 0x03, 0x29, 0x2e, 0xe3, 0x76, 0x4a,
        0xb0, 0x98, 0x10, 0x00, 0x9a, 0x30, 0xdb, 0x05,
        0x28, 0x53, 0x34, 0x31, 0x14, 0xbd, 0x87, 0xb9,
        0x4d, 0x45, 0x07, 0x97, 0xa3, 0x57, 0x0b, 0x7e,
        0xd1, 0x67, 0xfb, 0x4e, 0x0f, 0x5b, 0x90, 0xb2,
        0x6f, 0xe6, 0xce, 0x49, 0xdd, 0x72, 0x46, 0x71,
        0x26, 0xa1, 0x1b, 0x98, 0x23, 0x7d, 0x69, 0x73,
        0x84, 0xdc, 0xf9, 0xd2, 0x1c, 0x6d, 0xf6, 0xf5,
        0x17, 0x49, 0x6e, 0x9d, 0x4d, 0xf1, 0xe2, 0x43,
        0x29, 0x53, 0x55, 0xa5, 0x22, 0x1e, 0x89, 0x2c,
        0xaf, 0xf2, 0x43, 0x47, 0xd5, 0xfa, 0xad, 0xe7,
        0x89, 0x60, 0xbf, 0x96, 0x35, 0x6f, 0xc2, 0x99,
        0xb7, 0x55, 0xc5, 0xe3, 0x04, 0x25, 0x1b, 0xf6,
        0x7e, 0xf2, 0x2b, 0x14, 0xa9, 0x57, 0x96, 0xbe,
        0xbd, 0x6e, 0x95, 0x44, 0x94, 0xbd, 0xaf, 0x9a,
        0x6d, 0x77, 0x55, 0x5e, 0x6c, 0xf6, 0x32, 0x37,
        0xec, 0xef, 0xe5, 0x81, 0xb0, 0xe3, 0x35, 0xc7,
        0x86, 0xea, 0x47, 0x59, 0x38, 0xb6, 0x16, 0xfb,
        0x1d, 0x10, 0x55, 0x48, 0xb1, 0x44, 0x33, 0xde,
        0xf6, 0x29, 0xbe, 0xbf, 0xbc, 0x71, 0x3e, 0x49,
        0xba, 0xe7, 0x9f, 0x4d, 0x6c, 0xfb, 0xec, 0xd2,
        0xe0, 0x12, 0xa9, 0x7c, 0xc9, 0x9a, 0x7b, 0x85,
        0x83, 0xb8, 0xca, 0xdd, 0xf6, 0xb7, 0x15, 0x75,
        0x7b, 0x4a, 0x69, 0xcf, 0x0a, 0xc7, 0x80, 0x01,
        0xe7, 0x94, 0x16, 0x7f, 0x8d, 0x3c, 0xfa, 0x1f,
        0x05, 0x71, 0x76, 0x15, 0xb0, 0xf6, 0x61, 0x30,
        0x58, 0x16, 0xbe, 0x1b, 0xd1, 0x93, 0xc4, 0x1a,
        0x91, 0x0c, 0x48, 0xe2, 0x1c, 0x8e, 0xa5, 0xc5,
        0xa7, 0x81, 0x44, 0x48, 0x3b, 0x10, 0xc2, 0x74,
        0x07, 0xdf, 0xa8, 0xae, 0x57, 0xee, 0x7f, 0xe3,
        0x6a
    };

    ret = TEST_ptr(bio = BIO_new_mem_buf(cms_data, sizeof(cms_data)))
        && TEST_ptr(cms = d2i_CMS_bio(bio, NULL))
        && TEST_true(CMS_verify(cms, NULL, NULL, NULL, NULL, flags))
        && TEST_ptr(content = CMS_SignedData_verify(cms->d.signedData, NULL, NULL, NULL,
                        NULL, NULL, flags, NULL, NULL));
    BIO_free(content);
    CMS_ContentInfo_free(cms);
    BIO_free(bio);
    return ret && TEST_int_eq(ERR_peek_error(), 0);
}

static unsigned char *read_all(BIO *bio, long *p_len)
{
    const int step = 256;
    unsigned char *buf = NULL;
    unsigned char *tmp = NULL;
    int ret;

    *p_len = 0;
    for (;;) {
        tmp = OPENSSL_realloc(buf, *p_len + step);
        if (tmp == NULL)
            break;
        buf = tmp;
        ret = BIO_read(bio, buf + *p_len, step);
        if (ret < 0)
            break;

        if (LONG_MAX - ret < *p_len)
            break;

        *p_len += ret;

        if (ret < step)
            return buf;
    }

    /* Error */
    OPENSSL_free(buf);
    *p_len = 0;
    return NULL;
}

static int test_d2i_CMS_decode(const int idx)
{
    BIO *bio = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned char *buf = NULL;
    const unsigned char *tmp = NULL;
    long buf_len = 0;
    int ret = 0;

    if (!TEST_ptr(bio = BIO_new_file(derin, "r")))
        goto end;

    switch (idx) {
    case 0:
        if (!TEST_ptr(cms = d2i_CMS_bio(bio, NULL)))
            goto end;
        break;
    case 1:
        if (!TEST_ptr(buf = read_all(bio, &buf_len)))
            goto end;
        tmp = buf;
        if (!TEST_ptr(cms = d2i_CMS_ContentInfo(NULL, &tmp, buf_len)))
            goto end;
        break;
    }

    if (!TEST_int_eq(ERR_peek_error(), 0))
        goto end;

    ret = 1;
end:
    CMS_ContentInfo_free(cms);
    BIO_free(bio);
    OPENSSL_free(buf);

    return ret;
}

static int test_CMS_set1_key_mem_leak(void)
{
    CMS_ContentInfo *cms;
    unsigned char key[32] = { 0 };
    int ret = 0;

    if (!TEST_ptr(cms = CMS_ContentInfo_new()))
        return 0;

    if (!TEST_true(CMS_EncryptedData_set1_key(cms, EVP_aes_256_cbc(),
            key, 32)))
        goto end;

    if (!TEST_true(CMS_EncryptedData_set1_key(cms, EVP_aes_128_cbc(),
            key, 16)))
        goto end;

    ret = 1;
end:
    CMS_ContentInfo_free(cms);
    return ret;
}

static int test_encrypted_data(void)
{
    const char *msg = "Hello world";
    BIO *msgbio = BIO_new_mem_buf(msg, (int)strlen(msg));
    uint8_t key[16] = { 0 };
    size_t keylen = 16;
    CMS_ContentInfo *cms;
    BIO *decryptbio = BIO_new(BIO_s_mem());
    char buf[80];
    int ret = 0;

    cms = CMS_EncryptedData_encrypt(msgbio, EVP_aes_128_cbc(), key, keylen, SMIME_BINARY);
    if (!TEST_ptr(cms))
        goto end;

    if (!TEST_true(CMS_EncryptedData_decrypt(cms, key, keylen, NULL, decryptbio, SMIME_BINARY)))
        goto end;

    /* Check we got the message we first started with */
    if (!TEST_int_eq(BIO_gets(decryptbio, buf, sizeof(buf)), (int)strlen(msg))
        || !TEST_int_eq(strcmp(buf, msg), 0))
        goto end;

    ret = 1;
end:
    CMS_ContentInfo_free(cms);
    BIO_free(msgbio);
    BIO_free(decryptbio);
    return ret;
}

static int test_encrypted_data_aead(void)
{
    const char *msg = "Hello world";
    BIO *msgbio = BIO_new_mem_buf(msg, (int)strlen(msg));
    uint8_t key[16] = { 0 };
    size_t keylen = 16;
    CMS_ContentInfo *cms;
    BIO *decryptbio = BIO_new(BIO_s_mem());
    int ret = 0;

    cms = CMS_ContentInfo_new();
    if (!TEST_ptr(cms))
        goto end;

    /*
     * AEAD algorithms are not supported by the CMS EncryptedData so setting
     * the cipher to AES GCM 128 will result in a failure
     */
    if (!TEST_false(CMS_EncryptedData_set1_key(cms, EVP_aes_128_gcm(), key, keylen)))
        goto end;

    CMS_ContentInfo_free(cms);
    cms = NULL;

    /*
     * AEAD algorithms are not supported by the CMS EncryptedData so setting
     * the cipher to AES GCM 128 will result in a failure
     */
    cms = CMS_EncryptedData_encrypt(msgbio, EVP_aes_128_gcm(), key, keylen, SMIME_BINARY);
    if (!TEST_ptr_null(cms))
        goto end;

    ret = 1;

end:
    CMS_ContentInfo_free(cms);
    BIO_free(msgbio);
    BIO_free(decryptbio);
    return ret;
}

static int test_cms_aesgcm_iv_too_long(void)
{
    int ret = 0;
    BIO *cmsbio = NULL, *out = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned long err = 0;

    if (!TEST_ptr(cmsbio = BIO_new_file(too_long_iv_cms_in, "r")))
        goto end;

    if (!TEST_ptr(cms = PEM_read_bio_CMS(cmsbio, NULL, NULL, NULL)))
        goto end;

    /* Must fail cleanly (no crash) */
    if (!TEST_false(CMS_decrypt(cms, privkey, cert, NULL, out, 0)))
        goto end;
    err = ERR_peek_last_error();
    if (!TEST_ulong_ne(err, 0))
        goto end;
    if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_CMS))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(err), CMS_R_CIPHER_PARAMETER_INITIALISATION_ERROR))
        goto end;

    ret = 1;
end:
    CMS_ContentInfo_free(cms);
    BIO_free(cmsbio);
    BIO_free(out);
    return ret;
}

/*
 * CMS EnvelopedData with a single PasswordRecipientInfo using
 * id-alg-PWRI-KEK and an AES-128-CFB key encryption cipher
 * (1-byte effective block size).  The encryptedKey OCTET STRING is
 * only two bytes long, so the wrapped key buffer is shorter than
 * the seven octets read by the check-byte test in kek_unwrap_key().
 * Prior to CVE-2026-9076 this triggered an out-of-bounds heap read;
 * CMS_decrypt() must now fail cleanly.
 */
static int test_pwri_kek_unwrap_short_encrypted_key(void)
{
    BIO *in = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned long err = 0;
    int ret = 0;

    if (!TEST_ptr(in = BIO_new_file(pwri_kek_oob_der_in, "rb"))
        || !TEST_ptr(cms = d2i_CMS_bio(in, NULL)))
        goto end;

    /*
     * The unwrap is attempted eagerly inside CMS_decrypt_set1_password().
     * It must fail cleanly (no OOB read) and report CMS_R_UNWRAP_FAILURE.
     */
    if (!TEST_false(CMS_decrypt_set1_password(cms,
            (unsigned char *)"password", -1)))
        goto end;

    err = ERR_peek_last_error();
    if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_CMS)
        || !TEST_int_eq(ERR_GET_REASON(err), CMS_R_UNWRAP_FAILURE))
        goto end;

    ERR_clear_error();
    ret = 1;
end:
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    return ret;
}

static int test_pwri_kek_unwrap_no_iv_key(void)
{
    BIO *in = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned long err = 0;
    int ret = 0;

    if (!TEST_ptr(in = BIO_new_file(pwri_kek_no_iv_in, "rb"))
        || !TEST_ptr(cms = d2i_CMS_bio(in, NULL)))
        goto end;

    /*
     * Due to the missing IV, the unwrap must fail with
     * CMS_R_CIPHER_PARAMETER_INITIALISATION_ERROR.
     */
    if (!TEST_false(CMS_decrypt_set1_password(cms,
            (unsigned char *)"password", -1)))
        goto end;

    err = ERR_peek_last_error();
    if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_CMS)
        || !TEST_int_eq(ERR_GET_REASON(err),
            CMS_R_CIPHER_PARAMETER_INITIALISATION_ERROR))
        goto end;

    ERR_clear_error();
    ret = 1;
end:
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    return ret;
}

#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_X963KDF)
/*
 * CVE-2026-63072: CMS_decrypt() with a KeyAgreeRecipientInfo naming an
 * id-aesNNN-wrap-pad key-wrap OID. AES-WRAP-PAD unwrap cleanses inlen bytes of
 * the output buffer on every RFC 5649 integrity-failure path, and CMS sizes
 * that buffer from the cipher's length query.
 *
 * Build a valid ECDH KARI message (non-padded id-aes256-wrap), flip the single
 * OID byte that turns it into id-aes256-wrap-pad (key length unchanged), and
 * decrypt with the matching private key. The unwrap must fail its integrity
 * check without writing past the CMS-allocated buffer and CMS_decrypt() must
 * fail cleanly. Under a memory-checking build the overflow is flagged directly.
 */
static int test_kari_wrap_pad_unwrap_overflow(void)
{
    /* DER encoding of the id-aes256-wrap OID (2.16.840.1.101.3.4.1.45). */
    static const unsigned char aes256_wrap_oid[] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d
    };
    int ret = 0;
    X509 *eccert = NULL;
    EVP_PKEY *eckey = NULL;
    BIO *certbio = NULL, *keybio = NULL, *msgbio = NULL, *outbio = NULL;
    STACK_OF(X509) *recips = NULL;
    CMS_ContentInfo *cms = NULL, *cms2 = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    int derlen, i, patched = 0;
    const char *msg = "secret content for kari";

    if ((certbio = BIO_new_file(ec_recip_in, "r")) == NULL
        || PEM_read_bio_X509(certbio, &eccert, NULL, NULL) == NULL
        || (keybio = BIO_new_file(ec_recip_in, "r")) == NULL
        || PEM_read_bio_PrivateKey(keybio, &eckey, NULL, NULL) == NULL) {
        goto end;
    }

    if (!TEST_ptr(recips = sk_X509_new_null())
        || !TEST_int_gt(sk_X509_push(recips, eccert), 0))
        goto end;

    /* Build a normal ECDH KARI message; it uses non-padded id-aes256-wrap. */
    if (!TEST_ptr(msgbio = BIO_new_mem_buf(msg, (int)strlen(msg)))
        || !TEST_ptr(cms = CMS_encrypt(recips, msgbio, EVP_aes_256_cbc(),
                         CMS_BINARY)))
        goto end;

    if (!TEST_int_gt(derlen = i2d_CMS_ContentInfo(cms, &der), 0))
        goto end;

    /* Swap id-aes256-wrap -> id-aes256-wrap-pad (0x2d -> 0x30). */
    for (i = 0; i + (int)sizeof(aes256_wrap_oid) <= derlen; i++) {
        if (memcmp(der + i, aes256_wrap_oid, sizeof(aes256_wrap_oid)) == 0) {
            der[i + sizeof(aes256_wrap_oid) - 1] = 0x30;
            patched = 1;
            break;
        }
    }
    if (!TEST_true(patched))
        goto end;

    p = der;
    if (!TEST_ptr(cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen)))
        goto end;

    /*
     * The wrap-pad unwrap fails the AIV check without writing past the
     * CMS-allocated buffer, and CMS_decrypt() must fail cleanly.
     */
    if (!TEST_ptr(outbio = BIO_new(BIO_s_mem()))
        || !TEST_false(CMS_decrypt(cms2, eckey, eccert, NULL, outbio, 0)))
        goto end;

    ret = 1;
end:
    ERR_clear_error();
    OPENSSL_free(der);
    sk_X509_free(recips);
    CMS_ContentInfo_free(cms);
    CMS_ContentInfo_free(cms2);
    BIO_free(certbio);
    BIO_free(keybio);
    BIO_free(msgbio);
    BIO_free(outbio);
    X509_free(eccert);
    EVP_PKEY_free(eckey);
    return ret;
}
#endif

#ifndef OPENSSL_NO_RFC10073_COMPOSITE
static const struct {
    const char *name;
    int digest_nid;
} composite_cms_algs[] = {
    { "ML-DSA-44-RSA2048-PSS-SHA256", NID_sha256 },
    { "ML-DSA-65-ECDSA-P384-SHA512", NID_sha512 },
    { "ML-DSA-87-ECDSA-P384-SHA512", NID_sha512 },
    { "ML-DSA-87-RSA4096-PSS-SHA512", NID_sha512 },
    { "ML-DSA-87-ECDSA-P521-SHA512", NID_sha512 }
};

static int composite_cms_verify(CMS_SignerInfo *si, BIO *chain, int noattr)
{
    return noattr ? CMS_SignerInfo_verify_content(si, chain)
                  : CMS_SignerInfo_verify(si);
}

static int test_composite_cms(int idx)
{
    static const char message[] = "Composite CMS\0binary content\n";
    const char *alg = composite_cms_algs[idx].name;
    int digest_nid = composite_cms_algs[idx].digest_nid;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    X509 *signer = NULL;
    CMS_ContentInfo *cms = NULL, *decoded = NULL;
    CMS_SignerInfo *si = NULL;
    BIO *in = NULL, *out = NULL, *chain = NULL, *der = NULL;
    X509_ALGOR *dalg, *salg;
    const ASN1_OBJECT *oid;
    unsigned char digest[EVP_MAX_MD_SIZE], buffer[128];
    unsigned int digest_len;
    int mode = -1, noattr, detached, precomputed, ptype, len, ret = 0;
    unsigned int flags;
    size_t message_len;
    char *content;
    long content_len;

    if (!TEST_ptr(pctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL))
        || !TEST_int_gt(EVP_PKEY_keygen_init(pctx), 0)
        || !TEST_int_gt(EVP_PKEY_generate(pctx, &pkey), 0)
        || !TEST_ptr(signer = X509_dup(cert))
        || !TEST_true(X509_set_pubkey(signer, pkey))
        || !TEST_int_gt(X509_sign(signer, pkey, NULL), 0))
        goto end;

    /* Each payload exercises attributes, detachment and CMS_KEY_PARAM. */
    for (mode = 0; mode < 32; mode++) {
        noattr = mode & 1;
        detached = mode & 2;
        precomputed = mode & 16;
        if (precomputed && !detached)
            continue;
        flags = CMS_BINARY | CMS_NOSMIMECAP;
        if (noattr)
            flags |= CMS_NOATTR;
        if (detached)
            flags |= CMS_DETACHED;
        if ((mode & 4) != 0)
            flags |= CMS_KEY_PARAM;
        message_len = (mode & 8) != 0 ? 0 : sizeof(message) - 1;
        if (!TEST_ptr(in = BIO_new_mem_buf(message, message_len))
            || !TEST_ptr(cms = CMS_sign(NULL, NULL, NULL, NULL,
                             flags | CMS_PARTIAL))
            || !TEST_ptr(si = CMS_add1_signer(cms, signer, pkey,
                             EVP_sha384(), flags)))
            goto end;
        if ((flags & CMS_KEY_PARAM) != 0) {
            char context[] = "custom context";
            OSSL_PARAM params[] = {
                OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                    context, sizeof(context) - 1),
                OSSL_PARAM_END
            };

            if (!TEST_true(EVP_PKEY_CTX_set_params(
                    CMS_SignerInfo_get0_pkey_ctx(si), params)))
                goto end;
        }
        if (precomputed) {
            if (!TEST_true(EVP_Digest(message, message_len, digest, &digest_len,
                    EVP_get_digestbynid(digest_nid), NULL))
                || !TEST_true(CMS_final_digest(cms, digest, digest_len,
                    NULL, flags)))
                goto end;
        } else if (!TEST_true(CMS_final(cms, in, NULL, flags))) {
            goto end;
        }
        CMS_SignerInfo_get0_algs(si, NULL, NULL, &dalg, &salg);
        X509_ALGOR_get0(&oid, &ptype, NULL, dalg);
        if (!TEST_int_eq(OBJ_obj2nid(oid), digest_nid)
            || !TEST_int_eq(ptype, V_ASN1_UNDEF))
            goto end;
        X509_ALGOR_get0(&oid, &ptype, NULL, salg);
        if (!TEST_int_eq(OBJ_obj2nid(oid), OBJ_txt2nid(alg))
            || !TEST_int_eq(ptype, V_ASN1_UNDEF)
            || !TEST_ptr(der = BIO_new(BIO_s_mem()))
            || !TEST_true(i2d_CMS_bio(der, cms))
            || !TEST_ptr(decoded = d2i_CMS_bio(der, NULL))
            || !TEST_int_ge(BIO_reset(in), 0)
            || !TEST_ptr(out = BIO_new(BIO_s_mem()))
            || !TEST_true(CMS_verify(decoded, NULL, NULL,
                detached ? in : NULL, out,
                CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY)))
            goto end;
        content_len = BIO_get_mem_data(out, &content);
        if (!TEST_long_eq(content_len, (long)message_len)
            || (message_len != 0
                && !TEST_mem_eq(content, content_len, message, message_len)))
            goto end;

        /* The legacy verification API receives only the content digest BIO. */
        if (!TEST_int_ge(BIO_reset(in), 0)
            || !TEST_ptr(chain = CMS_dataInit(cms, in)))
            goto end;
        in = NULL; /* owned by chain */
        while ((len = BIO_read(chain, buffer, sizeof(buffer))) > 0)
            continue;
        if (!TEST_int_ge(len, 0)
            || !TEST_int_gt(composite_cms_verify(si, chain, noattr), 0))
            goto end;

        if (!TEST_true(X509_ALGOR_set0(dalg, OBJ_nid2obj(NID_sha384),
                V_ASN1_UNDEF, NULL))
            || !TEST_int_le(composite_cms_verify(si, chain, noattr), 0))
            goto end;
        ERR_clear_error();
        if (!TEST_true(X509_ALGOR_set0(dalg, OBJ_nid2obj(digest_nid),
                V_ASN1_NULL, NULL))
            || !TEST_int_le(composite_cms_verify(si, chain, noattr), 0))
            goto end;
        ERR_clear_error();
        if (!TEST_true(X509_ALGOR_set0(dalg, OBJ_nid2obj(digest_nid),
                V_ASN1_UNDEF, NULL))
            || !TEST_true(X509_ALGOR_set0(salg, OBJ_nid2obj(NID_rsaEncryption),
                V_ASN1_UNDEF, NULL))
            || !TEST_int_le(composite_cms_verify(si, chain, noattr), 0))
            goto end;
        ERR_clear_error();
        if (!TEST_true(X509_ALGOR_set0(salg, OBJ_nid2obj(OBJ_txt2nid(alg)),
                V_ASN1_NULL, NULL))
            || !TEST_int_le(composite_cms_verify(si, chain, noattr), 0))
            goto end;
        ERR_clear_error();
        if (!TEST_true(X509_ALGOR_set0(salg, OBJ_nid2obj(OBJ_txt2nid(alg)),
                V_ASN1_UNDEF, NULL))
            || !TEST_int_gt(composite_cms_verify(si, chain, noattr), 0))
            goto end;

        BIO_free(in);
        in = NULL;
        BIO_free(out);
        out = NULL;
        BIO_free(der);
        der = NULL;
        BIO_free_all(chain);
        chain = NULL;
        CMS_ContentInfo_free(cms);
        cms = NULL;
        CMS_ContentInfo_free(decoded);
        decoded = NULL;
    }
    ret = 1;
end:
    if (!ret)
        TEST_info("Composite CMS algorithm %s, mode %d", alg, mode);
    BIO_free(in);
    BIO_free(out);
    BIO_free(der);
    BIO_free_all(chain);
    CMS_ContentInfo_free(cms);
    CMS_ContentInfo_free(decoded);
    X509_free(signer);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return ret;
}
#endif

OPT_TEST_DECLARE_USAGE("certfile privkeyfile derfile tooLongIVpem pwriKekOobDer"
                       " pwriKekNoIv ecrecip certfile2 privkeyfile2"
                       " [ed448certfile ed448privkeyfile]\n")

int setup_tests(void)
{
    char *certin = NULL, *privkeyin = NULL;
    char *ed448_certin = NULL, *ed448_privkeyin = NULL;
    char *certin2 = NULL, *privkeyin2 = NULL;

    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(certin = test_get_argument(0))
        || !TEST_ptr(privkeyin = test_get_argument(1))
        || !TEST_ptr(derin = test_get_argument(2))
        || !TEST_ptr(too_long_iv_cms_in = test_get_argument(3))
        || !TEST_ptr(pwri_kek_oob_der_in = test_get_argument(4))
        || !TEST_ptr(pwri_kek_no_iv_in = test_get_argument(5))
        || !TEST_ptr(ec_recip_in = test_get_argument(6))
        || !TEST_ptr(certin2 = test_get_argument(7))
        || !TEST_ptr(privkeyin2 = test_get_argument(8)))
        return 0;

    if (!TEST_ptr(cert = load_cert_pem(certin, NULL))
        || !TEST_ptr(privkey = load_pkey_pem(privkeyin, NULL))
        || !TEST_ptr(cert2 = load_cert_pem(certin2, NULL))
        || !TEST_ptr(privkey2 = load_pkey_pem(privkeyin2, NULL))) {
        X509_free(cert);
        cert = NULL;
        EVP_PKEY_free(privkey);
        privkey = NULL;
        X509_free(cert2);
        cert2 = NULL;
        EVP_PKEY_free(privkey2);
        privkey2 = NULL;
        return 0;
    }

    if (test_get_argument_count() >= 11) {
        ed448_certin = test_get_argument(9);
        ed448_privkeyin = test_get_argument(10);

        if (!TEST_ptr(ed448_cert = load_cert_pem(ed448_certin, NULL))
            || !TEST_ptr(ed448_privkey = load_pkey_pem(ed448_privkeyin, NULL))) {
            X509_free(ed448_cert);
            ed448_cert = NULL;
            EVP_PKEY_free(ed448_privkey);
            ed448_privkey = NULL;
            return 0;
        }
    }

    ADD_TEST(test_encrypt_decrypt_aes_cbc);
    ADD_TEST(test_encrypt_decrypt_aes_128_gcm);
    ADD_TEST(test_encrypt_decrypt_aes_192_gcm);
    ADD_TEST(test_encrypt_decrypt_aes_256_gcm);
    ADD_TEST(test_non_aead_on_auth_envelope_enc);
    ADD_TEST(test_non_aead_on_auth_envelope_dec);
    ADD_TEST(test_short_mac_on_auth_envelope_data);
    ADD_TEST(test_CMS_add_standard_smimecap_ex);
    ADD_TEST(test_decrypt_with_wrong_key);
    ADD_ALL_TESTS(test_decrypt_key_length, 8);
    ADD_TEST(test_CMS_add1_cert);
    ADD_TEST(test_CMS_SignerInfo_verify_sigalg_oid);
    ADD_TEST(test_CMS_verify_result_no_signer_cert);
    ADD_TEST(test_CMS_verify_result_partial_signer_cert);
    ADD_TEST(test_CMS_verify_reused_after_check_content_failure);
    ADD_TEST(test_CMS_verify_result_partial_independence);
    ADD_TEST(test_d2i_CMS_bio_NULL);
    ADD_TEST(test_CMS_set1_key_mem_leak);
    ADD_TEST(test_encrypted_data);
    ADD_TEST(test_encrypted_data_aead);
    ADD_ALL_TESTS(test_d2i_CMS_decode, 2);
    ADD_TEST(test_cms_aesgcm_iv_too_long);
    ADD_TEST(test_pwri_kek_unwrap_short_encrypted_key);
    ADD_TEST(test_pwri_kek_unwrap_no_iv_key);
#ifndef OPENSSL_NO_RFC10073_COMPOSITE
    ADD_ALL_TESTS(test_composite_cms, OSSL_NELEM(composite_cms_algs));
#endif
    if (ed448_cert != NULL && ed448_privkey != NULL) {
        ADD_TEST(test_CMS_add1_signer_ed448_signed_attrs);
        ADD_TEST(test_CMS_add1_signer_ed448_signed_attrs_md);
        ADD_TEST(test_CMS_add1_signer_ed448_noattr);
    }

#if !defined(OPENSSL_NO_EC) && !defined(OPENSSL_NO_X963KDF)
    ADD_TEST(test_kari_wrap_pad_unwrap_overflow);
#endif
    return 1;
}

void cleanup_tests(void)
{
    X509_free(cert);
    EVP_PKEY_free(privkey);
    X509_free(ed448_cert);
    EVP_PKEY_free(ed448_privkey);
    X509_free(cert2);
    EVP_PKEY_free(privkey2);
}
