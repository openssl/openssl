/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/core_dispatch.h>
#include <openssl/provider.h>
#include <string.h>

#include "testutil.h"

#define MAX_CT_LEN 256

static const unsigned char ptext_pad[] = "The quick brown fox with a padding";
static const unsigned char key[64] = {
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    /* Second key for modes like AES=256-XTS or AES-256-SIV */
    0x3d, 0x47, 0x42, 0xa2, 0xf5, 0x8f, 0xc2, 0x8d, 0xd4, 0x08, 0x90, 0xf8, 0x01, 0x98, 0x10, 0x41,
    0x06, 0x23, 0xa7, 0xa0, 0x57, 0x27, 0x2a, 0x29, 0x39, 0x2a, 0xcf, 0xfe, 0x8b, 0xe3, 0x9c, 0xaf
};
static const unsigned char cbc_iv[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const unsigned char cbc_ct[48] = {
    0x99, 0x3f, 0x48, 0xc8, 0x17, 0x94, 0x6d, 0x0c, 0xcb, 0xa1, 0xd7, 0xc5, 0x38, 0x13, 0xcf, 0x84,
    0x85, 0x4f, 0x2b, 0xfe, 0x1b, 0xc5, 0xdb, 0x05, 0x45, 0x29, 0xde, 0x2b, 0x4d, 0x34, 0x3d, 0x77,
    0x45, 0xe6, 0x7d, 0xf6, 0x85, 0x17, 0xba, 0x81, 0xbd, 0x4c, 0xd2, 0x79, 0x4b, 0xfc, 0x13, 0x63
};

static const unsigned char gcm_iv[12] = {
    0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88
};
static const unsigned char gcm_aad[20] = {
    0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
    0xab, 0xad, 0xda, 0xd2
};
static const unsigned char gcm_ct[35] = {
    0xf3, 0x4f, 0x8d, 0x50, 0x9e, 0x33, 0xb8, 0x18, 0xfd, 0xbe, 0x18, 0x09, 0xb8, 0x8f, 0xa1, 0xe0,
    0x61, 0x85, 0x58, 0xee, 0x62, 0x25, 0x4e, 0x7f, 0x10, 0x55, 0x85, 0x3b, 0x0c, 0x0b, 0xa5, 0xb4,
    0x5b, 0x0e, 0x93
};
static const unsigned char gcm_tag[16] = {
    0x7e, 0x7c, 0x34, 0x66, 0x77, 0x92, 0x2b, 0x36, 0xaf, 0xd1, 0xff, 0xdd, 0x48, 0x52, 0x19, 0x53
};

static const unsigned char fake_iv[64] = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

static const struct {
    const char *name;
    int is_wrap;
} ciphers[] = {
    /* noop cipher */
    { "NULL", 0 },
    { "AES-128-CBC", 0 },
    { "AES-192-CBC", 0 },
    { "AES-256-CBC", 0 },
    { "AES-128-ECB", 0 },
    { "AES-256-ECB", 0 },
    { "AES-128-CTR", 0 },
    { "AES-256-CTR", 0 },
    { "AES-128-GCM", 0 },
    { "AES-256-GCM", 0 },
    { "AES-128-CCM", 0 },
    { "AES-256-CCM", 0 },
    { "AES-128-OFB", 0 },
    { "AES-128-CFB", 0 },
    { "AES-128-CFB1", 0 },
    { "AES-128-CFB8", 0 },
    { "AES-128-XTS", 0 },
    { "AES-256-XTS", 0 },
    { "AES-128-WRAP", 1 },
    { "AES-192-WRAP", 1 },
    { "AES-256-WRAP", 1 },
    { "AES-128-WRAP-PAD", 1 },
    { "AES-192-WRAP-PAD", 1 },
    { "AES-256-WRAP-PAD", 1 },
#ifndef OPENSSL_NO_OCB
    { "AES-128-OCB", 0 },
    { "AES-256-OCB", 0 },
#endif
#ifndef OPENSSL_NO_SIV
    { "AES-128-SIV", 0 },
    { "AES-256-SIV", 0 },
#endif
#ifndef OPENSSL_NO_CHACHA
    { "ChaCha20", 0 },
#ifndef OPENSSL_NO_POLY1305
    { "ChaCha20-Poly1305", 0 },
#endif
#endif
#ifndef OPENSSL_NO_DES
    { "DES-EDE3-CBC", 0 },
    { "DES-EDE-CBC", 0 },
    { "DES-EDE3-ECB", 0 },
    { "DES-EDE3-CFB1", 0 },
    { "DES-EDE3-CFB8", 0 },
    { "DES-EDE3-OFB", 0 },
    { "DES3-WRAP", 1 },
#endif
#ifndef OPENSSL_NO_CAMELLIA
    { "CAMELLIA-128-CBC", 0 },
    { "CAMELLIA-256-CBC", 0 },
    { "CAMELLIA-128-CTR", 0 },
#endif
#ifndef OPENSSL_NO_ARIA
    { "ARIA-128-CBC", 0 },
    { "ARIA-256-CBC", 0 },
    { "ARIA-128-CTR", 0 },
    { "ARIA-128-GCM", 0 },
    { "ARIA-128-CCM", 0 },
#endif
#ifndef OPENSSL_NO_SM4
    { "SM4-CBC", 0 },
    { "SM4-ECB", 0 },
    { "SM4-CTR", 0 },
    { "SM4-OFB", 0 },
    { "SM4-CFB", 0 },
#endif
};

static EVP_CIPHER_CTX *new_ctx(const char *name, const unsigned char *iv, int enc, int flags)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER *cipher = NULL;

    if (!TEST_ptr(ctx))
        goto err;
    EVP_CIPHER_CTX_set_flags(ctx, flags);
    cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    if (!TEST_ptr(cipher))
        goto err;
    if (iv == NULL && EVP_CIPHER_get_iv_length(cipher) > 0)
        iv = fake_iv;
    if (!TEST_int_eq(EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL), 1))
        goto err;
    EVP_CIPHER_free(cipher);
    return ctx;
err:
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
    return NULL;
}

static int test_roundtrip_cbc(void)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct[MAX_CT_LEN], pt[MAX_CT_LEN];
    size_t ct_len = 0, pt_len = 0, n;
    int ok = 0;

    ctx = new_ctx("AES-256-CBC", cbc_iv, 1, 0);
    if (ctx == NULL)
        goto err;

    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, ct, &n, sizeof(ct), ptext_pad, sizeof(ptext_pad)), 1))
        goto err;
    ct_len = n;
    if (!TEST_int_eq(EVP_EncryptFinal_ex2(ctx, ct + ct_len, &n, sizeof(ct) - ct_len), 1))
        goto err;
    ct_len += n;
    if (!TEST_size_t_eq(ct_len, sizeof(cbc_ct)))
        goto err;
    if (!TEST_mem_eq(ct, ct_len, cbc_ct, sizeof(cbc_ct)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    ctx = new_ctx("AES-256-CBC", cbc_iv, 0, 0);
    if (ctx == NULL)
        goto err;

    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, pt, &n, sizeof(pt), ct, ct_len), 1))
        goto err;
    pt_len = n;
    if (!TEST_int_eq(EVP_DecryptFinal_ex2(ctx, pt + pt_len, &n, sizeof(pt) - pt_len), 1))
        goto err;
    pt_len += n;

    if (!TEST_size_t_eq(pt_len, sizeof(ptext_pad)))
        goto err;
    if (!TEST_mem_eq(pt, pt_len, ptext_pad, sizeof(ptext_pad)))
        goto err;

    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int test_roundtrip_cipher_cbc(void)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct[MAX_CT_LEN], pt[MAX_CT_LEN];
    size_t ct_len = 0, pt_len = 0, n;
    int ok = 0;

    ctx = new_ctx("AES-256-CBC", cbc_iv, 1, 0);
    if (ctx == NULL)
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, ct, &n, sizeof(ct), ptext_pad, sizeof(ptext_pad)), 1))
        goto err;
    ct_len = n;
    if (!TEST_int_eq(EVP_CipherFinal_ex2(ctx, ct + ct_len, &n, sizeof(ct) - ct_len), 1))
        goto err;
    ct_len += n;
    if (!TEST_size_t_eq(ct_len, sizeof(cbc_ct)))
        goto err;
    if (!TEST_mem_eq(ct, ct_len, cbc_ct, sizeof(cbc_ct)))
        goto err;

    EVP_CIPHER_CTX_free(ctx);

    ctx = new_ctx("AES-256-CBC", cbc_iv, 0, 0);
    if (ctx == NULL)
        goto err;

    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, pt, &n, sizeof(pt), ct, ct_len), 1))
        goto err;
    pt_len = n;
    if (!TEST_int_eq(EVP_CipherFinal_ex2(ctx, pt + pt_len, &n, sizeof(pt) - pt_len), 1))
        goto err;
    pt_len += n;

    if (!TEST_mem_eq(pt, pt_len, ptext_pad, sizeof(ptext_pad)))
        goto err;

    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int test_roundtrip_gcm(void)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct[MAX_CT_LEN], pt[MAX_CT_LEN], tag[16];
    size_t ct_len = 0, pt_len = 0, n;
    int ok = 0;

    ctx = new_ctx("AES-256-GCM", gcm_iv, 1, 0);
    if (ctx == NULL)
        goto err;

    /* Empty AAD with NULL in must not finalize the context */
    if (!TEST_int_eq(EVP_CipherUpdateAAD(ctx, NULL, 0), 1))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)), 1))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdateAAD(ctx, NULL, 0), 1))
        goto err;
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, ct, &n, sizeof(ct), ptext_pad, sizeof(ptext_pad)), 1))
        goto err;
    ct_len = n;
    if (!TEST_int_eq(EVP_EncryptFinal_ex2(ctx, ct + ct_len, &n, sizeof(ct) - ct_len), 1))
        goto err;
    ct_len += n;

    if (!TEST_int_eq(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)sizeof(tag), tag), 1))
        goto err;
    if (!TEST_size_t_eq(ct_len, sizeof(gcm_ct)))
        goto err;
    if (!TEST_mem_eq(ct, ct_len, gcm_ct, sizeof(gcm_ct)))
        goto err;
    if (!TEST_size_t_eq(sizeof(tag), sizeof(gcm_tag)))
        goto err;
    if (!TEST_mem_eq(tag, sizeof(tag), gcm_tag, sizeof(gcm_tag)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    /* Decrypt + verify */
    ctx = new_ctx("AES-256-GCM", gcm_iv, 0, 0);
    if (ctx == NULL)
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)), 1))
        goto err;
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, pt, &n, sizeof(pt), ct, ct_len), 1))
        goto err;
    pt_len = n;
    if (!TEST_int_eq(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)sizeof(tag), tag), 1))
        goto err;
    if (!TEST_int_eq(EVP_DecryptFinal_ex2(ctx, pt + pt_len, &n, sizeof(pt) - pt_len), 1))
        goto err;
    pt_len += n;

    if (!TEST_size_t_eq(pt_len, sizeof(ptext_pad)))
        goto err;
    if (!TEST_mem_eq(pt, pt_len, ptext_pad, sizeof(ptext_pad)))
        goto err;

    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int test_rejected_gcm(void)
{
    EVP_CIPHER_CTX *ctx;
    unsigned char buf[MAX_CT_LEN];
    size_t n;
    int ok = 0;

    ctx = new_ctx("AES-256-GCM", cbc_iv, 1, 0);
    if (ctx == NULL)
        goto err;

    /* NULL in */
    if (!TEST_int_eq(EVP_CipherUpdateAAD(ctx, NULL, sizeof(gcm_aad)), 0))
        goto err;

    /* NULL out */
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, NULL, &n, 0, ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_EncryptFinal_ex2(ctx, NULL, &n, 0), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, NULL, &n, 0, ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherFinal_ex2(ctx, NULL, &n, 0), 0))
        goto err;

    /* NULL outl */
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, buf, NULL, sizeof(buf), ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_EncryptFinal_ex2(ctx, buf, NULL, sizeof(buf)), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, buf, NULL, sizeof(buf), ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherFinal_ex2(ctx, buf, NULL, sizeof(buf)), 0))
        goto err;

    /* NULL out, zero inl */
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, NULL, &n, 0, NULL, 0), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, NULL, &n, 0, NULL, 0), 0))
        goto err;

    /* Decrypt function on an encryption context */
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, buf, &n, sizeof(buf), ptext_pad, sizeof(ptext_pad)), 0))
        goto err;

    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);

    ctx = new_ctx("AES-256-GCM", cbc_iv, 0, 0);
    if (ctx == NULL)
        goto err;

    /* NULL in */
    if (!TEST_int_eq(EVP_CipherUpdateAAD(ctx, NULL, sizeof(gcm_aad)), 0))
        goto err;

    /* NULL out */
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, NULL, &n, 0, ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_DecryptFinal_ex2(ctx, NULL, &n, 0), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, NULL, &n, 0, ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherFinal_ex2(ctx, NULL, &n, 0), 0))
        goto err;

    /* NULL outl */
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, buf, NULL, sizeof(buf), ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_DecryptFinal_ex2(ctx, buf, NULL, sizeof(buf)), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, buf, NULL, sizeof(buf), ptext_pad, sizeof(ptext_pad)), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherFinal_ex2(ctx, buf, NULL, sizeof(buf)), 0))
        goto err;

    /* NULL out, zero inl */
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, NULL, &n, 0, NULL, 0), 0))
        goto err;
    if (!TEST_int_eq(EVP_CipherUpdate_ex(ctx, NULL, &n, 0, NULL, 0), 0))
        goto err;

    /* Encrypt function on an decryption context */
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, buf, &n, sizeof(buf), ptext_pad, sizeof(ptext_pad)), 0))
        goto err;

    ERR_clear_error();
    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int test_short_buffer_cbc(void)
{
    EVP_CIPHER_CTX *ctx;
    unsigned char ct[MAX_CT_LEN], pt[MAX_CT_LEN];
    size_t n;
    int ok = 0;

    ctx = new_ctx("AES-256-CBC", cbc_iv, 1, 0);
    if (ctx == NULL)
        goto err;

    /* Write one block, limit out buffer, avoid padding */
    n = 0xdeadbeef;
    if (!TEST_int_eq(EVP_CIPHER_CTX_set_padding(ctx, 0), 1))
        goto err;
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, ct, &n, 0, ptext_pad, 16), 0))
        goto err;
    if (!TEST_size_t_eq(n, 0))
        goto err;
    n = 0xdeadbeef;
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, ct, &n, 15, ptext_pad, 16), 0))
        goto err;
    if (!TEST_size_t_eq(n, 0))
        goto err;
    ERR_clear_error();

    /* The context is undefined after a failure, start again */
    EVP_CIPHER_CTX_free(ctx);
    ctx = new_ctx("AES-256-CBC", cbc_iv, 1, 0);
    if (ctx == NULL || !TEST_int_eq(EVP_CIPHER_CTX_set_padding(ctx, 0), 1))
        goto err;

    /* Encrypt exactly one block */
    n = 0xdeadbeef;
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, ct, &n, 16, ptext_pad, 16), 1))
        goto err;
    if (!TEST_size_t_eq(n, 16))
        goto err;
    if (!TEST_mem_eq(ct, 16, cbc_ct, 16))
        goto err;

    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);

    ctx = new_ctx("AES-256-CBC", cbc_iv, 0, 0);
    if (ctx == NULL)
        goto err;

    /* Write one block, limit out buffer, avoid padding */
    n = 0xdeadbeef;
    if (!TEST_int_eq(EVP_CIPHER_CTX_set_padding(ctx, 0), 1))
        goto err;
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, pt, &n, 0, ct, 16), 0))
        goto err;
    if (!TEST_size_t_eq(n, 0))
        goto err;
    n = 0xdeadbeef;
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, pt, &n, 15, ct, 16), 0))
        goto err;
    if (!TEST_size_t_eq(n, 0))
        goto err;
    ERR_clear_error();

    /* The context is undefined after a failure, start again */
    EVP_CIPHER_CTX_free(ctx);
    ctx = new_ctx("AES-256-CBC", cbc_iv, 0, 0);
    if (ctx == NULL || !TEST_int_eq(EVP_CIPHER_CTX_set_padding(ctx, 0), 1))
        goto err;

    /* Decrypt exactly one block */
    n = 0xdeadbeef;
    if (!TEST_int_eq(EVP_DecryptUpdate_ex(ctx, pt, &n, 16, ct, 16), 1))
        goto err;
    if (!TEST_size_t_eq(n, 16))
        goto err;
    if (!TEST_mem_eq(pt, 16, ptext_pad, 16))
        goto err;

    ERR_clear_error();
    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

#ifndef OPENSSL_NO_OCB
static int test_short_buffer_ocb_final(void)
{
    EVP_CIPHER_CTX *ctx;
    unsigned char ct[MAX_CT_LEN];
    size_t n;
    int ok = 0;

    ctx = new_ctx("AES-256-OCB", gcm_iv, 1, 0);
    if (ctx == NULL)
        goto err;

    /* OCB writes full blocks and buffers the 4 remaining bytes */
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, ct, &n, sizeof(ct), ptext_pad, 20), 1))
        goto err;
    if (!TEST_size_t_eq(n, 16))
        goto err;

    /* Final writes the buffered bytes */
    n = 0xdeadbeef;
    if (!TEST_int_eq(EVP_EncryptFinal_ex2(ctx, ct + 16, &n, 3), 0))
        goto err;
    if (!TEST_size_t_eq(n, 0))
        goto err;
    ERR_clear_error();

    /* The context is undefined after a failure, start again */
    EVP_CIPHER_CTX_free(ctx);
    ctx = new_ctx("AES-256-OCB", gcm_iv, 1, 0);
    if (ctx == NULL
        || !TEST_int_eq(EVP_EncryptUpdate_ex(ctx, ct, &n, sizeof(ct), ptext_pad, 20), 1))
        goto err;
    if (!TEST_int_eq(EVP_EncryptFinal_ex2(ctx, ct + 16, &n, 4), 1))
        goto err;
    if (!TEST_size_t_eq(n, 4))
        goto err;

    ERR_clear_error();
    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
#endif

static int max_output_cipher(const char *name, int is_wrap)
{
    const size_t test_inl[] = { 0, 1, 15, 16, 17, 100, 1024 };
    EVP_CIPHER_CTX *ctx = NULL;
    int blocksize, ret = 0;
    size_t bs_add, update_add, i;

    ctx = new_ctx(name, NULL, 1, is_wrap ? EVP_CIPHER_CTX_FLAG_WRAP_ALLOW : 0);
    if (ctx == NULL)
        return 0;

    blocksize = EVP_CIPHER_CTX_get_block_size(ctx);
    bs_add = (blocksize == 1) ? 0 : (size_t)blocksize;
    /* Wrap ciphers add an integrity block and up to one block of padding */
    update_add = is_wrap ? 2 * bs_add : bs_add;

    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_final_output(ctx), bs_add))
        goto err;

    for (i = 0; i < OSSL_NELEM(test_inl); i++)
        if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_update_output(ctx, test_inl[i]), test_inl[i] + update_add))
            goto err;
    ret = 1;
err:
    if (ret == 0)
        TEST_info("cipher = %s, blocksize = %d", name, blocksize);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static int test_evp_cipher_ctx_max_output(int idx)
{
    return max_output_cipher(ciphers[idx].name, ciphers[idx].is_wrap);
}

static int test_evp_cipher_ctx_max_output_limits(void)
{
    EVP_CIPHER_CTX *ctx = NULL;
    int ret = 0;

    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_update_output(NULL, 42), 0))
        return 0;

    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_final_output(NULL), 0))
        return 0;

    ctx = EVP_CIPHER_CTX_new();
    if (!TEST_ptr(ctx))
        return 0;

    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_update_output(ctx, 100), 0))
        goto err;
    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_final_output(ctx), 0))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    ctx = new_ctx("AES-128-CBC", NULL, 1, 0);
    if (ctx == NULL)
        return 0;

    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_update_output(ctx, SIZE_MAX), 0))
        goto err;

    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_update_output(ctx, SIZE_MAX - 16), SIZE_MAX))
        goto err;

    if (!TEST_size_t_eq(EVP_CIPHER_CTX_max_update_output(ctx, SIZE_MAX - 15), 0))
        goto err;
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static const struct {
    const char *name;
    size_t inl;
} wrap_tests[] = {
    { "AES-128-WRAP", 16 },
    { "AES-256-WRAP", 32 },
    { "AES-128-WRAP-PAD", 1 },
    { "AES-128-WRAP-PAD", 7 },
    { "AES-256-WRAP-PAD", 9 },
    { "AES-256-WRAP-PAD", 17 },
#ifndef OPENSSL_NO_DES
    { "DES3-WRAP", 8 },
    { "DES3-WRAP", 24 },
#endif
};

/*
 * Wrap ciphers produce more output than input. Check that
 * EVP_CIPHER_CTX_max_update_output() is large enough, that the output
 * fits into a buffer of exactly that size and that a smaller buffer
 * is rejected instead of being overwritten.
 */
static int test_wrap_output_size(int idx)
{
    const char *name = wrap_tests[idx].name;
    size_t inl = wrap_tests[idx].inl;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char *out = NULL, *out2 = NULL, *pt = NULL;
    size_t max, outl, ptl;
    int ok = 0, ret;

    ctx = new_ctx(name, NULL, 1, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (ctx == NULL)
        goto err;

    max = EVP_CIPHER_CTX_max_update_output(ctx, inl);
    if (!TEST_size_t_gt(max, inl) || !TEST_ptr(out = OPENSSL_malloc(max)))
        goto err;

    /* The output must fit into a buffer of the returned size */
    if (!TEST_int_eq(EVP_EncryptUpdate_ex(ctx, out, &outl, max, ptext_pad, inl), 1)
        || !TEST_size_t_le(outl, max))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    /*
     * One byte less than the real output must be rejected. This includes
     * inl + 8, which the AES-WRAP-PAD provider accepts for older libcrypto.
     */
    ctx = new_ctx(name, NULL, 1, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (ctx == NULL
        || !TEST_int_eq(EVP_EncryptUpdate_ex(ctx, out, &ptl, outl - 1, ptext_pad, inl), 0)
        || !TEST_size_t_eq(ptl, 0))
        goto err;
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    ctx = new_ctx(name, NULL, 1, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (ctx == NULL
        || (outl > inl + 8
            && !TEST_int_eq(EVP_EncryptUpdate_ex(ctx, out, &ptl, inl + 8, ptext_pad, inl), 0)))
        goto err;
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);

    /* Unwrap and compare */
    ctx = new_ctx(name, NULL, 0, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (ctx == NULL)
        goto err;
    max = EVP_CIPHER_CTX_max_update_output(ctx, outl);
    if (!TEST_size_t_ge(max, inl) || !TEST_ptr(pt = OPENSSL_malloc(max))
        || !TEST_int_eq(EVP_DecryptUpdate_ex(ctx, pt, &ptl, max, out, outl), 1)
        || !TEST_mem_eq(pt, ptl, ptext_pad, inl))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    /* EVP_Cipher() must accept the wrap overhead too */
    ctx = new_ctx(name, NULL, 1, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (ctx == NULL || !TEST_ptr(out2 = OPENSSL_malloc(outl)))
        goto err;
    ret = EVP_Cipher(ctx, out2, ptext_pad, (unsigned int)inl);
    if (EVP_CIPHER_get_flags(EVP_CIPHER_CTX_get0_cipher(ctx)) & EVP_CIPH_FLAG_CUSTOM_CIPHER) {
        /* DES3-WRAP uses a random IV, compare only the length */
        if (!TEST_int_eq(ret, (int)outl))
            goto err;
    } else if (!TEST_int_eq(ret, 1) || !TEST_mem_eq(out2, outl, out, outl)) {
        goto err;
    }

    ok = 1;
err:
    if (!ok)
        TEST_info("cipher = %s, inl = %zu", name, inl);
    OPENSSL_free(out2);
    OPENSSL_free(out);
    OPENSSL_free(pt);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static const char *aad_rejected[] = {
    "AES-128-CBC",
    "AES-128-CTR",
    "AES-128-WRAP",
    "AES-128-WRAP-PAD",
    "AES-128-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
#ifndef OPENSSL_NO_CHACHA
    "ChaCha20",
#endif
#ifndef OPENSSL_NO_DES
    "DES3-WRAP",
#endif
};

/* AAD must be rejected for ciphers that do not support it */
static int test_aad_rejected(int idx)
{
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher;
    int ok = 0;

    /* Stitched ciphers are available only with hardware support */
    cipher = EVP_CIPHER_fetch(NULL, aad_rejected[idx], NULL);
    if (cipher == NULL) {
        ERR_clear_error();
        return TEST_skip("cipher %s is not available", aad_rejected[idx]);
    }
    EVP_CIPHER_free(cipher);

    ctx = new_ctx(aad_rejected[idx], NULL, 1, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (ctx == NULL || !TEST_int_eq(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)), 0))
        goto err;

    ok = 1;
err:
    if (!ok)
        TEST_info("cipher = %s", aad_rejected[idx]);
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int set_ccm_msglen(EVP_CIPHER_CTX *ctx, size_t len)
{
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_MSGLEN, &len);
    params[1] = OSSL_PARAM_construct_end();
    return EVP_CIPHER_CTX_set_params(ctx, params);
}

/*
 * CCM needs the total message length before AAD. The size_t API cannot set
 * it, the "msglen" parameter must be used. Without AAD the length
 * is taken from the only update call.
 */
static int test_ccm_length(void)
{
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned char ct[MAX_CT_LEN], pt[MAX_CT_LEN], tag[16];
    size_t ctl, ptl, n;
    int ok = 0;

    /* Length cannot be set before key and nonce */
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, "AES-128-CCM", NULL))
        || !TEST_true(EVP_EncryptInit_ex2(ctx, cipher, NULL, NULL, NULL))
        || !TEST_false(set_ccm_msglen(ctx, sizeof(ptext_pad))))
        goto err;
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);

    /* AAD without length set must fail */
    ctx = new_ctx("AES-128-CCM", NULL, 1, 0);
    if (ctx == NULL || !TEST_int_eq(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)), 0))
        goto err;
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);

    /* Length cannot be changed after AAD */
    ctx = new_ctx("AES-128-CCM", NULL, 1, 0);
    if (ctx == NULL || !TEST_true(set_ccm_msglen(ctx, sizeof(ptext_pad)))
        || !TEST_true(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)))
        || !TEST_false(set_ccm_msglen(ctx, sizeof(ptext_pad))))
        goto err;
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);

    /* A new nonce discards the length set for the previous one */
    ctx = new_ctx("AES-128-CCM", NULL, 1, 0);
    if (ctx == NULL || !TEST_true(set_ccm_msglen(ctx, sizeof(ptext_pad)))
        || !TEST_true(EVP_EncryptInit_ex2(ctx, NULL, NULL, gcm_iv, NULL))
        || !TEST_true(EVP_EncryptUpdate_ex(ctx, ct, &ctl, sizeof(ct), ptext_pad, 16))
        || !TEST_true(EVP_EncryptFinal_ex2(ctx, ct + ctl, &n, sizeof(ct) - ctl))
        || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12, tag)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);
    ctx = new_ctx("AES-128-CCM", gcm_iv, 1, 0);
    if (ctx == NULL || !TEST_true(EVP_EncryptUpdate_ex(ctx, pt, &ptl, sizeof(pt), ptext_pad, 16))
        || !TEST_true(EVP_EncryptFinal_ex2(ctx, pt + ptl, &n, sizeof(pt) - ptl))
        || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12, pt + ptl))
        || !TEST_mem_eq(ct, ctl, pt, ptl) || !TEST_mem_eq(tag, 12, pt + ptl, 12))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    /* Length through the param, then AAD and data through size_t API */
    ctx = new_ctx("AES-128-CCM", NULL, 1, 0);
    if (ctx == NULL || !TEST_true(set_ccm_msglen(ctx, sizeof(ptext_pad)))
        || !TEST_true(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)))
        || !TEST_true(EVP_EncryptUpdate_ex(ctx, ct, &ctl, sizeof(ct), ptext_pad, sizeof(ptext_pad)))
        || !TEST_size_t_eq(ctl, sizeof(ptext_pad))
        || !TEST_true(EVP_EncryptFinal_ex2(ctx, ct + ctl, &n, sizeof(ct) - ctl))
        || !TEST_size_t_eq(n, 0)
        || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12, tag)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    ctx = new_ctx("AES-128-CCM", NULL, 0, 0);
    if (ctx == NULL || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 12, tag))
        || !TEST_true(set_ccm_msglen(ctx, ctl))
        || !TEST_true(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)))
        || !TEST_true(EVP_DecryptUpdate_ex(ctx, pt, &ptl, sizeof(pt), ct, ctl))
        || !TEST_mem_eq(pt, ptl, ptext_pad, sizeof(ptext_pad)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    /* No AAD, size_t API only */
    ctx = new_ctx("AES-128-CCM", NULL, 1, 0);
    if (ctx == NULL
        || !TEST_true(EVP_EncryptUpdate_ex(ctx, ct, &ctl, sizeof(ct), ptext_pad, sizeof(ptext_pad)))
        || !TEST_true(EVP_EncryptFinal_ex2(ctx, ct + ctl, &n, sizeof(ct) - ctl))
        || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12, tag)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    ctx = new_ctx("AES-128-CCM", NULL, 0, 0);
    if (ctx == NULL || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 12, tag))
        || !TEST_true(EVP_DecryptUpdate_ex(ctx, pt, &ptl, sizeof(pt), ct, ctl))
        || !TEST_mem_eq(pt, ptl, ptext_pad, sizeof(ptext_pad)))
        goto err;

    ok = 1;
err:
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/*
 * A provider with AES-128-CCM from the default provider, but without the
 * "msglen" parameter. It rejects "msglen" as an unknown parameter, like
 * providers that do not ignore unknown parameters.
 */
static void *nomsglen_inner_provctx;
static OSSL_FUNC_cipher_newctx_fn *nomsglen_inner_newctx;
static OSSL_FUNC_cipher_set_ctx_params_fn *nomsglen_inner_set_ctx_params;
static OSSL_FUNC_cipher_gettable_params_fn *nomsglen_inner_gettable_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn *nomsglen_inner_gettable_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn *nomsglen_inner_settable_ctx_params;
static OSSL_PARAM nomsglen_settable[32];
static OSSL_DISPATCH nomsglen_ccm_dispatch[32];

static void *nomsglen_newctx(void *provctx)
{
    return nomsglen_inner_newctx(nomsglen_inner_provctx);
}

static int nomsglen_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    if (OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_MSGLEN) != NULL)
        return 0;
    return nomsglen_inner_set_ctx_params(vctx, params);
}

static const OSSL_PARAM *nomsglen_gettable_params(void *provctx)
{
    return nomsglen_inner_gettable_params(nomsglen_inner_provctx);
}

static const OSSL_PARAM *nomsglen_gettable_ctx_params(void *cctx, void *provctx)
{
    return nomsglen_inner_gettable_ctx_params(cctx, nomsglen_inner_provctx);
}

static const OSSL_PARAM *nomsglen_settable_ctx_params(void *cctx, void *provctx)
{
    const OSSL_PARAM *p = nomsglen_inner_settable_ctx_params(cctx, nomsglen_inner_provctx);
    size_t i = 0;

    for (; p->key != NULL && i < OSSL_NELEM(nomsglen_settable) - 1; p++)
        if (strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_MSGLEN) != 0)
            nomsglen_settable[i++] = *p;
    nomsglen_settable[i] = OSSL_PARAM_construct_end();
    return nomsglen_settable;
}

static const OSSL_ALGORITHM nomsglen_ciphers[] = {
    { "AES-128-CCM", "provider=nomsglen", nomsglen_ccm_dispatch, NULL },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *nomsglen_query(void *provctx, int operation_id, int *no_cache)
{
    *no_cache = 0;
    return operation_id == OSSL_OP_CIPHER ? nomsglen_ciphers : NULL;
}

static const OSSL_DISPATCH nomsglen_prov_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))nomsglen_query },
    OSSL_DISPATCH_END
};

static int nomsglen_prov_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
    const OSSL_DISPATCH **out, void **provctx)
{
    *out = nomsglen_prov_dispatch;
    *provctx = (void *)handle;
    return 1;
}

/* Build the dispatch table from the default provider AES-128-CCM */
static int nomsglen_setup(OSSL_PROVIDER *defprov)
{
    const OSSL_ALGORITHM *alg;
    const OSSL_DISPATCH *f;
    size_t i = 0;
    int no_cache;

    alg = OSSL_PROVIDER_query_operation(defprov, OSSL_OP_CIPHER, &no_cache);
    for (; alg != NULL && alg->algorithm_names != NULL; alg++)
        if (strncmp(alg->algorithm_names, "AES-128-CCM:", 12) == 0)
            break;
    if (!TEST_ptr(alg) || !TEST_ptr(alg->algorithm_names))
        return 0;
    nomsglen_inner_provctx = OSSL_PROVIDER_get0_provider_ctx(defprov);

    for (f = alg->implementation; f->function_id != 0; f++) {
        OSSL_DISPATCH d = *f;

        switch (f->function_id) {
        case OSSL_FUNC_CIPHER_NEWCTX:
            nomsglen_inner_newctx = OSSL_FUNC_cipher_newctx(f);
            d.function = (void (*)(void))nomsglen_newctx;
            break;
        case OSSL_FUNC_CIPHER_SET_CTX_PARAMS:
            nomsglen_inner_set_ctx_params = OSSL_FUNC_cipher_set_ctx_params(f);
            d.function = (void (*)(void))nomsglen_set_ctx_params;
            break;
        case OSSL_FUNC_CIPHER_GETTABLE_PARAMS:
            nomsglen_inner_gettable_params = OSSL_FUNC_cipher_gettable_params(f);
            d.function = (void (*)(void))nomsglen_gettable_params;
            break;
        case OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS:
            nomsglen_inner_gettable_ctx_params = OSSL_FUNC_cipher_gettable_ctx_params(f);
            d.function = (void (*)(void))nomsglen_gettable_ctx_params;
            break;
        case OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS:
            nomsglen_inner_settable_ctx_params = OSSL_FUNC_cipher_settable_ctx_params(f);
            d.function = (void (*)(void))nomsglen_settable_ctx_params;
            break;
        default:
            break;
        }
        if (!TEST_size_t_lt(i, OSSL_NELEM(nomsglen_ccm_dispatch) - 1))
            return 0;
        nomsglen_ccm_dispatch[i++] = d;
    }
    nomsglen_ccm_dispatch[i].function_id = 0;
    nomsglen_ccm_dispatch[i].function = NULL;
    return TEST_true(nomsglen_inner_newctx != NULL && nomsglen_inner_set_ctx_params != NULL
        && nomsglen_inner_gettable_params != NULL && nomsglen_inner_gettable_ctx_params != NULL
        && nomsglen_inner_settable_ctx_params != NULL);
}

/* Encrypt with AAD, the length set with set_params or with the init params */
static int ccm_encrypt(EVP_CIPHER *cipher, int init_params, unsigned char *ct, size_t *ctl,
    unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    size_t len = sizeof(ptext_pad), n;
    int ok = 0;

    params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_MSGLEN, &len);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, cipher, key, gcm_iv, init_params ? params : NULL))
        || (!init_params && !TEST_true(EVP_CIPHER_CTX_set_params(ctx, params)))
        || !TEST_true(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)))
        || !TEST_true(EVP_EncryptUpdate_ex(ctx, ct, ctl, MAX_CT_LEN, ptext_pad, sizeof(ptext_pad)))
        || !TEST_true(EVP_EncryptFinal_ex2(ctx, ct + *ctl, &n, MAX_CT_LEN - *ctl))
        || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12, tag)))
        goto err;

    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/*
 * EVP sets the CCM message length with the legacy update call for providers
 * without the "msglen" parameter.
 * The providers are loaded into a private library context. Loading and
 * unloading them in the default one would leave it without the default
 * provider for the tests running afterwards.
 */
static int test_ccm_msglen_fallback(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *defprov = NULL, *prov = NULL;
    EVP_CIPHER *cipher = NULL, *defcipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct_ref[MAX_CT_LEN], ct[MAX_CT_LEN], pt[MAX_CT_LEN], tag_ref[16], tag[16];
    size_t ctl_ref, ctl, ptl, len = sizeof(ptext_pad);
    OSSL_PARAM params[2];
    int ok = 0;

    params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_MSGLEN, &len);
    params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(defprov = OSSL_PROVIDER_load(libctx, "default"))
        || !nomsglen_setup(defprov)
        || !TEST_true(OSSL_PROVIDER_add_builtin(libctx, "nomsglen", nomsglen_prov_init))
        || !TEST_ptr(prov = OSSL_PROVIDER_load(libctx, "nomsglen"))
        || !TEST_ptr(cipher = EVP_CIPHER_fetch(libctx, "AES-128-CCM", "provider=nomsglen"))
        || !TEST_ptr(defcipher = EVP_CIPHER_fetch(libctx, "AES-128-CCM", "provider=default")))
        goto err;

    /* The provider must not offer the parameter */
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, cipher, key, gcm_iv, NULL))
        || !TEST_ptr_null(OSSL_PARAM_locate_const(EVP_CIPHER_CTX_settable_params(ctx),
            OSSL_CIPHER_PARAM_AEAD_MSGLEN)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Reference with the default provider */
    if (!ccm_encrypt(defcipher, 0, ct_ref, &ctl_ref, tag_ref))
        goto err;

    /* Length through set_params and through the init params */
    if (!ccm_encrypt(cipher, 0, ct, &ctl, tag)
        || !TEST_mem_eq(ct, ctl, ct_ref, ctl_ref) || !TEST_mem_eq(tag, 12, tag_ref, 12))
        goto err;
    if (!ccm_encrypt(cipher, 1, ct, &ctl, tag)
        || !TEST_mem_eq(ct, ctl, ct_ref, ctl_ref) || !TEST_mem_eq(tag, 12, tag_ref, 12))
        goto err;

    /* Decrypt and verify */
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx, cipher, key, gcm_iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 12, tag_ref))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx, params))
        || !TEST_true(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)))
        || !TEST_true(EVP_DecryptUpdate_ex(ctx, pt, &ptl, sizeof(pt), ct_ref, ctl_ref))
        || !TEST_mem_eq(pt, ptl, ptext_pad, sizeof(ptext_pad)))
        goto err;
    EVP_CIPHER_CTX_free(ctx);

    /* The length cannot be set again after AAD */
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, cipher, key, gcm_iv, params))
        || !TEST_true(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad)))
        || !TEST_false(EVP_CIPHER_CTX_set_params(ctx, params)))
        goto err;
    ERR_clear_error();

    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_free(defcipher);
    OSSL_PROVIDER_unload(prov);
    OSSL_PROVIDER_unload(defprov);
    OSSL_LIB_CTX_free(libctx);
    return ok;
}

static const unsigned char long_ptext[] = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, "
                                          "sed do eiusmod tempor incididunt ut labore et dolore magna";

static const char *aead_ciphers[] = {
    "AES-128-GCM",
    "AES-256-GCM",
#ifndef OPENSSL_NO_OCB
    "AES-128-OCB",
#endif
#ifndef OPENSSL_NO_CHACHA
    "ChaCha20-Poly1305",
#endif
};

/* AAD fragment sizes, not aligned to the cipher block size */
static const size_t aad_frags[] = { 1, 3, 7, 16, 2, 5 };

static int aead_encrypt(const char *name, int fragment_aad, const unsigned char *aad, size_t aad_len,
    unsigned char *ct, size_t *ct_len, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = new_ctx(name, NULL, 1, 0);
    size_t done = 0, n, f = 0;
    int ok = 0;

    if (ctx == NULL)
        return 0;
    if (fragment_aad) {
        while (done < aad_len) {
            n = aad_frags[f++ % OSSL_NELEM(aad_frags)];
            if (n > aad_len - done)
                n = aad_len - done;
            if (!TEST_true(EVP_CipherUpdateAAD(ctx, aad + done, n)))
                goto err;
            done += n;
        }
    } else if (!TEST_true(EVP_CipherUpdateAAD(ctx, aad, aad_len))) {
        goto err;
    }
    if (!TEST_true(EVP_EncryptUpdate_ex(ctx, ct, ct_len, MAX_CT_LEN, long_ptext, sizeof(long_ptext)))
        || !TEST_true(EVP_EncryptFinal_ex2(ctx, ct + *ct_len, &n, MAX_CT_LEN - *ct_len))
        || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag)))
        goto err;
    *ct_len += n;
    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/*
 * AAD passed in fragments through EVP_CipherUpdateAAD() must give the same
 * result as AAD passed at once, also for ciphers buffering partial AAD
 * blocks (OCB).
 */
static int test_aad_fragmented(int idx)
{
    const char *name = aead_ciphers[idx];
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char aad[61], ct1[MAX_CT_LEN], ct2[MAX_CT_LEN], pt[MAX_CT_LEN];
    unsigned char tag1[16], tag2[16];
    size_t ct1_len = 0, ct2_len = 0, pt_len = 0, done = 0, n, f = 0, i;
    int ok = 0;

    for (i = 0; i < sizeof(aad); i++)
        aad[i] = (unsigned char)i;

    if (!aead_encrypt(name, 0, aad, sizeof(aad), ct1, &ct1_len, tag1)
        || !aead_encrypt(name, 1, aad, sizeof(aad), ct2, &ct2_len, tag2)
        || !TEST_mem_eq(ct1, ct1_len, ct2, ct2_len)
        || !TEST_mem_eq(tag1, sizeof(tag1), tag2, sizeof(tag2)))
        goto err;

    /* Decrypt with fragmented AAD, the tag must verify */
    ctx = new_ctx(name, NULL, 0, 0);
    if (ctx == NULL || !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag1)))
        goto err;
    while (done < sizeof(aad)) {
        n = aad_frags[f++ % OSSL_NELEM(aad_frags)];
        if (n > sizeof(aad) - done)
            n = sizeof(aad) - done;
        if (!TEST_true(EVP_CipherUpdateAAD(ctx, aad + done, n)))
            goto err;
        done += n;
    }
    if (!TEST_true(EVP_DecryptUpdate_ex(ctx, pt, &pt_len, sizeof(pt), ct1, ct1_len))
        || !TEST_true(EVP_DecryptFinal_ex2(ctx, pt + pt_len, &n, sizeof(pt) - pt_len))
        || !TEST_mem_eq(pt, pt_len + n, long_ptext, sizeof(long_ptext)))
        goto err;

    ok = 1;
err:
    if (!ok)
        TEST_info("cipher = %s", name);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static const char *compat_ciphers[] = {
    "AES-128-CBC",
    "AES-256-CTR",
    "AES-128-GCM",
    "AES-256-XTS",
#ifndef OPENSSL_NO_OCB
    "AES-128-OCB",
#endif
#ifndef OPENSSL_NO_CHACHA
    "ChaCha20",
    "ChaCha20-Poly1305",
#endif
#ifndef OPENSSL_NO_DES
    "DES-EDE3-CBC",
#endif
};

/* Chunk sizes for the update calls, not aligned to the cipher block size */
static const size_t chunks[] = { 5, 16, 1, 33, 7 };

/* Size of the next update call. XTS does not support streaming. */
static size_t next_chunk(EVP_CIPHER_CTX *ctx, size_t *c, size_t remaining)
{
    size_t n = chunks[(*c)++ % OSSL_NELEM(chunks)];

    if (EVP_CIPHER_CTX_get_mode(ctx) == EVP_CIPH_XTS_MODE || n > remaining)
        n = remaining;
    return n;
}

static int crypt_int_api(const char *name, int enc, int aead, const unsigned char *in, size_t inl,
    unsigned char *out, size_t *outl, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = new_ctx(name, NULL, enc, 0);
    size_t done = 0, n, c = 0;
    int len, total = 0, ok = 0;

    if (ctx == NULL)
        return 0;
    if (aead && !enc && !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag)))
        goto err;
    if (aead && !TEST_true(EVP_CipherUpdate(ctx, NULL, &len, gcm_aad, sizeof(gcm_aad))))
        goto err;
    while (done < inl) {
        n = next_chunk(ctx, &c, inl - done);
        if (!TEST_true(EVP_CipherUpdate(ctx, out + total, &len, in + done, (int)n)))
            goto err;
        total += len;
        done += n;
    }
    if (!TEST_true(EVP_CipherFinal_ex(ctx, out + total, &len)))
        goto err;
    total += len;
    if (aead && enc && !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag)))
        goto err;
    *outl = (size_t)total;
    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int crypt_sizet_api(const char *name, int enc, int aead, const unsigned char *in, size_t inl,
    unsigned char *out, size_t *outl, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = new_ctx(name, NULL, enc, 0);
    size_t done = 0, n, c = 0, len, total = 0;
    int ok = 0;

    if (ctx == NULL)
        return 0;
    if (aead && !enc && !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag)))
        goto err;
    if (aead && !TEST_true(EVP_CipherUpdateAAD(ctx, gcm_aad, sizeof(gcm_aad))))
        goto err;
    while (done < inl) {
        n = next_chunk(ctx, &c, inl - done);
        if (!TEST_true(EVP_CipherUpdate_ex(ctx, out + total, &len, MAX_CT_LEN - total, in + done, n)))
            goto err;
        total += len;
        done += n;
    }
    if (!TEST_true(EVP_CipherFinal_ex2(ctx, out + total, &len, MAX_CT_LEN - total)))
        goto err;
    total += len;
    if (aead && enc && !TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag)))
        goto err;
    *outl = total;
    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/*
 * The int based and the size_t based API must give the same results,
 * and data encrypted with one of them must decrypt with the other one.
 */
static int test_int_api_compat(int idx)
{
    const char *name = compat_ciphers[idx];
    EVP_CIPHER *cipher = NULL;
    unsigned char ct1[MAX_CT_LEN], ct2[MAX_CT_LEN], pt[MAX_CT_LEN];
    unsigned char tag1[16] = { 0 }, tag2[16] = { 0 };
    size_t ct1_len = 0, ct2_len = 0, pt_len = 0;
    int aead, ok = 0;

    if (!TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, name, NULL)))
        goto err;
    aead = (EVP_CIPHER_get_flags(cipher) & EVP_CIPH_FLAG_AEAD_CIPHER) != 0;

    if (!crypt_int_api(name, 1, aead, long_ptext, sizeof(long_ptext), ct1, &ct1_len, tag1)
        || !crypt_sizet_api(name, 1, aead, long_ptext, sizeof(long_ptext), ct2, &ct2_len, tag2)
        || !TEST_mem_eq(ct1, ct1_len, ct2, ct2_len)
        || !TEST_mem_eq(tag1, sizeof(tag1), tag2, sizeof(tag2))
        || !crypt_sizet_api(name, 0, aead, ct1, ct1_len, pt, &pt_len, tag1)
        || !TEST_mem_eq(pt, pt_len, long_ptext, sizeof(long_ptext))
        || !crypt_int_api(name, 0, aead, ct2, ct2_len, pt, &pt_len, tag2)
        || !TEST_mem_eq(pt, pt_len, long_ptext, sizeof(long_ptext)))
        goto err;

    ok = 1;
err:
    if (!ok)
        TEST_info("cipher = %s", name);
    EVP_CIPHER_free(cipher);
    return ok;
}

int setup_tests(void)
{
    ADD_TEST(test_roundtrip_cbc);
    ADD_TEST(test_roundtrip_cipher_cbc);
    ADD_TEST(test_roundtrip_gcm);
    ADD_TEST(test_rejected_gcm);
    ADD_TEST(test_short_buffer_cbc);
#ifndef OPENSSL_NO_OCB
    ADD_TEST(test_short_buffer_ocb_final);
#endif

    ADD_ALL_TESTS(test_evp_cipher_ctx_max_output, OSSL_NELEM(ciphers));
    ADD_TEST(test_evp_cipher_ctx_max_output_limits);
    ADD_ALL_TESTS(test_wrap_output_size, OSSL_NELEM(wrap_tests));
    ADD_ALL_TESTS(test_aad_rejected, OSSL_NELEM(aad_rejected));
    ADD_TEST(test_ccm_length);
    ADD_TEST(test_ccm_msglen_fallback);
    ADD_ALL_TESTS(test_aad_fragmented, OSSL_NELEM(aead_ciphers));
    ADD_ALL_TESTS(test_int_api_compat, OSSL_NELEM(compat_ciphers));

    return 1;
}
