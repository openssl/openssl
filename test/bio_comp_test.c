/*
 * Copyright 2022-2025 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/rand.h>
#include <openssl/comp.h>

#include "testutil.h"
#include "testutil/output.h"
#include "testutil/tu_local.h"

#define COMPRESS 1
#define EXPAND 0

#define BUFFER_SIZE 32 * 1024
#define NUM_SIZES 4
static int sizes[NUM_SIZES] = { 64, 512, 2048, 16 * 1024 };

/* using global buffers */
static unsigned char *original = NULL;
static unsigned char *result = NULL;

/*
 * For compression:
 *   the write operation compresses
 *   the read operation decompresses
 */

static int do_bio_comp_test(const BIO_METHOD *meth, size_t size)
{
    BIO *bcomp = NULL;
    BIO *bmem = NULL;
    BIO *bexp = NULL;
    int osize;
    int rsize;
    int ret = 0;

    /* Compress */
    if (!TEST_ptr(meth))
        goto err;
    if (!TEST_ptr(bcomp = BIO_new(meth)))
        goto err;
    if (!TEST_ptr(bmem = BIO_new(BIO_s_mem())))
        goto err;
    BIO_push(bcomp, bmem);
    osize = BIO_write(bcomp, original, (int)size);
    if (!TEST_int_eq(osize, (int)size)
        || !TEST_true(BIO_flush(bcomp)))
        goto err;
    BIO_free(bcomp);
    bcomp = NULL;

    /* decompress */
    if (!TEST_ptr(bexp = BIO_new(meth)))
        goto err;
    BIO_push(bexp, bmem);
    rsize = BIO_read(bexp, result, (int)size);

    if (!TEST_int_eq((int)size, rsize)
        || !TEST_mem_eq(original, osize, result, rsize))
        goto err;

    ret = 1;
err:
    BIO_free(bexp);
    BIO_free(bcomp);
    BIO_free(bmem);
    return ret;
}

static int do_bio_comp(const BIO_METHOD *meth, int n)
{
    int i;
    int success = 0;
    int size = sizes[n % 4];
    int type = n / 4;

    original = OPENSSL_malloc(BUFFER_SIZE);
    result = OPENSSL_malloc(BUFFER_SIZE);

    if (!TEST_ptr(original) || !TEST_ptr(result))
        goto err;

    switch (type) {
    case 0:
        TEST_info("zeros of size %d\n", size);
        memset(original, 0, BUFFER_SIZE);
        break;
    case 1:
        TEST_info("ones of size %d\n", size);
        memset(original, 1, BUFFER_SIZE);
        break;
    case 2:
        TEST_info("sequential of size %d\n", size);
        for (i = 0; i < BUFFER_SIZE; i++)
            original[i] = i & 0xFF;
        break;
    case 3:
        TEST_info("random of size %d\n", size);
        if (!TEST_int_gt(RAND_bytes(original, BUFFER_SIZE), 0))
            goto err;
        break;
    default:
        goto err;
    }

    if (!TEST_true(do_bio_comp_test(meth, size)))
        goto err;
    success = 1;
err:
    OPENSSL_free(original);
    OPENSSL_free(result);
    return success;
}

static int compress_resize_payload(const BIO_METHOD *meth, BIO *bmem,
    size_t zero_prefix_len,
    const unsigned char *tail, int tail_len)
{
    BIO *bcomp = NULL;
    unsigned char *zeros = NULL;
    int ret = 0;

    if (!TEST_ptr(bcomp = BIO_new(meth)))
        goto err;
    BIO_push(bcomp, bmem);
    if (zero_prefix_len > 0) {
        if (!TEST_ptr(zeros = OPENSSL_zalloc(zero_prefix_len))
            || !TEST_int_eq(BIO_write(bcomp, zeros, (int)zero_prefix_len),
                (int)zero_prefix_len))
            goto err;
    }
    if (!TEST_int_eq(BIO_write(bcomp, tail, tail_len / 2), tail_len / 2)
        || !TEST_int_eq(BIO_write(bcomp, tail + tail_len / 2, tail_len / 2),
            tail_len / 2)
        || !TEST_true(BIO_flush(bcomp)))
        goto err;
    ret = 1;
err:
    OPENSSL_free(zeros);
    BIO_free(bcomp);
    return ret;
}

static int drain_and_verify_read(BIO *bexp, size_t zero_prefix_len,
    const unsigned char *tail, int tail_len)
{
    unsigned char scratch[4096];
    unsigned char *dst = NULL;
    size_t rem_zeros = zero_prefix_len;
    int n, total = 0, ret = 0;

    if (!TEST_ptr(dst = OPENSSL_malloc(tail_len)))
        goto err;
    /* Account for the 1 byte already read before resizing */
    if (rem_zeros > 0) {
        rem_zeros--;
    } else {
        /* Caller already verified/stored byte 0 separately */
        total = 1;
    }
    while (rem_zeros > 0) {
        int want = rem_zeros > sizeof(scratch) ? (int)sizeof(scratch)
                                               : (int)rem_zeros;
        int i;

        n = BIO_read(bexp, scratch, want);
        if (!TEST_int_gt(n, 0))
            goto err;
        for (i = 0; i < n; i++) {
            if (!TEST_uint_eq(scratch[i], 0))
                goto err;
        }
        rem_zeros -= (size_t)n;
    }
    if (zero_prefix_len == 0)
        dst[0] = tail[0];
    while (total < tail_len) {
        n = BIO_read(bexp, dst + total, tail_len - total);
        if (!TEST_int_gt(n, 0))
            goto err;
        total += n;
    }
    if (!TEST_mem_eq(tail, tail_len, dst, total))
        goto err;
    ret = 1;
err:
    OPENSSL_free(dst);
    return ret;
}

static int do_bio_comp_resize_read_test(const BIO_METHOD *meth,
    size_t zero_prefix_len)
{
    BIO *bmem = NULL, *bexp = NULL;
    unsigned char *src = NULL;
    unsigned char first = 0;
    int ok = 1, ret = 0;
    const int data_len = 4096;

    if (!TEST_ptr(meth)
        || !TEST_ptr(src = OPENSSL_malloc(data_len))
        || !TEST_int_gt(RAND_bytes(src, data_len), 0))
        goto err;

    /*
     * Mid-read grow: read 1 byte so compressed bytes remain buffered,
     * grow the read buffer, and finish reading the stream.
     */
    if (!TEST_ptr(bmem = BIO_new(BIO_s_mem()))
        || !TEST_true(compress_resize_payload(meth, bmem, zero_prefix_len,
            src, data_len))
        || !TEST_ptr(bexp = BIO_new(meth)))
        goto err;
    BIO_push(bexp, bmem);
    if (!TEST_long_eq(BIO_set_read_buffer_size(bexp, 4096), 1))
        goto err;
    if (!TEST_int_eq(BIO_read(bexp, &first, 1), 1)
        || !TEST_uint_eq(first, zero_prefix_len > 0 ? 0 : src[0]))
        goto err;
    if (!TEST_long_eq(BIO_set_read_buffer_size(bexp, 8192), 1))
        goto err;
    if (!TEST_true(drain_and_verify_read(bexp, zero_prefix_len, src, data_len)))
        goto err;
    BIO_free(bexp);
    bexp = NULL;
    BIO_free(bmem);
    bmem = NULL;

    /*
     * Mid-read shrink below buffered unread data must fail without
     * corrupting the stream; subsequent reads must still recover all data.
     */
    if (!TEST_ptr(bmem = BIO_new(BIO_s_mem()))
        || !TEST_true(compress_resize_payload(meth, bmem, zero_prefix_len,
            src, data_len))
        || !TEST_ptr(bexp = BIO_new(meth)))
        goto err;
    BIO_push(bexp, bmem);
    if (!TEST_long_eq(BIO_set_read_buffer_size(bexp, 4096), 1))
        goto err;
    if (!TEST_int_eq(BIO_read(bexp, &first, 1), 1)
        || !TEST_uint_eq(first, zero_prefix_len > 0 ? 0 : src[0]))
        goto err;
    if (!TEST_long_eq(BIO_set_read_buffer_size(bexp, 16), 0))
        ok = 0;
    if (!TEST_true(drain_and_verify_read(bexp, zero_prefix_len, src, data_len)))
        goto err;

    /* Invalid buffer sizes must be rejected */
    if (!TEST_long_eq(BIO_set_read_buffer_size(bexp, 0), 0)
        || !TEST_long_eq(BIO_set_read_buffer_size(bexp, -1), 0)
        || !TEST_long_eq(BIO_set_write_buffer_size(bexp, 0), 0)
        || !TEST_long_eq(BIO_set_write_buffer_size(bexp, -2), 0)
        || !TEST_long_eq(BIO_set_buffer_size(bexp, 0), 0))
        ok = 0;
#if LONG_MAX > INT_MAX
    if (!TEST_long_eq(BIO_ctrl(bexp, BIO_C_SET_BUFF_SIZE,
                          (long)INT_MAX + 1, NULL),
            0))
        ok = 0;
#endif

    ret = ok;
err:
    BIO_free(bexp);
    BIO_free(bmem);
    OPENSSL_free(src);
    return ret;
}

static int do_bio_comp_resize_write_test(const BIO_METHOD *meth)
{
    BIO *bcomp = NULL, *bexp = NULL;
    BIO *bp1 = NULL, *bp2 = NULL, *bstore = NULL;
    unsigned char *src = NULL, *dst = NULL;
    unsigned char tmp[256];
    int n, total, written, flushed, ok = 1, ret = 0;
    const int data_len = 32768;

    if (!TEST_ptr(meth)
        || !TEST_ptr(src = OPENSSL_malloc(data_len))
        || !TEST_ptr(dst = OPENSSL_malloc(data_len))
        || !TEST_int_gt(RAND_bytes(src, data_len), 0))
        goto err;

    /*
     * Mid-write resize: push compression BIO onto a small BIO pair so
     * compressed output remains buffered in the encoder, verify shrinking
     * below pending bytes fails without corrupting state, then grow and
     * finish the round-trip cleanly.
     */
    if (!TEST_ptr(bcomp = BIO_new(meth))
        || !TEST_true(BIO_new_bio_pair(&bp1, 16, &bp2, 16))
        || !TEST_ptr(bstore = BIO_new(BIO_s_mem())))
        goto err;
    BIO_push(bcomp, bp1);
    written = 0;
    n = BIO_write(bcomp, src, data_len);
    if (n > 0)
        written += n;
    /* Ensure pending compressed bytes exist in the write buffer */
    if (!TEST_long_eq(BIO_set_write_buffer_size(bcomp, 8), 0))
        ok = 0;
    if (!TEST_long_eq(BIO_set_write_buffer_size(bcomp, 65536), 1))
        goto err;
    flushed = 0;
    while (!flushed) {
        while ((n = BIO_read(bp2, tmp, sizeof(tmp))) > 0) {
            if (!TEST_int_eq(BIO_write(bstore, tmp, n), n))
                goto err;
        }
        if (written < data_len) {
            n = BIO_write(bcomp, src + written, data_len - written);
            if (n > 0)
                written += n;
            else if (!BIO_should_retry(bcomp))
                goto err;
        } else {
            n = BIO_flush(bcomp);
            if (n > 0)
                flushed = 1;
            else if (!BIO_should_retry(bcomp))
                goto err;
        }
    }
    while ((n = BIO_read(bp2, tmp, sizeof(tmp))) > 0) {
        if (!TEST_int_eq(BIO_write(bstore, tmp, n), n))
            goto err;
    }
    BIO_free(bcomp);
    bcomp = NULL;
    BIO_free(bp1);
    bp1 = NULL;
    BIO_free(bp2);
    bp2 = NULL;

    /* Decompress and check full round-trip parity */
    memset(dst, 0, data_len);
    if (!TEST_ptr(bexp = BIO_new(meth)))
        goto err;
    BIO_push(bexp, bstore);
    total = 0;
    while (total < data_len) {
        n = BIO_read(bexp, dst + total, data_len - total);
        if (!TEST_int_gt(n, 0))
            goto err;
        total += n;
    }
    if (!TEST_mem_eq(src, data_len, dst, total))
        goto err;

    ret = ok;
err:
    BIO_free(bexp);
    BIO_free(bcomp);
    BIO_free(bp1);
    BIO_free(bp2);
    BIO_free(bstore);
    OPENSSL_free(src);
    OPENSSL_free(dst);
    return ret;
}

static int do_bio_comp_flush_pair_test(const BIO_METHOD *meth)
{
    BIO *bcomp = NULL, *bexp = NULL;
    BIO *bp1 = NULL, *bp2 = NULL, *bstore = NULL;
    unsigned char *src = NULL, *dst = NULL;
    unsigned char tmp[4096];
    int len, total, written, flushed, ret = 0;
    const int data_len = 128 * 1024;

    if (!TEST_ptr(meth)
        || !TEST_ptr(src = OPENSSL_malloc(data_len))
        || !TEST_ptr(dst = OPENSSL_malloc(data_len))
        || !TEST_int_gt(RAND_bytes(src, data_len), 0))
        goto err;

    /*
     * Write 128 KiB of random data through a 4096-byte BIO pair, draining
     * and retrying until BIO_flush() returns 1, to verify that bytes emitted
     * by the final compressor flush are drained before BIO_flush() reports
     * completion.
     */
    if (!TEST_ptr(bcomp = BIO_new(meth))
        || !TEST_true(BIO_new_bio_pair(&bp1, 4096, &bp2, 4096))
        || !TEST_ptr(bstore = BIO_new(BIO_s_mem())))
        goto err;
    BIO_push(bcomp, bp1);

    written = 0;
    flushed = 0;
    while (!flushed) {
        while ((len = BIO_read(bp2, tmp, sizeof(tmp))) > 0) {
            if (!TEST_int_eq(BIO_write(bstore, tmp, len), len))
                goto err;
        }
        if (written < data_len) {
            len = BIO_write(bcomp, src + written, data_len - written);
            if (len > 0)
                written += len;
            else if (!BIO_should_retry(bcomp))
                goto err;
        } else {
            len = BIO_flush(bcomp);
            if (len > 0)
                flushed = 1;
            else if (!BIO_should_retry(bcomp))
                goto err;
        }
    }
    while ((len = BIO_read(bp2, tmp, sizeof(tmp))) > 0) {
        if (!TEST_int_eq(BIO_write(bstore, tmp, len), len))
            goto err;
    }

    memset(dst, 0, data_len);
    if (!TEST_ptr(bexp = BIO_new(meth)))
        goto err;
    BIO_push(bexp, bstore);
    total = 0;
    while (total < data_len) {
        len = BIO_read(bexp, dst + total, data_len - total);
        if (!TEST_int_gt(len, 0))
            goto err;
        total += len;
    }
    if (!TEST_mem_eq(src, data_len, dst, total))
        goto err;

    /* A repeated BIO_flush() must succeed and emit no further output */
    if (!TEST_int_eq(BIO_flush(bcomp), 1)
        || !TEST_int_le(BIO_read(bp2, tmp, sizeof(tmp)), 0))
        goto err;

    ret = 1;
err:
    BIO_free(bexp);
    BIO_free(bcomp);
    BIO_free(bp1);
    BIO_free(bp2);
    BIO_free(bstore);
    OPENSSL_free(src);
    OPENSSL_free(dst);
    return ret;
}

#ifndef OPENSSL_NO_ZSTD
static int test_zstd(int n)
{
    return do_bio_comp(BIO_f_zstd(), n);
}

static int test_zstd_resize_read(void)
{
    return do_bio_comp_resize_read_test(BIO_f_zstd(), 0);
}

static int test_zstd_resize_write(void)
{
    return do_bio_comp_resize_write_test(BIO_f_zstd());
}

static int test_zstd_flush_pair(void)
{
    return do_bio_comp_flush_pair_test(BIO_f_zstd());
}
#endif
#ifndef OPENSSL_NO_BROTLI
static int test_brotli(int n)
{
    return do_bio_comp(BIO_f_brotli(), n);
}

static int test_brotli_resize_read(void)
{
    /*
     * Prefix > 4 MiB of zeros (which compresses to ~35 bytes) so Brotli's
     * default 4 MiB ring buffer fills on the first 1-byte read and leaves
     * the incompressible tail unread in ctx->decode.buf.
     */
    return do_bio_comp_resize_read_test(BIO_f_brotli(), 4 * 1024 * 1024 + 65536);
}

static int test_brotli_resize_write(void)
{
    return do_bio_comp_resize_write_test(BIO_f_brotli());
}

static int test_brotli_flush_pair(void)
{
    return do_bio_comp_flush_pair_test(BIO_f_brotli());
}
#endif
#ifndef OPENSSL_NO_ZLIB
static int test_zlib(int n)
{
    return do_bio_comp(BIO_f_zlib(), n);
}

static int test_zlib_resize_read(void)
{
    return do_bio_comp_resize_read_test(BIO_f_zlib(), 0);
}

static int test_zlib_resize_write(void)
{
    return do_bio_comp_resize_write_test(BIO_f_zlib());
}

static int test_zlib_flush_pair(void)
{
    return do_bio_comp_flush_pair_test(BIO_f_zlib());
}
#endif

int setup_tests(void)
{
#ifndef OPENSSL_NO_ZLIB
    ADD_ALL_TESTS(test_zlib, NUM_SIZES * 4);
    ADD_TEST(test_zlib_resize_read);
    ADD_TEST(test_zlib_resize_write);
    ADD_TEST(test_zlib_flush_pair);
#endif
#ifndef OPENSSL_NO_BROTLI
    ADD_ALL_TESTS(test_brotli, NUM_SIZES * 4);
    ADD_TEST(test_brotli_resize_read);
    ADD_TEST(test_brotli_resize_write);
    ADD_TEST(test_brotli_flush_pair);
#endif
#ifndef OPENSSL_NO_ZSTD
    ADD_ALL_TESTS(test_zstd, NUM_SIZES * 4);
    ADD_TEST(test_zstd_resize_read);
    ADD_TEST(test_zstd_resize_write);
    ADD_TEST(test_zstd_flush_pair);
#endif
    return 1;
}
