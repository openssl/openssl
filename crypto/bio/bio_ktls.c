/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Kernel TLS helpers for application-defined BIOs.  They let a BIO that
 * owns a TCP socket implement BIO_CTRL_SET_KTLS and the control-message
 * controls the same way the socket BIO does, without depending on the
 * platform's kernel TLS structures.
 */

#include <errno.h>
#include "bio_local.h"
#include "internal/ktls.h"

/*
 * Invalid arguments and missing KTLS support raise an error.  A failing
 * system call does not: it only sets errno, as in the socket BIO.  The record
 * layer treats a failure to enable KTLS as non-fatal and falls back to
 * user-space records, and EAGAIN is an ordinary retry, so an error left on
 * the queue there would be misleading.
 */

int BIO_ktls_start(int fd, void *crypto_info, int is_tx)
{
#ifndef OPENSSL_NO_KTLS
    if (fd < 0 || crypto_info == NULL) {
        ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
#ifdef OPENSSL_NO_KTLS_RX
    if (!is_tx) {
        ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
        return 0;
    }
#endif
    return ktls_start(fd, (ktls_crypto_info_t *)crypto_info, is_tx);
#else
    ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
    return 0;
#endif
}

int BIO_ktls_send_ctrl_message(int fd, unsigned char record_type,
    const void *data, size_t length, int flags)
{
#ifndef OPENSSL_NO_KTLS
    if (fd < 0 || (data == NULL && length > 0)) {
        ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_INVALID_ARGUMENT);
        return -1;
    }
    return ktls_send_ctrl_message(fd, record_type, data, length, flags);
#else
    ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
    errno = ENOSYS;
    return -1;
#endif
}

int BIO_ktls_read_record(int fd, void *data, size_t length)
{
#if !defined(OPENSSL_NO_KTLS) && !defined(OPENSSL_NO_KTLS_RX)
    if (fd < 0 || data == NULL) {
        ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_INVALID_ARGUMENT);
        return -1;
    }
    return ktls_read_record(fd, data, length);
#else
    ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
    errno = ENOSYS;
    return -1;
#endif
}
