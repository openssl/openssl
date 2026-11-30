/*
 * Copyright 2019-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include "err_local.h"

void ERR_HANDLE_new(ERR_HANDLE **hdl)
{
    ERR_STATE *es;

    if (hdl == NULL)
        return;
    es = (ERR_STATE *)*hdl;
    if (es == NULL) {
        es = *hdl = ossl_err_get_state_int(1);
        if (es == NULL)
            return;
    }

    /* Allocate a slot */
    err_get_slot(es);
    err_clear(es, es->top, 0);
}

void ERR_new(void)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;

    ERR_HANDLE_new(&hdl);
}

void ERR_HANDLE_set_debug(ERR_HANDLE **hdl, const char *file, int line, const char *func)
{
    ERR_STATE *es;

    if (hdl == NULL)
        return;
    es = (ERR_STATE *)*hdl;
    if (es == NULL) {
        es = *hdl = ossl_err_get_state_int(1);
        if (es == NULL)
            return;
    }

    err_set_debug(es, es->top, file, line, func);
}

void ERR_set_debug(const char *file, int line, const char *func)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;

    ERR_HANDLE_set_debug(&hdl, file, line, func);
}

void ERR_HANDLE_set_error(ERR_HANDLE **hdl, int lib, int reason, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    ERR_HANDLE_vset_error(hdl, lib, reason, fmt, args);
    va_end(args);
}

void ERR_set_error(int lib, int reason, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    ERR_vset_error(lib, reason, fmt, args);
    va_end(args);
}

void ERR_HANDLE_vset_error(ERR_HANDLE **hdl, int lib, int reason, const char *fmt, va_list args)
{
    ERR_STATE *es;
    char *buf = NULL;
    size_t buf_size = 0;
    unsigned long flags = 0;
    size_t i;
    va_list args_copy;

    if (hdl == NULL)
        return;
    es = (ERR_STATE *)*hdl;
    if (es == NULL) {
        es = *hdl = ossl_err_get_state_int(1);
        if (es == NULL)
            return;
    }

    i = es->top;

    if (fmt != NULL) {
        int printed_len = 0;
        char *rbuf = NULL;

        if ((es->err_data_flags[i] & ERR_TXT_MALLOCED) != 0) {
            buf = es->err_data[i];
            buf_size = es->err_data_size[i];
        }

        /*
         * To protect the string we just grabbed from tampering by other
         * functions we may call, or to protect them from freeing a pointer
         * that may no longer be valid at that point, we clear away the
         * data pointer and the flags.  We will set them again at the end
         * of this function.
         */
        es->err_data[i] = NULL;
        es->err_data_flags[i] = 0;

        /*
         * Try to use the space we have first, and expand if needed
         * we can tell if we need to because vsprintf returns the number
         * of bytes that would have been written if it didn't have to truncate
         * due to input buffer limitations
         */
        va_copy(args_copy, args);
        printed_len = vsnprintf(buf, buf_size, fmt, args_copy);
        va_end(args_copy);
        if (buf == NULL || printed_len < 0 || printed_len >= (int)buf_size) {
            /*
             * if vsnprintf returned a negative value above, its either
             * a format parsing issue, or an older libc/crt implementation
             * that doesn't follow the posix specification, returning -1 on
             * an insufficiently sized output buffer.
             * In either case, just allocate the maximal buffer we allow.
             * In the latter case this will satisfy the next call to vsnprintf
             * below. In the former case the vsnprintf below will also fail
             * and we will produce a string null terminated at index 0, which is
             * fine
             */
            if (printed_len > ERR_MAX_DATA_SIZE || printed_len < 0)
                printed_len = ERR_MAX_DATA_SIZE;
            if ((rbuf = OPENSSL_realloc(buf, printed_len + 1)) != NULL) {
                buf = rbuf;
                buf_size = printed_len + 1;
            }

            if (buf != NULL)
                printed_len = vsnprintf(buf, buf_size, fmt, args);
        }

        if (printed_len < 0 || (size_t)printed_len >= buf_size) {
            printed_len = 0;
            if (buf != NULL)
                buf[printed_len] = '\0';
        }
        if (buf != NULL)
            flags = ERR_TXT_MALLOCED | ERR_TXT_STRING;
    }

    err_clear_data(es, es->top, 0);
    err_set_error(es, es->top, lib, reason);
    if (fmt != NULL)
        err_set_data(es, es->top, buf, buf_size, flags);
}

void ERR_vset_error(int lib, int reason, const char *fmt, va_list args)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;

    ERR_HANDLE_vset_error(&hdl, lib, reason, fmt, args);
}
