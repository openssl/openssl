/*
 * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_LIBCRYPTO_ERR_ERR_LOCAL_H)
#define OSSL_LIBCRYPTO_ERR_ERR_LOCAL_H

#include <string.h>
#include <openssl/err.h>
#include <openssl/e_os2.h>
#include "internal/err.h"

#define ERR_FLAG_MARK 0x01
#define ERR_FLAG_CLEAR 0x02

struct err_entry_st {
    int err_flags;
    int err_marks;
    int err_data_flags;
    int err_line;
    unsigned long err_buffer;
    char *err_data;
    size_t err_data_size;
    char *err_file;
    char *err_func;
};

struct err_state_st {
    int top, bottom;
    struct err_entry_st entries[ERR_NUM_ERRORS];
};

static ossl_inline void err_get_slot(ERR_STATE *es)
{
    es->top = (es->top + 1) % ERR_NUM_ERRORS;
    if (es->top == es->bottom)
        es->bottom = (es->bottom + 1) % ERR_NUM_ERRORS;
}

static ossl_inline void err_clear_data(ERR_STATE *es, size_t i, int deall)
{
    if (es->entries[i].err_data_flags & ERR_TXT_MALLOCED) {
        if (deall) {
            OPENSSL_free(es->entries[i].err_data);
            es->entries[i].err_data = NULL;
            es->entries[i].err_data_size = 0;
            es->entries[i].err_data_flags = 0;
        } else if (es->entries[i].err_data != NULL) {
            es->entries[i].err_data[0] = '\0';
            es->entries[i].err_data_flags = ERR_TXT_MALLOCED;
        }
    } else {
        es->entries[i].err_data = NULL;
        es->entries[i].err_data_size = 0;
        es->entries[i].err_data_flags = 0;
    }
}

static ossl_inline void err_set_error(ERR_STATE *es, size_t i,
    int lib, int reason)
{
    es->entries[i].err_buffer = lib == ERR_LIB_SYS
        ? (unsigned int)(ERR_SYSTEM_FLAG | reason)
        : ERR_PACK(lib, 0, reason);
}

static ossl_inline void err_set_debug(ERR_STATE *es, size_t i,
    const char *file, int line,
    const char *fn)
{
    size_t filelen = file == NULL || file[0] == '\0' ? 0 : strlen(file) + 1;
    size_t funclen = fn == NULL || fn[0] == '\0' ? 0 : strlen(fn) + 1;
    size_t totallen = filelen + funclen;
    char *err_storage;

    es->entries[i].err_line = line;
    err_storage = (es->entries[i].err_file != NULL) ? es->entries[i].err_file : es->entries[i].err_func;

    /*
     * We dup the file and fn strings because they may be provider owned. If the
     * provider gets unloaded, they may not be valid anymore.
     */
    OPENSSL_free(err_storage);
    es->entries[i].err_file = es->entries[i].err_func = NULL;

    if (totallen == 0) {
        return;
    }
    /*
     * err_file and err_func always get allocated in
     * pairs, allocate them as one block here
     */
    err_storage = CRYPTO_malloc(totallen, NULL, 0);
    if (err_storage == NULL)
        return;

    if (filelen != 0) {
        es->entries[i].err_file = err_storage;
        strcpy(es->entries[i].err_file, file);
    }

    if (funclen != 0) {
        es->entries[i].err_func = &err_storage[filelen];
        strcpy(es->entries[i].err_func, fn);
    }
}

static ossl_inline void err_set_data(ERR_STATE *es, size_t i,
    void *data, size_t datasz, int flags)
{
    if ((es->entries[i].err_data_flags & ERR_TXT_MALLOCED) != 0)
        OPENSSL_free(es->entries[i].err_data);
    es->entries[i].err_data = data;
    es->entries[i].err_data_size = datasz;
    es->entries[i].err_data_flags = flags;
}

static ossl_inline void err_clear(ERR_STATE *es, size_t i, int deall)
{
    char *err_storage = (es->entries[i].err_file != NULL) ? es->entries[i].err_file : es->entries[i].err_func;

    err_clear_data(es, i, (deall));
    es->entries[i].err_marks = 0;
    es->entries[i].err_flags = 0;
    es->entries[i].err_buffer = 0;
    es->entries[i].err_line = -1;
    OPENSSL_free(err_storage);
    es->entries[i].err_file = NULL;
    es->entries[i].err_func = NULL;
}

ERR_STATE *ossl_err_get_state_int(int save_sys_error);
void ossl_err_string_int(unsigned long e, const char *func,
    char *buf, size_t len);

#endif /* !defined(OSSL_LIBCRYPTO_ERR_ERR_LOCAL_H) */
