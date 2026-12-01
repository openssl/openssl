/*
 * Copyright 2023-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/err.h>
#include "err_local.h"

/*
 * Save and restore error state.
 * We are using CRYPTO_zalloc(.., NULL, 0) instead of OPENSSL_malloc() in
 * these functions to prevent mem alloc error loop.
 */

ERR_STATE *OSSL_ERR_STATE_new(void)
{
    return CRYPTO_zalloc(sizeof(ERR_STATE), NULL, 0);
}

void OSSL_ERR_STATE_save(ERR_STATE *es)
{
    int i;
    ERR_STATE *thread_es;

    if (es == NULL)
        return;

    for (i = 0; i < ERR_NUM_ERRORS; i++)
        err_clear(es, i, 1);

    thread_es = ossl_err_get_state_int(1);
    if (thread_es == NULL)
        return;

    memcpy(es, thread_es, sizeof(*es));
    /* Taking over the pointers, just clear the thread state. */
    memset(thread_es, 0, sizeof(*thread_es));
}

void OSSL_ERR_STATE_save_to_mark(ERR_STATE *es)
{
    int i, j, count;
    int top;
    ERR_STATE *thread_es;

    if (es == NULL)
        return;

    thread_es = ossl_err_get_state_int(1);
    if (thread_es == NULL) {
        for (i = 0; i < ERR_NUM_ERRORS; ++i)
            err_clear(es, i, 1);

        es->top = es->bottom = 0;
        return;
    }

    /* Determine number of errors we are going to move. */
    for (count = 0, top = thread_es->top;
        thread_es->bottom != top
        && thread_es->entries[top].err_marks == 0;
        ++count)
        top = top > 0 ? top - 1 : ERR_NUM_ERRORS - 1;

    /* Move the errors, preserving order. */
    for (i = 0, j = top; i < count; ++i) {
        j = (j + 1) % ERR_NUM_ERRORS;

        err_clear(es, i, 1);

        /* Move the error entry to the given ERR_STATE. */
        es->entries[i].err_flags = thread_es->entries[j].err_flags;
        es->entries[i].err_marks = 0;
        es->entries[i].err_buffer = thread_es->entries[j].err_buffer;
        es->entries[i].err_data = thread_es->entries[j].err_data;
        es->entries[i].err_data_size = thread_es->entries[j].err_data_size;
        es->entries[i].err_data_flags = thread_es->entries[j].err_data_flags;
        es->entries[i].err_file = thread_es->entries[j].err_file;
        es->entries[i].err_line = thread_es->entries[j].err_line;
        es->entries[i].err_func = thread_es->entries[j].err_func;

        thread_es->entries[j].err_flags = 0;
        thread_es->entries[j].err_buffer = 0;
        thread_es->entries[j].err_data = NULL;
        thread_es->entries[j].err_data_size = 0;
        thread_es->entries[j].err_data_flags = 0;
        thread_es->entries[j].err_file = NULL;
        thread_es->entries[j].err_line = 0;
        thread_es->entries[j].err_func = NULL;
    }

    if (i > 0) {
        thread_es->top = top;
        /* If we moved anything, es's stack always starts at [0]. */
        es->top = i - 1;
        es->bottom = ERR_NUM_ERRORS - 1;
    } else {
        /* Didn't move anything - empty stack */
        es->top = es->bottom = 0;
    }

    /* Erase extra space as a precaution. */
    for (; i < ERR_NUM_ERRORS; ++i)
        err_clear(es, i, 1);
}

void OSSL_ERR_STATE_restore(const ERR_STATE *es)
{
    int i;
    ERR_STATE *thread_es;

    if (es == NULL || es->bottom == es->top)
        return;

    thread_es = ossl_err_get_state_int(0);
    if (thread_es == NULL)
        return;

    for (i = es->bottom; i != es->top;) {
        int top;

        i = (i + 1) % ERR_NUM_ERRORS;
        if ((es->entries[i].err_flags & ERR_FLAG_CLEAR) != 0)
            continue;

        err_get_slot(thread_es);
        top = thread_es->top;
        err_clear(thread_es, top, 0);

        thread_es->entries[top].err_flags = es->entries[i].err_flags;
        thread_es->entries[top].err_buffer = es->entries[i].err_buffer;

        err_set_debug(thread_es, top, es->entries[i].err_file, es->entries[i].err_line,
            es->entries[i].err_func);

        if (es->entries[i].err_data != NULL && es->entries[i].err_data_size != 0) {
            void *data;
            size_t data_sz = es->entries[i].err_data_size;

            data = CRYPTO_malloc(data_sz, NULL, 0);
            if (data != NULL) {
                memcpy(data, es->entries[i].err_data, data_sz);
                err_set_data(thread_es, top, data, data_sz,
                    es->entries[i].err_data_flags | ERR_TXT_MALLOCED);
            }
        } else {
            err_clear_data(thread_es, top, 0);
        }
    }
}
