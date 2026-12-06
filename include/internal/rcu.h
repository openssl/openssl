/*
 * Copyright 2023-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OPENSSL_RCU_H
#define OPENSSL_RCU_H
#pragma once

#include "crypto/context.h"

typedef void (*rcu_cb_fn)(void *data);

typedef struct rcu_lock_st CRYPTO_RCU_LOCK;

typedef struct rcu_cb_item CRYPTO_RCU_CB_ITEM;

CRYPTO_RCU_LOCK *ossl_rcu_lock_new(int num_writers, OSSL_LIB_CTX *ctx);
void ossl_rcu_lock_free(CRYPTO_RCU_LOCK *lock);
int ossl_rcu_read_lock(CRYPTO_RCU_LOCK *lock);
void ossl_rcu_write_lock(CRYPTO_RCU_LOCK *lock);
void ossl_rcu_write_unlock(CRYPTO_RCU_LOCK *lock);
void ossl_rcu_read_unlock(CRYPTO_RCU_LOCK *lock);
void ossl_synchronize_rcu(CRYPTO_RCU_LOCK *lock);
CRYPTO_RCU_CB_ITEM *ossl_rcu_cb_item_new(void);
void ossl_rcu_cb_item_free(CRYPTO_RCU_CB_ITEM *item);
void ossl_rcu_call(CRYPTO_RCU_LOCK *lock, CRYPTO_RCU_CB_ITEM *item,
    rcu_cb_fn cb, void *data);

/**
 * @brief Load a pointer that ossl_rcu_assign_uptr() stored.
 *
 * What ossl_rcu_deref() calls, which casts its argument and is the form to
 * use. The caller sees what was written, before the store, to the object
 * that the pointer leads to: this is ossl_rcu_load() with
 * OSSL_RCU_CONSUME.
 *
 * @param p the address of the pointer
 * @returns the pointer
 */
void *ossl_rcu_uptr_deref(void **p);

/**
 * @brief Store a pointer for ossl_rcu_uptr_deref() and ossl_rcu_load() to
 * load.
 *
 * What ossl_rcu_assign_ptr() calls, which casts its arguments and is the
 * form to use. The store is a release, or stronger: a reader that loads the
 * pointer sees what was written before the store.
 *
 * @param p the address of the pointer to store to
 * @param v the address of the pointer to store, not the pointer itself
 */
void ossl_rcu_assign_uptr(void **p, void **v);

#define ossl_rcu_deref(p) ossl_rcu_uptr_deref((void **)p)
#define ossl_rcu_assign_ptr(p, v) ossl_rcu_assign_uptr((void **)p, (void **)v)

/**
 * @def OSSL_RCU_CONSUME
 * @brief The memory order of ossl_rcu_load() that orders what depends on
 * the loaded pointer and nothing else, as ossl_rcu_deref() does.
 */
#define OSSL_RCU_CONSUME 1

/**
 * @def OSSL_RCU_ACQUIRE
 * @brief The memory order of ossl_rcu_load() that orders everything the
 * storing thread wrote before the store.
 */
#define OSSL_RCU_ACQUIRE 2

/**
 * @brief Load a pointer that ossl_rcu_assign_ptr() stored, with a memory
 * order of the caller's choice.
 *
 * The orders are those of the compiler's atomic builtins and mean the same:
 *
 * - OSSL_RCU_CONSUME orders what depends on the loaded pointer and
 *   nothing else: the caller sees what was written before the store to the
 *   object that the pointer leads to. This is ossl_rcu_deref(). The load
 *   may order more than that, and with threads it does: the compilers take
 *   a consume for an acquire, and Windows has no load of this kind.
 * - OSSL_RCU_ACQUIRE orders everything: the caller sees all that the
 *   thread which stored the pointer wrote before the store, wherever it
 *   wrote it.
 *
 * ossl_rcu_load_fast() of internal/rcu/ptr.h is the form that libssl can
 * use as well: inline where the compiler has atomic builtins that are always
 * lock-free for a pointer and on Windows, and this function otherwise.
 *
 * @param p the address of the pointer
 * @param order OSSL_RCU_CONSUME or OSSL_RCU_ACQUIRE; anything else
 *        is taken for the latter
 * @returns the pointer
 */
void *ossl_rcu_load(void **p, int order);

#endif
