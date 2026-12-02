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
void *ossl_rcu_uptr_deref(void **p);
void ossl_rcu_assign_uptr(void **p, void **v);
#define ossl_rcu_deref(p) ossl_rcu_uptr_deref((void **)p)
#define ossl_rcu_assign_ptr(p, v) ossl_rcu_assign_uptr((void **)p, (void **)v)

/* The memory orders of ossl_rcu_load() */
#define OSSL_RCU_CONSUME 1
#define OSSL_RCU_ACQUIRE 2

/**
 * @brief Load a pointer that ossl_rcu_assign_ptr() stored, with a memory
 * order of the caller's choice.
 *
 * The orders are those of the compiler's atomic builtins and mean the same:
 *
 * - OSSL_RCU_CONSUME orders what depends on the loaded pointer and
 *   nothing else: the caller sees what was written before the store to the
 *   object that the pointer leads to. This is ossl_rcu_deref(). It can be a
 *   plain load, which leaves the ordering to the processor.
 * - OSSL_RCU_ACQUIRE orders everything: the caller sees all that the
 *   thread which stored the pointer wrote before the store, wherever it
 *   wrote it.
 *
 * Which order a reader needs follows from what it relies on. It does not
 * follow from the kind of list or table that it reads, nor from whether
 * objects are ever removed from it.
 *
 * OSSL_RCU_CONSUME is enough for a reader that relies on nothing but
 * what it reads through the pointers it loaded. That it finds an object, or
 * does not find one, tells it nothing else. An object may be removed,
 * changed after the readers of old have gone, and published again at the
 * same address: the reader then reads it through the pointer that this load
 * gave it. An address that it kept from before is no substitute, not even
 * when the two compare equal, because nothing orders what is read through
 * that one.
 *
 * OSSL_RCU_ACQUIRE is needed by a reader for which finding an object,
 * or no longer finding it, has to mean that something else the writer did
 * beforehand is in place: a counter, a flag, another table that the object
 * was added to before it was added to this one, or before it was removed
 * from this one.
 *
 * ossl_rcu_load_fast() of internal/rcu/fast.h is the form that libssl can
 * use as well: inline where the compiler has atomic builtins, and this
 * function otherwise.
 *
 * @param p the address of the pointer
 * @param order OSSL_RCU_CONSUME or OSSL_RCU_ACQUIRE; anything else
 *        is taken for the latter
 * @returns the pointer
 */
void *ossl_rcu_load(void **p, int order);

#endif
