/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_INTERNAL_RCU_HASHTABLE_H)
#define OSSL_INTERNAL_RCU_HASHTABLE_H

#include <assert.h>
#include <stdint.h>
#include "internal/hashtable.h"
#include "internal/rcu/queue.h"

/*
 * Lock-free readers for an OSSL_HTABLE (internal/hashtable.h). The API, the
 * rules for the writers and for removal, and examples are in
 * doc/internal/man7/ossl_htable.pod.
 */

/**
 * @def DEFINE_HTABLE_RCU_OF(name, type)
 * @brief Define ossl_htable_<name>_add_rcu() and the lock-free readers of
 * the table OSSL_HTABLE(name): ossl_htable_<name>_head_rcu() and
 * ossl_htable_<name>_next_rcu().
 * @param name the name that DEFINE_QUEUE_OF and the table's definition
 *        were given
 * @param type the type of the elements
 */
#define DEFINE_HTABLE_RCU_OF(name, type)                                        \
    /* Only a fixed-size table defines this type. */                            \
    typedef ossl_htable_##name##_fixed_size ossl_htable_##name##_rcu_check;     \
    static ossl_unused ossl_inline void                                         \
    ossl_htable_##name##_add_rcu(OSSL_HTABLE(name) *t, type *el, uint64_t hash) \
    {                                                                           \
        OSSL_QUEUE *q = ossl_htable_##name##_bucket(t, hash);                   \
        ossl_queue_add_head_rcu(q, &el->ossl_queue_##name);                     \
        t->num++;                                                               \
    }                                                                           \
    static ossl_unused ossl_inline type *                                       \
    ossl_htable_##name##_head_rcu(const OSSL_HTABLE(name) *t, uint64_t hash)    \
    {                                                                           \
        const OSSL_QUEUE *q = ossl_htable_##name##_bucket(t, hash);             \
        return ossl_queue_##name##_entry(ossl_queue_head_rcu(q));               \
    }                                                                           \
    static ossl_unused ossl_inline type *                                       \
    ossl_htable_##name##_next_rcu(const type *el)                               \
    {                                                                           \
        OSSL_QNODE *n = ossl_qnode_next_rcu(&el->ossl_queue_##name);            \
        return ossl_queue_##name##_entry(n);                                    \
    }                                                                           \
    struct ossl_htable_rcu_dummy_st_##name

/**
 * @def DEFINE_HTABLE_RCU_DEL_OF(name, type)
 * @brief Define ossl_htable_<name>_del_rcu(), which takes an element out of
 * the table OSSL_HTABLE(name) while readers may be running.
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param type the type of the elements
 */
#define DEFINE_HTABLE_RCU_DEL_OF(name, type)                                   \
    /* Only DEFINE_HTABLE_RCU_OF defines this type. */                         \
    typedef ossl_htable_##name##_rcu_check ossl_htable_##name##_rcu_del_check; \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_del_rcu(OSSL_HTABLE(name) *t, type *el)               \
    {                                                                          \
        ossl_qnode_del_rcu(&el->ossl_queue_##name);                            \
        t->num--;                                                              \
    }                                                                          \
    struct ossl_htable_rcu_del_dummy_st_##name

/**
 * @def OSSL_HTABLE_FOREACH_RCU(p, name, t, hash)
 * @brief Walk the elements of the bucket for a hash, as a reader.
 * @param p a pointer to the element type that is set to each element in
 *        turn, and is NULL after a walk that reached the end
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param t the table
 * @param hash the hash that selects the bucket
 */
#define OSSL_HTABLE_FOREACH_RCU(p, name, t, hash)                       \
    for ((p) = ossl_htable_##name##_head_rcu((t), (hash)); (p) != NULL; \
        (p) = ossl_htable_##name##_next_rcu(p))

/**
 * @def OSSL_HTABLE_FIND_RCU(p, name, t, hash, cond)
 * @brief Find an element as a reader, as OSSL_HTABLE_FIND does.
 * @param p a pointer to the element type; left on the first element of the
 *        bucket for |hash| for which |cond| holds, or NULL
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param t the table
 * @param hash the hash of the key, evaluated once
 * @param cond an expression over |p| that holds for the element sought
 */
#define OSSL_HTABLE_FIND_RCU(p, name, t, hash, cond)                 \
    do {                                                             \
        const uint64_t ossl_htable_find_hash_ = (hash);              \
                                                                     \
        OSSL_HTABLE_FOREACH_RCU (p, name, t, ossl_htable_find_hash_) \
            if (cond)                                                \
                break;                                               \
    } while (0)

#endif /* !defined(OSSL_INTERNAL_RCU_HASHTABLE_H) */
