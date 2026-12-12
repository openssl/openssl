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
 * Lock-free readers for an OSSL_HTABLE.
 *
 * DEFINE_HTABLE_RCU_OF(name, type), placed after the DEFINE_HTABLE_OF or
 * DEFINE_HTABLE_KEYED_OF (internal/hashtable.h) of the same name, adds
 *
 *     void ossl_htable_<name>_add_rcu(table *ht, type *el, uint64_t hash);
 *     OSSL_HTABLE_FOREACH_RCU(p, name, ht, hash)
 *     OSSL_HTABLE_FIND_RCU(p, name, ht, hash, cond)
 *     OSSL_HTABLE_FOREACH_RCU_FAST(p, name, ht, hash)
 *     OSSL_HTABLE_FIND_RCU_FAST(p, name, ht, hash, cond)
 *
 * _add_rcu() publishes an element: it links the fully initialised element
 * and then stores the bucket head with release semantics, so a reader that
 * sees the element sees everything written to it beforehand. Readers take
 * no lock and need no ossl_rcu_read_lock(). The bucket is an OSSL_QUEUE, and
 * the publishing and the loads are those of internal/rcu/queue.h.
 *
 * The reader macros come in the two kinds of that header, and a reader uses
 * the kind that fits what it relies on:
 *
 * - OSSL_HTABLE_FOREACH_RCU and OSSL_HTABLE_FIND_RCU guarantee ordering.
 *   They load the bucket head and each link with OSSL_RCU_ACQUIRE
 *   (internal/rcu.h), on every platform: a reader sees everything that the
 *   writer wrote before it added an element, wherever it wrote it. Finding
 *   an element can then mean more than the element: that a count includes
 *   it, or that it is in another table too, because the writer added it
 *   there first.
 * - The _FAST ones do not guarantee ordering. They load with OSSL_RCU_CONSUME,
 *   as ossl_rcu_deref().
 *
 * The rules that make this safe:
 *
 * - Writers serialise among themselves (the caller's lock). Readers never
 *   block and never retry.
 * - Elements are only ever added. While a reader may be running, an element
 *   must not be removed, moved (_del, _ruc) or freed, and the fields the
 *   readers' |cond| looks at must not change after _add_rcu(). There is
 *   therefore no grace period to wait for; the elements are freed when the
 *   table's owner is, once no reader can exist. A table that elements are
 *   taken out of while it is being read needs DEFINE_HTABLE_RCU_DEL_OF as
 *   well; see below.
 * - The table is of the fixed-size kind. A growable table re-links its
 *   elements when it grows, which would lead a concurrent reader into the
 *   wrong chain, so DEFINE_HTABLE_RCU_OF does not compile for a table
 *   defined with DEFINE_HTABLE_DYN_OF.
 * - The entry gauge (ossl_htable_num()) and every non-_rcu operation belong
 *   to the writer side and need the writers' lock.
 *
 *     typedef struct foo_st { uint64_t key; OSSL_QUEUE_MEMBER(idx); } FOO;
 *     DEFINE_QUEUE_OF(idx, FOO);
 *     DEFINE_HTABLE_OF(idx, FOO, 10);
 *     DEFINE_HTABLE_RCU_OF(idx, FOO);
 *
 *     writer, under its lock:
 *         ossl_queue_idx_init_elem(foo);       unless foo was zeroed
 *         foo->key = key;
 *         ossl_htable_idx_add_rcu(&table, foo, ossl_hash_mix64(key));
 *     reader, no lock:
 *         OSSL_HTABLE_FIND_RCU(p, idx, &table, ossl_hash_mix64(key),
 *             p->key == key);
 *
 * Removal. DEFINE_HTABLE_RCU_DEL_OF(name, type), placed after the
 * DEFINE_HTABLE_RCU_OF of the same name, adds
 *
 *     void ossl_htable_<name>_del_rcu(table *ht, type *el);
 *
 * which takes an element out of the table while readers may be running. New
 * readers no longer find the element, but the ones that already stand on it
 * still use it, and walk on from it to the rest of its chain.
 *
 * Removal does not decide which kind of reader macro to use; what the
 * readers rely on does, as in a table that is only added to:
 *
 * - The _FAST kind serves the readers that look an element up and use it,
 *   and for which not finding one means no more than that. This holds as
 *   well when an element is taken out, changed after the grace period and
 *   added again, or freed and its memory used for another element: a reader
 *   reads the element through the pointer that the table gave it, inside
 *   the read side, and so reads it whole.
 * - The kind that guarantees ordering serves the readers for which finding
 *   an element, or no longer finding it, has to mean that something else
 *   the writer did beforehand is in place. An element that moves to another
 *   table is added there first and taken out here second, so that a reader
 *   which misses it here finds it there; that reader reads both tables with
 *   this kind.
 *
 * A table that is defined with it gives up what an insert-only table saves:
 *
 * - A reader uses the reader macros, and the element they gave it, between
 *   ossl_rcu_read_lock() and ossl_rcu_read_unlock() of a CRYPTO_RCU_LOCK
 *   that the table's owner provides. ossl_rcu_read_lock() can fail.
 * - A removed element is neither freed, nor changed in the fields the
 *   readers look at, nor added to the table again before a grace period has
 *   passed: after an ossl_synchronize_rcu() that began after the removal, or
 *   in a callback given to ossl_rcu_call(). To move an element or to change
 *   its key is to remove it, wait, and add it again, or to replace it with
 *   a new element.
 * - _del() and _ruc() stay out of bounds while a reader may be running.
 *
 *     DEFINE_HTABLE_RCU_OF(idx, FOO);
 *     DEFINE_HTABLE_RCU_DEL_OF(idx, FOO);
 *
 *     reader:
 *         if (!ossl_rcu_read_lock(lock))
 *             return 0;
 *         OSSL_HTABLE_FIND_RCU(p, idx, &table, ossl_hash_mix64(key),
 *             p->key == key);
 *         use p
 *         ossl_rcu_read_unlock(lock);
 *     writer, with the write side of |lock| as the writers' lock:
 *         item = ossl_rcu_cb_item_new();       can fail: before the removal
 *         ossl_rcu_write_lock(lock);
 *         ossl_htable_idx_del_rcu(&table, foo);
 *         ossl_rcu_call(lock, item, free_foo, foo);
 *         ossl_rcu_write_unlock(lock);
 *         ossl_synchronize_rcu(lock);          calls free_foo(foo)
 */

/**
 * @def DEFINE_HTABLE_RCU_OF(name, type)
 * @brief Define ossl_htable_<name>_add_rcu() and the lock-free readers of
 * the table OSSL_HTABLE(name).
 *
 * Placed after the DEFINE_HTABLE_OF or DEFINE_HTABLE_KEYED_OF of the same
 * name. It does not compile for a growable table. It defines
 *
 *     void ossl_htable_<name>_add_rcu(table *ht, type *el, uint64_t hash);
 *
 * which publishes |el| in the bucket of |ht| for |hash|, on the writer
 * side, and the functions that the reader macros are made of:
 *
 *     type *ossl_htable_<name>_head_rcu(const table *ht, uint64_t hash);
 *     type *ossl_htable_<name>_next_rcu(const type *el);
 *     type *ossl_htable_<name>_head_rcu_fast(const table *ht, uint64_t hash);
 *     type *ossl_htable_<name>_next_rcu_fast(const type *el);
 *
 * These return the first element of the bucket for |hash| and the element
 * after |el| in its bucket, or NULL where there is none. The first two
 * guarantee ordering and the _fast ones do not.
 *
 * @param name the name that DEFINE_QUEUE_OF and the table's definition
 *        were given
 * @param type the type of the elements
 */
#define DEFINE_HTABLE_RCU_OF(name, type)                                      \
    /* Only a fixed-size table defines this type; see above. */               \
    typedef ossl_htable_##name##_fixed_size ossl_htable_##name##_rcu_check;   \
    static ossl_unused ossl_inline void                                       \
    ossl_htable_##name##_add_rcu(OSSL_HTABLE(name) *ht, type *el,             \
        uint64_t hash)                                                        \
    {                                                                         \
        ossl_queue_add_head_rcu(ossl_htable_##name##_bucket(ht, hash),        \
            &el->ossl_queue_##name);                                          \
        ht->num++;                                                            \
    }                                                                         \
    static ossl_unused ossl_inline type *                                     \
    ossl_htable_##name##_head_rcu(const OSSL_HTABLE(name) *ht,                \
        uint64_t hash)                                                        \
    {                                                                         \
        return ossl_queue_##name##_entry(                                     \
            ossl_queue_head_rcu(ossl_htable_##name##_bucket(ht, hash)));      \
    }                                                                         \
    static ossl_unused ossl_inline type *                                     \
    ossl_htable_##name##_next_rcu(const type *el)                             \
    {                                                                         \
        return ossl_queue_##name##_entry(                                     \
            ossl_qnode_next_rcu(&el->ossl_queue_##name));                     \
    }                                                                         \
    static ossl_unused ossl_inline type *                                     \
    ossl_htable_##name##_head_rcu_fast(const OSSL_HTABLE(name) *ht,           \
        uint64_t hash)                                                        \
    {                                                                         \
        return ossl_queue_##name##_entry(                                     \
            ossl_queue_head_rcu_fast(ossl_htable_##name##_bucket(ht, hash))); \
    }                                                                         \
    static ossl_unused ossl_inline type *                                     \
    ossl_htable_##name##_next_rcu_fast(const type *el)                        \
    {                                                                         \
        return ossl_queue_##name##_entry(                                     \
            ossl_qnode_next_rcu_fast(&el->ossl_queue_##name));                \
    }                                                                         \
    struct ossl_htable_rcu_dummy_st_##name

/**
 * @def DEFINE_HTABLE_RCU_DEL_OF(name, type)
 * @brief Define ossl_htable_<name>_del_rcu(), which takes an element out of
 * the table OSSL_HTABLE(name) while readers may be running.
 *
 * Placed after the DEFINE_HTABLE_RCU_OF of the same name. It defines
 *
 *     void ossl_htable_<name>_del_rcu(table *ht, type *el);
 *
 * which takes |el| out of |ht|, on the writer side. |el| keeps its link to
 * the rest of its chain for the readers that stand on it; see "Removal"
 * above for what may be done with it and when.
 *
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param type the type of the elements
 */
#define DEFINE_HTABLE_RCU_DEL_OF(name, type)                      \
    /* Only DEFINE_HTABLE_RCU_OF defines this type. */            \
    typedef ossl_htable_##name##_rcu_check                        \
        ossl_htable_##name##_rcu_del_check;                       \
    static ossl_unused ossl_inline void                           \
    ossl_htable_##name##_del_rcu(OSSL_HTABLE(name) *ht, type *el) \
    {                                                             \
        ossl_qnode_del_rcu(&el->ossl_queue_##name);               \
        ht->num--;                                                \
    }                                                             \
    struct ossl_htable_rcu_del_dummy_st_##name

/**
 * @def OSSL_HTABLE_FOREACH_RCU(p, name, ht, hash)
 * @brief Walk the elements of the bucket for a hash, as a reader.
 * Guarantees ordering.
 * @param p a pointer to the element type that is set to each element in
 *        turn, and is NULL after a walk that reached the end
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param ht the table
 * @param hash the hash that selects the bucket
 */
#define OSSL_HTABLE_FOREACH_RCU(p, name, ht, hash)                       \
    for ((p) = ossl_htable_##name##_head_rcu((ht), (hash)); (p) != NULL; \
        (p) = ossl_htable_##name##_next_rcu(p))

/**
 * @def OSSL_HTABLE_FIND_RCU(p, name, ht, hash, cond)
 * @brief Find an element as a reader, as OSSL_HTABLE_FIND does. Guarantees
 * ordering.
 * @param p a pointer to the element type; left on the first element of the
 *        bucket for |hash| for which |cond| holds, or NULL
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param ht the table
 * @param hash the hash of the key, evaluated once
 * @param cond an expression over |p| that holds for the element sought
 */
#define OSSL_HTABLE_FIND_RCU(p, name, ht, hash, cond)                 \
    do {                                                              \
        const uint64_t ossl_htable_find_hash_ = (hash);               \
                                                                      \
        OSSL_HTABLE_FOREACH_RCU (p, name, ht, ossl_htable_find_hash_) \
            if (cond)                                                 \
                break;                                                \
    } while (0)

/**
 * @def OSSL_HTABLE_FOREACH_RCU_FAST(p, name, ht, hash)
 * @brief Walk the elements of the bucket for a hash, as a reader. Does not
 * guarantee ordering.
 * @param p a pointer to the element type that is set to each element in
 *        turn, and is NULL after a walk that reached the end
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param ht the table
 * @param hash the hash that selects the bucket
 */
#define OSSL_HTABLE_FOREACH_RCU_FAST(p, name, ht, hash)          \
    for ((p) = ossl_htable_##name##_head_rcu_fast((ht), (hash)); \
        (p) != NULL;                                             \
        (p) = ossl_htable_##name##_next_rcu_fast(p))

/**
 * @def OSSL_HTABLE_FIND_RCU_FAST(p, name, ht, hash, cond)
 * @brief Find an element as a reader, as OSSL_HTABLE_FIND does. Does not
 * guarantee ordering.
 * @param p a pointer to the element type; left on the first element of the
 *        bucket for |hash| for which |cond| holds, or NULL
 * @param name the name that DEFINE_HTABLE_RCU_OF was given
 * @param ht the table
 * @param hash the hash of the key, evaluated once
 * @param cond an expression over |p| that holds for the element sought
 */
#define OSSL_HTABLE_FIND_RCU_FAST(p, name, ht, hash, cond)                 \
    do {                                                                   \
        const uint64_t ossl_htable_find_hash_ = (hash);                    \
                                                                           \
        OSSL_HTABLE_FOREACH_RCU_FAST (p, name, ht, ossl_htable_find_hash_) \
            if (cond)                                                      \
                break;                                                     \
    } while (0)

#endif /* !defined(OSSL_INTERNAL_RCU_HASHTABLE_H) */
