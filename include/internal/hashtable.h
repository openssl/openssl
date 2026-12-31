/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_HASHTABLE_H
#define OSSL_INTERNAL_HASHTABLE_H
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/e_os2.h>
#include <openssl/crypto.h>
#include "internal/nelem.h"
#include "internal/hashfunc.h"
#include "internal/queue.h"

/*
 * Intrusive hash tables: an array of OSSL_QUEUE buckets plus an entry gauge.
 * The caller passes the (already computed) hash to every operation. The API,
 * the rules for cleanup and examples are in doc/internal/man7/ossl_htable.pod.
 */

/* The table type defined by DEFINE_HTABLE_OF(name, ...). */
#define OSSL_HTABLE(name) OSSL_HTABLE_##name

/* Sanity bound on |bits|: a table never has more than 1 << 30 buckets. */
#define OSSL_HTABLE_MAX_BITS 30

/* Static initialiser: every bucket empty and the gauge zero. */
#define OSSL_HTABLE_INIT { { OSSL_QUEUE_INIT }, 0 }

/* The entry gauge, for a pointer to a table of any kind. */
#define ossl_htable_num(t) ((t)->num)
#define ossl_htable_is_empty(t) ((t)->num == 0)

/*
 * The buckets of a static table (DEFINE_HTABLE_OF, DEFINE_HTABLE_KEYED_OF),
 * whose count and mask are compile-time constants of the table's type. A
 * growable table keeps them at run time and has no |buckets| member, so
 * these three do not compile for one. ossl_htable_<name>_num_buckets() and
 * ossl_htable_<name>_bucket() are defined for every kind of table.
 */
#define ossl_htable_num_buckets(t) OSSL_NELEM((t)->buckets)
#define ossl_htable_mask(t) ((uint64_t)ossl_htable_num_buckets(t) - 1)
#define ossl_htable_bucket(t, h) (&(t)->buckets[(h) & ossl_htable_mask(t)])

/*
 * Define OSSL_HTABLE(name), the table of 1 << |bits| buckets of |type|
 * elements linked through OSSL_QUEUE_MEMBER(name), and its operations. The
 * matching DEFINE_QUEUE_OF(name, type) must come first.
 */
#define DEFINE_HTABLE_OF(name, type, bits)                                \
    OSSL_HTABLE_BITS_CHECK_(name, bits);                                  \
    typedef struct ossl_htable_##name##_st {                              \
        OSSL_QUEUE buckets[(size_t)1 << (bits)];                          \
        size_t num; /* elements currently in the table */                 \
    } OSSL_HTABLE(name);                                                  \
    static ossl_unused ossl_inline void                                   \
    ossl_htable_##name##_init(OSSL_HTABLE(name) *t)                       \
    {                                                                     \
        ossl_htable_init_buckets(t->buckets, ossl_htable_num_buckets(t)); \
        t->num = 0;                                                       \
    }                                                                     \
    OSSL_HTABLE_DEFINE_STATIC_ACCESS_(name, type)                         \
    OSSL_HTABLE_DEFINE_OPS_(name, type)                                   \
    struct ossl_htable_dummy_st_##name

/**
 * @def OSSL_HTABLE_KEY_SIZE
 * @brief The size in bytes of the key of a keyed table: the 128 bits that
 * SipHash-2-4 takes.
 */
#define OSSL_HTABLE_KEY_SIZE OSSL_SIPHASH24_KEY_SIZE

/**
 * @typedef OSSL_HTABLE_KEY
 * @brief The key of a keyed table: OSSL_HTABLE_KEY_SIZE bytes.
 *
 * It is what ossl_htable_<name>_init() of DEFINE_HTABLE_KEYED_OF and of
 * DEFINE_HTABLE_DYN_KEYED_OF takes, and copies into the table.
 */
typedef unsigned char OSSL_HTABLE_KEY[OSSL_HTABLE_KEY_SIZE];

/**
 * @def DEFINE_HTABLE_KEYED_OF(name, type, bits)
 * @brief Define the keyed table, for elements whose keys the peer chooses:
 * the table of DEFINE_HTABLE_OF with a key of its own to hash under.
 *
 * The table has the operations of DEFINE_HTABLE_OF, except that
 * ossl_htable_<name>_init(t, key) takes a key and copies it into the table.
 * It has ossl_htable_<name>_key(), _hash() and _hash_u64() as well, which
 * OSSL_HTABLE_DEFINE_KEYED_HASH_ describes: the hashes are SipHash-2-4
 * under that key. OSSL_HTABLE_INIT does not set a key, so the table is
 * always set up with _init().
 *
 * @param name the name that DEFINE_QUEUE_OF was given
 * @param type the type of the elements, which embeds
 *        OSSL_QUEUE_MEMBER(name)
 * @param bits the table has 1 << |bits| buckets
 */
#define DEFINE_HTABLE_KEYED_OF(name, type, bits)                               \
    OSSL_HTABLE_BITS_CHECK_(name, bits);                                       \
    typedef struct ossl_htable_##name##_st {                                   \
        OSSL_QUEUE buckets[(size_t)1 << (bits)];                               \
        size_t num; /* elements currently in the table */                      \
        OSSL_HTABLE_KEY key; /* set by _init() */                              \
    } OSSL_HTABLE(name);                                                       \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_init(OSSL_HTABLE(name) *t, const OSSL_HTABLE_KEY key) \
    {                                                                          \
        ossl_htable_init_buckets(t->buckets, ossl_htable_num_buckets(t));      \
        t->num = 0;                                                            \
        memcpy(t->key, key, sizeof(t->key));                                   \
    }                                                                          \
    OSSL_HTABLE_DEFINE_KEYED_HASH_(name)                                       \
    OSSL_HTABLE_DEFINE_STATIC_ACCESS_(name, type)                              \
    OSSL_HTABLE_DEFINE_OPS_(name, type)                                        \
    struct ossl_htable_dummy_st_##name

/**
 * @def OSSL_HTABLE_MEMBER(name)
 * @brief Define the fields that embed an element in the growable table
 * |name|: the link, and the hash the element was added under.
 *
 * It takes the place of OSSL_QUEUE_MEMBER(name) in the element of a table
 * of DEFINE_HTABLE_DYN_OF or DEFINE_HTABLE_DYN_KEYED_OF. The link has the
 * name that OSSL_QUEUE_MEMBER(name) gives it, which is what
 * DEFINE_QUEUE_OF(name, type) goes by.
 *
 * @param name the name of the table
 */
#define OSSL_HTABLE_MEMBER(name)  \
    OSSL_QNODE ossl_queue_##name; \
    uint64_t ossl_htable_hash_##name

/**
 * @def DEFINE_HTABLE_DYN_OF(name, type, min_bits, max_bits)
 * @brief Define OSSL_HTABLE(name), the growable table of |type| elements,
 * and its operations.
 *
 * The table starts with 1 << |min_bits| buckets held in the table itself
 * and doubles them, up to 1 << |max_bits|, when it holds more elements than
 * buckets. ossl_htable_<name>_cleanup() frees the buckets it has grown. The
 * matching DEFINE_QUEUE_OF(name, type) must come first.
 *
 * The current buckets are |dyn_buckets|, not |buckets|, to keep the static
 * tables' accessors, which take OSSL_NELEM() of |buckets|, from compiling.
 *
 * @param name the name that DEFINE_QUEUE_OF was given
 * @param type the type of the elements, which embeds
 *        OSSL_HTABLE_MEMBER(name)
 * @param min_bits the bits of the buckets held in the table itself
 * @param max_bits the bits of the largest bucket array
 */
#define DEFINE_HTABLE_DYN_OF(name, type, min_bits, max_bits) \
    OSSL_HTABLE_DYN_BITS_CHECK_(name, min_bits, max_bits);   \
    typedef struct ossl_htable_##name##_st {                 \
        OSSL_HTABLE_DYN_FIELDS_(min_bits)                    \
    } OSSL_HTABLE(name);                                     \
    OSSL_HTABLE_DEFINE_DYN_OPS_(name, type, max_bits)        \
    static ossl_unused ossl_inline void                      \
    ossl_htable_##name##_init(OSSL_HTABLE(name) *t)          \
    {                                                        \
        ossl_htable_##name##_reset_(t);                      \
    }                                                        \
    struct ossl_htable_dummy_st_##name

/**
 * @def DEFINE_HTABLE_DYN_KEYED_OF(name, type, min_bits, max_bits)
 * @brief Define the growable table, keyed as DEFINE_HTABLE_KEYED_OF is.
 *
 * The table grows as that of DEFINE_HTABLE_DYN_OF does and has the same
 * operations, except that ossl_htable_<name>_init(t, key) takes a key and
 * copies it into the table. It has ossl_htable_<name>_key(), _hash() and
 * _hash_u64() as well, which a table of DEFINE_HTABLE_KEYED_OF has.
 *
 * @param name the name of the table
 * @param type the type of the elements, which embeds
 *        OSSL_HTABLE_MEMBER(name)
 * @param min_bits the bits of the buckets held in the table itself
 * @param max_bits the bits of the largest bucket array
 */
#define DEFINE_HTABLE_DYN_KEYED_OF(name, type, min_bits, max_bits)             \
    OSSL_HTABLE_DYN_BITS_CHECK_(name, min_bits, max_bits);                     \
    typedef struct ossl_htable_##name##_st {                                   \
        OSSL_HTABLE_DYN_FIELDS_(min_bits)                                      \
        OSSL_HTABLE_KEY key; /* set by _init() */                              \
    } OSSL_HTABLE(name);                                                       \
    OSSL_HTABLE_DEFINE_DYN_OPS_(name, type, max_bits)                          \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_init(OSSL_HTABLE(name) *t, const OSSL_HTABLE_KEY key) \
    {                                                                          \
        ossl_htable_##name##_reset_(t);                                        \
        memcpy(t->key, key, sizeof(t->key));                                   \
    }                                                                          \
    OSSL_HTABLE_DEFINE_KEYED_HASH_(name)                                       \
    struct ossl_htable_dummy_st_##name

/* Implementation details shared by the table definitions. */

#define OSSL_HTABLE_BITS_CHECK_(name, bits)      \
    typedef char ossl_htable_##name##_bits_check \
        [(unsigned)(bits) <= OSSL_HTABLE_MAX_BITS ? 1 : -1]

/**
 * @def OSSL_HTABLE_DYN_BITS_CHECK_(name, min_bits, max_bits)
 * @brief Fail to compile unless |min_bits| <= |max_bits| <=
 * OSSL_HTABLE_MAX_BITS, for both kinds of growable table.
 * @param name the name of the table
 * @param min_bits the bits of the buckets held in the table itself
 * @param max_bits the bits of the largest bucket array
 */
#define OSSL_HTABLE_DYN_BITS_CHECK_(name, min_bits, max_bits) \
    OSSL_HTABLE_BITS_CHECK_(name, max_bits);                  \
    typedef char ossl_htable_##name##_min_bits_check          \
        [(unsigned)(min_bits) <= (unsigned)(max_bits) ? 1 : -1]

/**
 * @def OSSL_HTABLE_DYN_FIELDS_(min_bits)
 * @brief The fields that both kinds of growable table have.
 * @param min_bits the bits of the buckets held in the table itself
 */
#define OSSL_HTABLE_DYN_FIELDS_(min_bits)                                \
    OSSL_QUEUE *dyn_buckets; /* inline_buckets, or a grown heap array */ \
    size_t mask; /* number of buckets - 1 */                             \
    size_t num; /* elements currently in the table */                    \
    OSSL_QUEUE inline_buckets[(size_t)1 << (min_bits)];

/**
 * @def OSSL_HTABLE_DEFINE_DYN_OPS_(name, type, max_bits)
 * @brief Define the operations of both kinds of growable table, except
 * ossl_htable_<name>_init().
 *
 * One of them is ossl_htable_<name>_reset_(t), which the _init() of either
 * kind and _cleanup() call: it leaves the table empty, on the buckets held
 * in the table itself, and does not touch a key.
 *
 * @param name the name of the table
 * @param type the type of the elements
 * @param max_bits the bits of the largest bucket array
 */
#define OSSL_HTABLE_DEFINE_DYN_OPS_(name, type, max_bits)                      \
    /* The buckets inline and empty: all of _init() but the key */             \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_reset_(OSSL_HTABLE(name) *t)                          \
    {                                                                          \
        t->dyn_buckets = t->inline_buckets;                                    \
        t->mask = OSSL_NELEM(t->inline_buckets) - 1;                           \
        t->num = 0;                                                            \
        ossl_htable_init_buckets(t->dyn_buckets, t->mask + 1);                 \
    }                                                                          \
    /*                                                                         \
     * Free the grown buckets. The elements are neither visited nor unlinked.  \
     * The buckets are left as _init() leaves them, and the key of a keyed     \
     * table as it was, so that a second cleanup is harmless.                  \
     */                                                                        \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_cleanup(OSSL_HTABLE(name) *t)                         \
    {                                                                          \
        if (t->dyn_buckets != t->inline_buckets)                               \
            OPENSSL_free(t->dyn_buckets);                                      \
        ossl_htable_##name##_reset_(t);                                        \
    }                                                                          \
    static ossl_unused ossl_inline size_t                                      \
    ossl_htable_##name##_num_buckets(const OSSL_HTABLE(name) *t)               \
    {                                                                          \
        return t->mask + 1;                                                    \
    }                                                                          \
    static ossl_unused ossl_inline OSSL_QUEUE *                                \
    ossl_htable_##name##_bucket(const OSSL_HTABLE(name) *t, uint64_t hash)     \
    {                                                                          \
        return &t->dyn_buckets[(size_t)hash & t->mask];                        \
    }                                                                          \
    static ossl_unused ossl_inline uint64_t                                    \
    ossl_htable_##name##_hash_of(const type *el)                               \
    {                                                                          \
        return el->ossl_htable_hash_##name;                                    \
    }                                                                          \
    static ossl_unused ossl_inline int                                         \
    ossl_htable_##name##_hash_eq(const type *el, uint64_t hash)                \
    {                                                                          \
        return el->ossl_htable_hash_##name == hash;                            \
    }                                                                          \
    /* Re-link every element into |n| buckets by its stored hash. */           \
    static ossl_unused int                                                     \
    ossl_htable_##name##_resize_(OSSL_HTABLE(name) *t, size_t n)               \
    {                                                                          \
        type *p, *pn;                                                          \
                                                                               \
        /*                                                                     \
         * Growing is best effort, so a failure here is not an error of the    \
         * operation that asked for it: no file and line, nothing is raised.   \
         */                                                                    \
        OSSL_QUEUE *nb = CRYPTO_malloc_array(n, sizeof(*nb), NULL, 0);         \
        if (nb == NULL)                                                        \
            return 0;                                                          \
        ossl_htable_init_buckets(nb, n);                                       \
        for (size_t i = 0; i <= t->mask; i++)                                  \
            OSSL_QUEUE_FOREACH_DELSAFE (p, pn, name, &t->dyn_buckets[i]) {     \
                /* The old buckets are discarded whole: no unlinking needed */ \
                ossl_queue_##name##_init_elem(p);                              \
                ossl_queue_##name##_add(                                       \
                    &nb[(size_t)p->ossl_htable_hash_##name & (n - 1)], p);     \
            }                                                                  \
        if (t->dyn_buckets != t->inline_buckets)                               \
            OPENSSL_free(t->dyn_buckets);                                      \
        t->dyn_buckets = nb;                                                   \
        t->mask = n - 1;                                                       \
        return 1;                                                              \
    }                                                                          \
    /*                                                                         \
     * Grow the buckets for |n| elements at one per bucket, within max_bits.   \
     * Returns 0 if the allocation failed, the table being unchanged.          \
     */                                                                        \
    static ossl_unused ossl_inline int                                         \
    ossl_htable_##name##_reserve(OSSL_HTABLE(name) *t, size_t n)               \
    {                                                                          \
        size_t nb = t->mask + 1;                                               \
                                                                               \
        while (nb < n && nb < ((size_t)1 << (max_bits)))                       \
            nb <<= 1;                                                          \
        return nb == t->mask + 1 || ossl_htable_##name##_resize_(t, nb);       \
    }                                                                          \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_add(OSSL_HTABLE(name) *t, type *el, uint64_t hash)    \
    {                                                                          \
        el->ossl_htable_hash_##name = hash;                                    \
        ossl_queue_##name##_add(ossl_htable_##name##_bucket(t, hash), el);     \
        if (++t->num > t->mask + 1 && t->mask < ((size_t)1 << (max_bits)) - 1) \
            (void)ossl_htable_##name##_resize_(t, (t->mask + 1) * 2);          \
    }                                                                          \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_del(OSSL_HTABLE(name) *t, type *el)                   \
    {                                                                          \
        ossl_queue_##name##_del(el);                                           \
        t->num--;                                                              \
    }                                                                          \
    /* As for a static table; |hash| becomes the element's stored hash. */     \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_ruc(OSSL_HTABLE(name) *t, type *el, uint64_t hash)    \
    {                                                                          \
        ossl_queue_##name##_del(el);                                           \
        el->ossl_htable_hash_##name = hash;                                    \
        ossl_queue_##name##_add(ossl_htable_##name##_bucket(t, hash), el);     \
    }                                                                          \
    OSSL_HTABLE_DEFINE_COMMON_OPS_(name, type)

/**
 * @def OSSL_HTABLE_DEFINE_KEYED_HASH_(name)
 * @brief Define the hash functions of both kinds of keyed table, and
 * ossl_htable_<name>_key().
 *
 *     const unsigned char *ossl_htable_<name>_key(const table *t);
 *     uint64_t ossl_htable_<name>_hash(const table *t, const void *data,
 *                                      size_t len);
 *     uint64_t ossl_htable_<name>_hash_u64(const table *t, uint64_t x);
 *
 * _key() returns the key that _init() was given: OSSL_HTABLE_KEY_SIZE bytes
 * that belong to the table. _hash() and _hash_u64() return SipHash-2-4
 * under that key, of the |len| bytes at |data| and of the eight bytes of
 * |x|, least significant first.
 *
 * @param name the name of the table
 */
#define OSSL_HTABLE_DEFINE_KEYED_HASH_(name)                                \
    static ossl_unused ossl_inline const unsigned char *                    \
    ossl_htable_##name##_key(const OSSL_HTABLE(name) *t)                    \
    {                                                                       \
        return t->key;                                                      \
    }                                                                       \
    static ossl_unused ossl_inline uint64_t                                 \
    ossl_htable_##name##_hash(const OSSL_HTABLE(name) *t, const void *data, \
        size_t len)                                                         \
    {                                                                       \
        return ossl_siphash24_u64(t->key, data, len);                       \
    }                                                                       \
    static ossl_unused ossl_inline uint64_t                                 \
    ossl_htable_##name##_hash_u64(const OSSL_HTABLE(name) *t, uint64_t x)   \
    {                                                                       \
        unsigned char b[8];                                                 \
                                                                            \
        for (size_t i = 0; i < sizeof(b); i++)                              \
            b[i] = (unsigned char)(x >> (8 * i));                           \
        return ossl_siphash24_u64(t->key, b, sizeof(b));                    \
    }

/*
 * The per-name accessors of a static table, which the macros below use so
 * that they work on either kind. A static table stores no hashes, so
 * _hash_eq() lets every element through to the caller's comparison.
 */
#define OSSL_HTABLE_DEFINE_STATIC_ACCESS_(name, type)                      \
    /* Marks a table that never re-links: DEFINE_HTABLE_RCU_OF */          \
    typedef char ossl_htable_##name##_fixed_size;                          \
    static ossl_unused ossl_inline size_t                                  \
    ossl_htable_##name##_num_buckets(const OSSL_HTABLE(name) *t)           \
    {                                                                      \
        return ossl_htable_num_buckets(t);                                 \
    }                                                                      \
    static ossl_unused ossl_inline OSSL_QUEUE *                            \
    ossl_htable_##name##_bucket(const OSSL_HTABLE(name) *t, uint64_t hash) \
    {                                                                      \
        return (OSSL_QUEUE *)ossl_htable_bucket(t, hash);                  \
    }                                                                      \
    static ossl_unused ossl_inline int                                     \
    ossl_htable_##name##_hash_eq(const type *el, uint64_t hash)            \
    {                                                                      \
        (void)el;                                                          \
        (void)hash;                                                        \
        return 1;                                                          \
    }                                                                      \
    /* Nothing to free. Same contract as for a growable table. */          \
    static ossl_unused ossl_inline void                                    \
    ossl_htable_##name##_cleanup(OSSL_HTABLE(name) *t)                     \
    {                                                                      \
        (void)t;                                                           \
    }

static ossl_unused ossl_inline void
ossl_htable_init_buckets(OSSL_QUEUE *buckets, size_t n)
{
    for (size_t i = 0; i < n; i++)
        ossl_queue_init(&buckets[i]);
}

#define OSSL_HTABLE_DEFINE_OPS_(name, type)                                 \
    static ossl_unused ossl_inline void                                     \
    ossl_htable_##name##_add(OSSL_HTABLE(name) *t, type *el, uint64_t hash) \
    {                                                                       \
        ossl_queue_##name##_add(ossl_htable_bucket(t, hash), el);           \
        t->num++;                                                           \
    }                                                                       \
    static ossl_unused ossl_inline void                                     \
    ossl_htable_##name##_del(OSSL_HTABLE(name) *t, type *el)                \
    {                                                                       \
        ossl_queue_##name##_del(el);                                        \
        t->num--;                                                           \
    }                                                                       \
    /*                                                                      \
     * Recently-used-cache promotion: move |el| to the head of the bucket   \
     * for |hash| (which may differ from its current bucket if the key      \
     * changed). The entry count is unchanged.                              \
     */                                                                     \
    static ossl_unused ossl_inline void                                     \
    ossl_htable_##name##_ruc(OSSL_HTABLE(name) *t, type *el, uint64_t hash) \
    {                                                                       \
        ossl_queue_##name##_del(el);                                        \
        ossl_queue_##name##_add(ossl_htable_bucket(t, hash), el);           \
    }                                                                       \
    OSSL_HTABLE_DEFINE_COMMON_OPS_(name, type)

/* The operations that are the same for static and growable tables. */
#define OSSL_HTABLE_DEFINE_COMMON_OPS_(name, type)                             \
    static ossl_unused ossl_inline type *                                      \
    ossl_htable_##name##_head(const OSSL_HTABLE(name) *t, uint64_t hash)       \
    {                                                                          \
        return ossl_queue_##name##_head(ossl_htable_##name##_bucket(t, hash)); \
    }                                                                          \
    /*                                                                         \
     * Visit every element. |fn| may remove the element it is handed but no    \
     * other one, and may not add elements.                                    \
     */                                                                        \
    static ossl_unused ossl_inline void                                        \
    ossl_htable_##name##_doall_arg(OSSL_HTABLE(name) *t,                       \
        void (*fn)(type * el, void *arg), void *arg)                           \
    {                                                                          \
        type *p, *pn;                                                          \
        size_t i, n = ossl_htable_##name##_num_buckets(t);                     \
                                                                               \
        for (i = 0; i < n; i++)                                                \
            OSSL_QUEUE_FOREACH_DELSAFE (p, pn, name,                           \
                ossl_htable_##name##_bucket(t, i))                             \
                fn(p, arg);                                                    \
    }

#define OSSL_HTABLE_FOREACH(p, name, t, hash) \
    OSSL_QUEUE_FOREACH (p, name, ossl_htable_##name##_bucket((t), (hash)))

#define OSSL_HTABLE_FOREACH_DELSAFE(p, pn, name, t, hash) \
    OSSL_QUEUE_FOREACH_DELSAFE (p, pn, name,              \
        ossl_htable_##name##_bucket((t), (hash)))

/*
 * Search the bucket for |hash|, leaving in |p| the first element for which
 * |cond| (an expression over |p|) holds, or NULL. |hash| is evaluated once.
 * In a growable table |cond| is only evaluated for the elements stored under
 * the same |hash|.
 */
#define OSSL_HTABLE_FIND(p, name, t, hash, cond)                        \
    do {                                                                \
        const uint64_t ossl_htable_find_hash_ = (hash);                 \
                                                                        \
        OSSL_HTABLE_FOREACH (p, name, t, ossl_htable_find_hash_)        \
            if (ossl_htable_##name##_hash_eq(p, ossl_htable_find_hash_) \
                && (cond))                                              \
                break;                                                  \
    } while (0)

#endif /* OSSL_INTERNAL_HASHTABLE_H */
