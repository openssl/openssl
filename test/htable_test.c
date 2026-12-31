/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "crypto/objects/obj_dat.h"
#include "crypto/rand.h"
#include "crypto/siphash.h"
#include "crypto/x509.h"
#include "internal/hashtable.h"
#include "internal/rcu/hashtable.h"
#include "internal/rcu/lock.h"
#include "crypto/asn1/asn1_local.h"
#include "internal/nelem.h"
#include "internal/time.h"
#include "testutil.h"

/*
 * Without threads, threadstest.h runs a "thread" to completion inside
 * run_thread(), which the readers of test_rcu_threads cannot do: they wait
 * for what the writer publishes after starting them.
 */
#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
#define HTABLE_TEST_THREADS
#include "threadstest.h"
#include "internal/tsan_assist.h"
#endif

typedef struct entry_st {
    uint64_t key;
    int visits;
    OSSL_QUEUE_MEMBER(ent);
    OSSL_QUEUE_MEMBER(one);
    OSSL_QUEUE_MEMBER(pub);
    OSSL_QUEUE_MEMBER(rem);
    OSSL_HTABLE_MEMBER(dyn);
    OSSL_HTABLE_MEMBER(cap);
    OSSL_HTABLE_MEMBER(dkey);
} ENTRY;

#define ENT_BITS 4
#define ENT_BUCKETS ((size_t)1 << ENT_BITS)
DEFINE_QUEUE_OF(ent, ENTRY);
DEFINE_HTABLE_OF(ent, ENTRY, ENT_BITS);

/* A single-bucket table over the same elements, so every insertion collides */
DEFINE_QUEUE_OF(one, ENTRY);
DEFINE_HTABLE_OF(one, ENTRY, 0);

static OSSL_HTABLE(ent) static_table = OSSL_HTABLE_INIT;

/* A growable table: 4 buckets inline, up to 1024. */
#define DYN_MIN_BITS 2
#define DYN_MAX_BITS 10
DEFINE_QUEUE_OF(dyn, ENTRY);
DEFINE_HTABLE_DYN_OF(dyn, ENTRY, DYN_MIN_BITS, DYN_MAX_BITS);

/* A growable table that stops at 8 buckets. */
DEFINE_QUEUE_OF(cap, ENTRY);
DEFINE_HTABLE_DYN_OF(cap, ENTRY, 1, 3);

/* A growable keyed table, with the bounds of the growable table above. */
DEFINE_QUEUE_OF(dkey, ENTRY);
DEFINE_HTABLE_DYN_KEYED_OF(dkey, ENTRY, DYN_MIN_BITS, DYN_MAX_BITS);

/*
 * Tables read without a lock: see internal/rcu/hashtable.h.
 *
 * The first two have few buckets and long chains, and their readers rely on
 * nothing but the elements they find. |pub| is only ever added to; |rem| has
 * elements taken out under its readers.
 */
#define PUB_BITS 3
DEFINE_QUEUE_OF(pub, ENTRY);
DEFINE_HTABLE_OF(pub, ENTRY, PUB_BITS);
DEFINE_HTABLE_RCU_OF(pub, ENTRY);

#define REM_BITS 3
#define REM_BUCKETS ((size_t)1 << REM_BITS)
DEFINE_QUEUE_OF(rem, ENTRY);
DEFINE_HTABLE_OF(rem, ENTRY, REM_BITS);
DEFINE_HTABLE_RCU_OF(rem, ENTRY);
DEFINE_HTABLE_RCU_DEL_OF(rem, ENTRY);

/*
 * Two more tables that are only ever added to, over elements of their own.
 * An element goes into |fst| first and into |snd| second, and the readers
 * take an element that they find in |snd| to be in |fst| as well. That is
 * more than the element itself: it takes the acquire of the reader macros.
 * Many buckets and short chains: the readers keep looking for what is not
 * there yet.
 */
typedef struct order_entry_st {
    uint64_t key;
    int visits;
    OSSL_QUEUE_MEMBER(fst);
    OSSL_QUEUE_MEMBER(snd);
} ORDER_ENTRY;

#define ORDER_BITS 16
DEFINE_QUEUE_OF(fst, ORDER_ENTRY);
DEFINE_HTABLE_OF(fst, ORDER_ENTRY, ORDER_BITS);
DEFINE_HTABLE_RCU_OF(fst, ORDER_ENTRY);
DEFINE_QUEUE_OF(snd, ORDER_ENTRY);
DEFINE_HTABLE_OF(snd, ORDER_ENTRY, ORDER_BITS);
DEFINE_HTABLE_RCU_OF(snd, ORDER_ENTRY);

/*
 * And two that elements are taken out of, for the readers to which finding
 * an element, or no longer finding it, means more than the element: that
 * the writer has announced it, or that the element is in the other table.
 */
typedef struct move_entry_st {
    uint64_t key;
    int visits;
    OSSL_QUEUE_MEMBER(mva);
    OSSL_QUEUE_MEMBER(mvb);
} MOVE_ENTRY;

#define MOVE_BITS 2
DEFINE_QUEUE_OF(mva, MOVE_ENTRY);
DEFINE_HTABLE_OF(mva, MOVE_ENTRY, MOVE_BITS);
DEFINE_HTABLE_RCU_OF(mva, MOVE_ENTRY);
DEFINE_HTABLE_RCU_DEL_OF(mva, MOVE_ENTRY);
DEFINE_QUEUE_OF(mvb, MOVE_ENTRY);
DEFINE_HTABLE_OF(mvb, MOVE_ENTRY, MOVE_BITS);
DEFINE_HTABLE_RCU_OF(mvb, MOVE_ENTRY);
DEFINE_HTABLE_RCU_DEL_OF(mvb, MOVE_ENTRY);

static uint64_t key_hash(uint64_t key)
{
    return ossl_hash_mix64(key);
}

/* The number of non-empty buckets and the length of the longest chain. */
static void chain_shape(const OSSL_QUEUE *buckets, size_t nbuckets,
    size_t *used, size_t *max_chain)
{
    const OSSL_QNODE *n;
    size_t i, len;

    *used = 0;
    *max_chain = 0;
    for (i = 0; i < nbuckets; i++) {
        len = 0;
        OSSL_QUEUE_WALK (n, &buckets[i])
            len++;
        *used += len != 0;
        if (len > *max_chain)
            *max_chain = len;
    }
}

static void init_entries(ENTRY *e, size_t n, uint64_t stride)
{
    size_t i;

    for (i = 0; i < n; i++) {
        e[i].key = (uint64_t)i * stride;
        e[i].visits = 0;
        ossl_queue_ent_init_elem(&e[i]);
        ossl_queue_one_init_elem(&e[i]);
        ossl_queue_dyn_init_elem(&e[i]);
        ossl_queue_cap_init_elem(&e[i]);
        ossl_queue_dkey_init_elem(&e[i]);
    }
}

static int check_empty(OSSL_HTABLE(ent) *ht)
{
    ENTRY *p;
    size_t i;

    if (!TEST_size_t_eq(ossl_htable_num(ht), 0)
        || !TEST_true(ossl_htable_is_empty(ht))
        || !TEST_size_t_eq(ossl_htable_num_buckets(ht), ENT_BUCKETS)
        || !TEST_uint64_t_eq(ossl_htable_mask(ht), ENT_BUCKETS - 1)
        || !TEST_ptr_eq(ossl_htable_bucket(ht, 0x123), &ht->buckets[3])
        || !TEST_ptr_eq(ossl_htable_bucket(ht, UINT64_MAX),
            &ht->buckets[ENT_BUCKETS - 1]))
        return 0;
    for (i = 0; i < ossl_htable_num_buckets(ht); i++)
        if (!TEST_true(ossl_queue_empty(&ht->buckets[i])))
            return 0;

    /* A search of an empty table is a miss */
    OSSL_HTABLE_FIND(p, ent, ht, 7, p->key == 7);
    return TEST_ptr_null(p) && TEST_ptr_null(ossl_htable_ent_head(ht, 7));
}

/* A statically initialised table and a run-time initialised one agree. */
static int test_init(void)
{
    OSSL_HTABLE(ent) table;

    memset(&table, 0xff, sizeof(table));
    ossl_htable_ent_init(&table);
    return check_empty(&static_table) && check_empty(&table);
}

static void count_visit(ENTRY *e, void *arg)
{
    e->visits++;
    (*(size_t *)arg)++;
}

static void del_visit(ENTRY *e, void *arg)
{
    ossl_htable_ent_del(arg, e);
    e->visits++;
}

#define NENTRIES 64

static int test_add_find_del(void)
{
    OSSL_HTABLE(ent) table;
    ENTRY e[NENTRIES], *p;
    size_t i, count = 0, used, max_chain;
    uint64_t b;

    ossl_htable_ent_init(&table);
    init_entries(e, NENTRIES, 7919);

    for (i = 0; i < NENTRIES; i++) {
        ossl_htable_ent_add(&table, &e[i], key_hash(e[i].key));
        if (!TEST_size_t_eq(ossl_htable_num(&table), i + 1)
            || !TEST_true(ossl_queue_ent_hashed(&e[i])))
            return 0;
    }

    chain_shape(table.buckets, ENT_BUCKETS, &used, &max_chain);
    if (!TEST_false(ossl_htable_is_empty(&table))
        || !TEST_size_t_le(used, ENT_BUCKETS)
        || !TEST_size_t_ge(max_chain, NENTRIES / ENT_BUCKETS))
        return 0;

    /* Every element is found under its own key, and an unknown key is not */
    for (i = 0; i < NENTRIES; i++) {
        OSSL_HTABLE_FIND(p, ent, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            return 0;
    }
    OSSL_HTABLE_FIND(p, ent, &table, key_hash(1), p->key == 1);
    if (!TEST_ptr_null(p))
        return 0;

    /* Each element sits in the bucket its hash selects, and nowhere else */
    for (b = 0; b < ENT_BUCKETS; b++)
        OSSL_HTABLE_FOREACH (p, ent, &table, b) {
            if (!TEST_uint64_t_eq(key_hash(p->key) & ossl_htable_mask(&table), b))
                return 0;
            count++;
        }
    if (!TEST_size_t_eq(count, NENTRIES))
        return 0;

    /* doall visits every element exactly once */
    count = 0;
    ossl_htable_ent_doall_arg(&table, count_visit, &count);
    if (!TEST_size_t_eq(count, NENTRIES))
        return 0;
    for (i = 0; i < NENTRIES; i++)
        if (!TEST_int_eq(e[i].visits, 1))
            return 0;

    /* Deleting half leaves the other half findable, and they can come back */
    for (i = 0; i < NENTRIES; i += 2)
        ossl_htable_ent_del(&table, &e[i]);
    if (!TEST_size_t_eq(ossl_htable_num(&table), NENTRIES / 2))
        return 0;
    for (i = 0; i < NENTRIES; i++) {
        OSSL_HTABLE_FIND(p, ent, &table, key_hash(e[i].key), p->key == e[i].key);
        if (i % 2 == 0) {
            if (!TEST_false(ossl_queue_ent_hashed(&e[i])) || !TEST_ptr_null(p))
                return 0;
        } else if (!TEST_ptr_eq(p, &e[i])) {
            return 0;
        }
    }
    for (i = 0; i < NENTRIES; i += 2)
        ossl_htable_ent_add(&table, &e[i], key_hash(e[i].key));
    if (!TEST_size_t_eq(ossl_htable_num(&table), NENTRIES))
        return 0;
    for (i = 0; i < NENTRIES; i++) {
        OSSL_HTABLE_FIND(p, ent, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            return 0;
    }

    /* doall may remove the element it is handed */
    ossl_htable_ent_doall_arg(&table, del_visit, &table);
    if (!TEST_size_t_eq(ossl_htable_num(&table), 0)
        || !TEST_true(ossl_htable_is_empty(&table)))
        return 0;
    for (i = 0; i < NENTRIES; i++)
        if (!TEST_false(ossl_queue_ent_hashed(&e[i]))
            || !TEST_int_eq(e[i].visits, 2))
            return 0;
    chain_shape(table.buckets, ENT_BUCKETS, &used, &max_chain);
    return TEST_size_t_eq(used, 0) && TEST_size_t_eq(max_chain, 0);
}

/* With a single bucket every element shares one chain, most recent first. */
static int test_single_bucket(void)
{
    OSSL_HTABLE(one) table;
    ENTRY e[10], *p, *pn;
    size_t i, count = 0, used, max_chain;

    ossl_htable_one_init(&table);
    init_entries(e, OSSL_NELEM(e), 1);
    if (!TEST_size_t_eq(ossl_htable_num_buckets(&table), 1)
        || !TEST_uint64_t_eq(ossl_htable_mask(&table), 0)
        || !TEST_ptr_eq(ossl_htable_bucket(&table, UINT64_MAX),
            &table.buckets[0]))
        return 0;

    for (i = 0; i < OSSL_NELEM(e); i++)
        ossl_htable_one_add(&table, &e[i], key_hash(e[i].key));
    OSSL_HTABLE_FOREACH (p, one, &table, 12345) {
        if (!TEST_size_t_lt(count, OSSL_NELEM(e))
            || !TEST_ptr_eq(p, &e[OSSL_NELEM(e) - 1 - count]))
            return 0;
        count++;
    }
    chain_shape(table.buckets, 1, &used, &max_chain);
    if (!TEST_size_t_eq(count, OSSL_NELEM(e))
        || !TEST_size_t_eq(used, 1)
        || !TEST_size_t_eq(max_chain, OSSL_NELEM(e)))
        return 0;

    /*
     * Whatever hash a search is given, it lands in the one bucket and walks
     * the chain to its key.
     */
    for (i = 0; i < OSSL_NELEM(e); i++) {
        OSSL_HTABLE_FIND(p, one, &table, (uint64_t)i * 977, p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            return 0;
    }

    /* A deletion-safe bucket walk may remove every element */
    OSSL_HTABLE_FOREACH_DELSAFE (p, pn, one, &table, 0)
        ossl_htable_one_del(&table, p);
    return TEST_size_t_eq(ossl_htable_num(&table), 0)
        && TEST_true(ossl_htable_is_empty(&table))
        && TEST_ptr_null(ossl_htable_one_head(&table, 0));
}

/* Recently-used-cache promotion moves an element to the head of a bucket. */
static int test_ruc(void)
{
    OSSL_HTABLE(ent) table;
    ENTRY e[3], *p;
    size_t i;

    ossl_htable_ent_init(&table);
    init_entries(e, OSSL_NELEM(e), 1);
    for (i = 0; i < OSSL_NELEM(e); i++)
        ossl_htable_ent_add(&table, &e[i], 5);
    if (!TEST_ptr_eq(ossl_htable_ent_head(&table, 5), &e[2]))
        return 0;

    /* Promoting the tail makes it the head and keeps the count */
    ossl_htable_ent_ruc(&table, &e[0], 5);
    if (!TEST_ptr_eq(ossl_htable_ent_head(&table, 5), &e[0])
        || !TEST_ptr_eq(ossl_queue_ent_next(&e[0]), &e[2])
        || !TEST_ptr_eq(ossl_queue_ent_next(&e[2]), &e[1])
        || !TEST_ptr_null(ossl_queue_ent_next(&e[1]))
        || !TEST_size_t_eq(ossl_htable_num(&table), 3))
        return 0;

    /* Promoting under another hash moves the element to that bucket */
    ossl_htable_ent_ruc(&table, &e[1], 9);
    OSSL_HTABLE_FIND(p, ent, &table, 9, p->key == e[1].key);
    if (!TEST_ptr_eq(p, &e[1])
        || !TEST_ptr_eq(ossl_htable_ent_head(&table, 9), &e[1])
        || !TEST_ptr_null(ossl_queue_ent_next(&e[1]))
        || !TEST_ptr_eq(ossl_htable_ent_head(&table, 5), &e[0])
        || !TEST_ptr_eq(ossl_queue_ent_next(&e[0]), &e[2])
        || !TEST_ptr_null(ossl_queue_ent_next(&e[2]))
        || !TEST_size_t_eq(ossl_htable_num(&table), 3))
        return 0;
    OSSL_HTABLE_FIND(p, ent, &table, 5, p->key == e[1].key);
    return TEST_ptr_null(p);
}

/* The hash helpers spread keys over the low bits that select a bucket. */
static int test_hash_mixing(void)
{
    unsigned char used[1024];
    size_t i, n = 0, m = 0;
    int local = 0;

    /* Zero is the finaliser's fixed point; everything else moves */
    if (!TEST_uint64_t_eq(ossl_hash_mix64(0), 0)
        || !TEST_uint64_t_ne(ossl_hash_mix64(1), 1)
        || !TEST_uint64_t_ne(ossl_hash_mix64(1), ossl_hash_mix64(2))
        || !TEST_uint64_t_eq(ossl_hash_ptr(&local),
            ossl_hash_mix64((uint64_t)(uintptr_t)&local)))
        return 0;

    /* Mixed sequential keys spread like random ones: about 63% of buckets */
    memset(used, 0, sizeof(used));
    for (i = 0; i < OSSL_NELEM(used); i++)
        used[ossl_hash_mix64(i) & (OSSL_NELEM(used) - 1)] = 1;
    for (i = 0; i < OSSL_NELEM(used); i++)
        n += used[i];

    /* Keys with a stride of four passed through raw use a quarter of them */
    memset(used, 0, sizeof(used));
    for (i = 0; i < OSSL_NELEM(used); i++)
        used[(i << 2) & (OSSL_NELEM(used) - 1)] = 1;
    for (i = 0; i < OSSL_NELEM(used); i++)
        m += used[i];

    return TEST_size_t_ge(n, OSSL_NELEM(used) / 2)
        && TEST_size_t_eq(m, OSSL_NELEM(used) / 4);
}

/*
 * scan_ext_flags() on a keyed intrusive table.
 *
 * ossl_x509v3_cache_extensions() scans the extensions of a certificate once,
 * in scan_ext_flags() (crypto/x509/v3_purp.c), for a repeated extension,
 * the freshest CRL extension and unsupported critical ones. Extensions with
 * a built-in NID are deduplicated through a bitset; every other OID, which
 * the author of an untrusted certificate chooses freely, goes through a
 * SipHash-keyed hash table that exists only for the scan. The library
 * allocates an OPENSSL_LHASH and an array of entry wrappers for it.
 *
 * The function below is that scan with the same signature, the same flags
 * and the same loop; only the else branch differs, where the LHASH, the
 * wrapper array and the streaming SipHash give way to a keyed OSSL_HTABLE in
 * the frame, a pool of intrusive entries beside it (a heap pool only for a
 * certificate with more extensions than the pool holds) and the table's
 * own hash. The tests drive it through real X509 objects and check every
 * certificate against the library's scan via X509_get_extension_flags().
 */
typedef struct oid_entry_st {
    const ASN1_OBJECT *obj;
    OSSL_QUEUE_MEMBER(oid);
} OID_ENTRY;

#define OID_BITS 3 /* 8 buckets: fewer than the extensions, so chains form */
#define OID_BUCKETS ((size_t)1 << OID_BITS)
#define SCAN_EXT_POOL 32 /* entries kept in the frame */
DEFINE_QUEUE_OF(oid, OID_ENTRY);
DEFINE_HTABLE_KEYED_OF(oid, OID_ENTRY, OID_BITS);

static void scan_ext_flags(const X509 *x509, uint32_t *flags)
{
    OSSL_HTABLE(oid) table;
    OID_ENTRY pool[SCAN_EXT_POOL], *ents = NULL;
    size_t num_entries = 0;
    uint8_t ex_bitset[(NUM_NID + 7) / 8];
    int count = X509_get_ext_count(x509);

    memset(ex_bitset, 0, sizeof(ex_bitset));
    /* A certificate MUST NOT include more than one instance of an extension. */
    for (int i = 0; i < count; i++) {
        const X509_EXTENSION *ex = X509_get_ext(x509, i);
        const ASN1_OBJECT *a = X509_EXTENSION_get_object(ex);
        int nid = OBJ_obj2nid(a);

        /*
         * Known NIDs within the build-time bitset limit are checked for
         * duplicates in constant time. Unknown OIDs and dynamically registered
         * NIDs that exceed the limit fall back to duplicate detection via a
         * hash table.
         */
        if (nid > NID_undef && nid < NUM_NID) {
            unsigned int ex_bit = nid;

            if ((ex_bitset[ex_bit >> 3] & (1u << (ex_bit & 7))) != 0) {
                *flags |= EXFLAG_DUPLICATE;
                break;
            }
            ex_bitset[ex_bit >> 3] |= (1u << (ex_bit & 7));
        } else {
            OID_ENTRY *p;
            uint64_t h;

            if (a->length < 1) {
                *flags |= EXFLAG_INVALID;
                break;
            }
            /*
             * Key the table and pick the entry pool the first time an
             * attacker-controlled OID is seen. The key is drawn as the
             * library draws its own, with ossl_rand_hash_salt(), which
             * still succeeds in a library context without a usable RAND.
             * The table never outlives this function. Fail closed with
             * EXFLAG_INVALID when no key can be drawn or a heap pool cannot
             * be allocated, as the library does when its table cannot be
             * set up.
             */
            if (ents == NULL) {
                OSSL_LIB_CTX *libctx = NULL;
                OSSL_HTABLE_KEY key;

                ossl_x509_get0_libctx(x509, &libctx, NULL);
                if (!ossl_rand_hash_salt(libctx, key, sizeof(key))) {
                    *flags |= EXFLAG_INVALID;
                    break;
                }
                ossl_htable_oid_init(&table, key);
                if (count <= SCAN_EXT_POOL) {
                    ents = pool;
                } else if ((ents = OPENSSL_malloc_array(count, sizeof(*ents)))
                    == NULL) {
                    *flags |= EXFLAG_INVALID;
                    break;
                }
            }
            h = ossl_htable_oid_hash(&table, a->data, a->length);
            OSSL_HTABLE_FIND(p, oid, &table, h, OBJ_cmp(p->obj, a) == 0);
            if (p != NULL) {
                *flags |= EXFLAG_DUPLICATE;
                break;
            }
            ents[num_entries].obj = a;
            ossl_queue_oid_init_elem(&ents[num_entries]);
            ossl_htable_oid_add(&table, &ents[num_entries], h);
            num_entries++;
        }
        if (nid == NID_freshest_crl)
            *flags |= EXFLAG_FRESHEST;
        if (!X509_EXTENSION_get_critical(ex))
            continue;
        if (!X509_supported_extension(ex)) {
            *flags |= EXFLAG_CRITICAL;
            break;
        }
    }
    if (ents != pool)
        OPENSSL_free(ents);
}

/* The flags the scan sets, as opposed to the rest of the cache function */
#define SCAN_FLAGS \
    (EXFLAG_DUPLICATE | EXFLAG_INVALID | EXFLAG_CRITICAL | EXFLAG_FRESHEST)

/*
 * The table's hash is SipHash-2-4 under the key it was initialised with: it
 * reproduces the reference vector and agrees with libcrypto's streaming
 * SipHash under a drawn key.
 */
static int test_keyed_hash(void)
{
    /* SipHash-2-4 reference vector: key 00..0f, message 00..0e */
    static const uint64_t ref = 0xa129ca6149be45e5ULL;
    OSSL_HTABLE(oid) t, u;
    SIPHASH sip = { 0 };
    OSSL_HTABLE_KEY key;
    unsigned char msg[64];
    unsigned char digest[SIPHASH_MIN_DIGEST_SIZE], le[8];
    uint64_t v, x = 0x0123456789abcdefULL;
    size_t i, j;

    for (i = 0; i < sizeof(msg); i++)
        msg[i] = (unsigned char)i;

    /* init takes the caller's key and leaves an empty table */
    memset(&t, 0xff, sizeof(t));
    ossl_htable_oid_init(&t, msg);
    for (i = 0; i < OID_BUCKETS; i++)
        if (!TEST_true(ossl_queue_empty(&t.buckets[i])))
            return 0;
    if (!TEST_true(ossl_htable_is_empty(&t))
        || !TEST_mem_eq(t.key, sizeof(t.key), msg, OSSL_HTABLE_KEY_SIZE)
        || !TEST_uint64_t_eq(ossl_htable_oid_hash(&t, msg, 15), ref))
        return 0;

    if (!TEST_true(ossl_rand_hash_salt(NULL, key, sizeof(key))))
        return 0;
    ossl_htable_oid_init(&u, key);

    /* Every length against SipHash_*() with an 8-byte hash size, u's key */
    for (i = 0; i <= sizeof(msg); i++) {
        if (!TEST_true(SipHash_set_hash_size(&sip, sizeof(digest)))
            || !TEST_true(SipHash_Init(&sip, u.key, 0, 0)))
            return 0;
        SipHash_Update(&sip, msg, i);
        if (!TEST_true(SipHash_Final(&sip, digest, sizeof(digest))))
            return 0;
        /* The digest is the hash value in little-endian byte order */
        for (v = 0, j = 0; j < sizeof(digest); j++)
            v |= (uint64_t)digest[j] << (8 * j);
        if (!TEST_uint64_t_eq(ossl_htable_oid_hash(&u, msg, i), v))
            return 0;
    }

    /* The integer form hashes the little-endian bytes */
    for (i = 0; i < sizeof(le); i++)
        le[i] = (unsigned char)(x >> (8 * i));
    return TEST_uint64_t_eq(ossl_htable_oid_hash_u64(&u, x),
               ossl_htable_oid_hash(&u, le, sizeof(le)))
        && TEST_uint64_t_ne(ossl_htable_oid_hash_u64(&u, x),
            ossl_htable_oid_hash_u64(&t, x));
}

/* ---- certificates for the scan ------------------------------------------ */

static X509 *new_cert(void)
{
    X509 *x = X509_new();

    if (!TEST_ptr(x))
        return NULL;
    if (!TEST_true(X509_set_version(x, X509_VERSION_3))) {
        X509_free(x);
        return NULL;
    }
    return x;
}

/* A built-in extension with a well-formed value the cache can parse */
static int add_known(X509 *x, int nid, const char *value)
{
    X509_EXTENSION *ex = X509V3_EXT_nconf_nid(NULL, NULL, nid, value);
    int ok;

    if (!TEST_ptr(ex))
        return 0;
    ok = TEST_true(X509_add_ext(x, ex, -1));
    X509_EXTENSION_free(ex);
    return ok;
}

/* An extension of any OID with an opaque value (DER NULL) */
static int add_raw(X509 *x, const ASN1_OBJECT *obj, int critical)
{
    static const unsigned char der_null[] = { 0x05, 0x00 };
    ASN1_OCTET_STRING *data = ASN1_OCTET_STRING_new();
    X509_EXTENSION *ex = NULL;
    int ok = 0;

    if (!TEST_ptr(data)
        || !TEST_true(ASN1_OCTET_STRING_set(data, der_null, sizeof(der_null)))
        || !TEST_ptr(ex = X509_EXTENSION_create_by_OBJ(NULL, obj, critical, data)))
        goto end;
    ok = TEST_true(X509_add_ext(x, ex, -1));
end:
    X509_EXTENSION_free(ex);
    ASN1_OCTET_STRING_free(data);
    return ok;
}

/* An unknown (NID_undef) extension under a private enterprise arc */
static int add_unknown(X509 *x, unsigned int n, int critical)
{
    char txt[64];
    ASN1_OBJECT *obj;
    int ok = 0;

    snprintf(txt, sizeof(txt), "1.3.6.1.4.1.99999.%u", n);
    if (!TEST_ptr(obj = OBJ_txt2obj(txt, 1)))
        return 0;
    if (TEST_int_eq(OBJ_obj2nid(obj), NID_undef))
        ok = add_raw(x, obj, critical);
    ASN1_OBJECT_free(obj);
    return ok;
}

/* Four standard extensions, two of them critical, as most certificates have */
static int add_typical(X509 *x)
{
    return add_known(x, NID_basic_constraints, "critical,CA:TRUE")
        && add_known(x, NID_key_usage, "critical,keyCertSign,cRLSign")
        && add_known(x, NID_ext_key_usage, "serverAuth")
        && add_known(x, NID_subject_alt_name, "DNS:example.com");
}

/*
 * Run the scan on |x| and check it sets exactly |expect|; then run the
 * library's cache on the same certificate and check its scan-owned flags
 * agree, EXFLAG_INVALID excepted where the cache sets it for a reason the
 * scan does not see (a repeated built-in extension fails X509_get_ext_d2i()).
 * The cache is computed once per certificate and never invalidated, so a
 * certificate goes through here once.
 */
static int check_scan(X509 *x, uint32_t expect)
{
    uint32_t flags = 0, lib, mask = SCAN_FLAGS;

    scan_ext_flags(x, &flags);
    if (!TEST_uint_eq(flags, expect))
        return 0;
    lib = X509_get_extension_flags(x);
    ERR_clear_error();
    if ((expect & EXFLAG_DUPLICATE) != 0)
        mask &= ~EXFLAG_INVALID;
    return TEST_uint_eq(lib & mask, expect & mask);
}

/* Build a fresh certificate with |build|(x, variant) and check its scan. */
static int check_built(int (*build)(X509 *x, int variant), int variant,
    uint32_t expect)
{
    X509 *x = new_cert();
    int ret = 0;

    if (x != NULL && build(x, variant) && check_scan(x, expect))
        ret = 1;
    X509_free(x);
    return ret;
}

/* ---- the scan as an API ---------------------------------------------- */

/* A common certificate sets nothing; the freshest CRL extension is flagged. */
static int build_common(X509 *x, int freshest)
{
    return add_typical(x)
        && add_raw(x, OBJ_nid2obj(NID_certificate_policies), 0)
        && add_raw(x, OBJ_nid2obj(NID_info_access), 0)
        && (!freshest || add_raw(x, OBJ_nid2obj(NID_freshest_crl), 0));
}

static int test_scan_typical(void)
{
    return check_built(build_common, 0, 0)
        && check_built(build_common, 1, EXFLAG_FRESHEST);
}

/* A repeated built-in extension is caught by the bitset. */
static int build_duplicate_known(X509 *x, int variant)
{
    return add_typical(x)
        && add_unknown(x, 1, 0)
        && add_known(x, NID_basic_constraints, "CA:FALSE");
}

static int test_scan_duplicate_known(void)
{
    return check_built(build_duplicate_known, 0, EXFLAG_DUPLICATE);
}

/*
 * Private extensions go through the table: fewer than the table has
 * buckets, exactly the frame pool, and twice that, so the chains and the
 * heap pool are both exercised. Distinct OIDs set nothing; a repeat of the
 * first as the last extension is a duplicate.
 */
static const size_t unknown_counts[] = {
    OID_BUCKETS - 1, SCAN_EXT_POOL, 2 * SCAN_EXT_POOL
};

static int build_unknowns(X509 *x, int variant)
{
    size_t i, n = unknown_counts[variant >> 1];

    for (i = 0; i < n; i++)
        if (!add_unknown(x, (unsigned int)i, 0))
            return 0;
    return (variant & 1) == 0 || add_unknown(x, 0, 0);
}

static int test_scan_unknown(int idx)
{
    TEST_info("%zu private extensions", unknown_counts[idx]);
    return check_built(build_unknowns, idx << 1, 0)
        && check_built(build_unknowns, (idx << 1) | 1, EXFLAG_DUPLICATE);
}

/* A repeated private extension among built-in ones. */
static int build_mixed(X509 *x, int repeat)
{
    return add_known(x, NID_basic_constraints, "critical,CA:TRUE")
        && add_unknown(x, 7, 0)
        && add_known(x, NID_key_usage, "critical,keyCertSign")
        && add_unknown(x, 8, 0)
        && add_known(x, NID_subject_alt_name, "DNS:example.com")
        && (!repeat || add_unknown(x, 7, 0));
}

static int test_scan_duplicate_unknown(void)
{
    return check_built(build_mixed, 0, 0)
        && check_built(build_mixed, 1, EXFLAG_DUPLICATE);
}

/*
 * A library context without a usable RAND, here one with only the null
 * provider, still yields a key for the table. The scan checks the private
 * extensions of such a context's certificates as it does anywhere else, and
 * as the library's scan does, instead of declaring them invalid.
 */
static int test_scan_no_rand(int repeat)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *nullprov = NULL;
    X509 *x = NULL;
    unsigned char buf[16];
    int ret = 0;

    /* Loading the null provider stops the default one from auto-loading */
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(nullprov = OSSL_PROVIDER_load(libctx, "null"))
        || !TEST_int_le(RAND_bytes_ex(libctx, buf, sizeof(buf), 0), 0))
        goto end;
    ERR_clear_error();
    if (!TEST_ptr(x = X509_new_ex(libctx, NULL))
        || !TEST_true(X509_set_version(x, X509_VERSION_3))
        || !build_mixed(x, repeat)
        || !check_scan(x, repeat ? EXFLAG_DUPLICATE : 0))
        goto end;
    ret = 1;
end:
    X509_free(x);
    OSSL_PROVIDER_unload(nullprov);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * OIDs whose encodings are prefixes of one another are distinct extensions,
 * and OBJ_cmp() alone tells them apart when they share a chain.
 */
static int build_prefixes(X509 *x, int variant)
{
    static const char *const txt[] = {
        "1.3.6.1.4.1.99999",
        "1.3.6.1.4.1.99999.1",
        "1.3.6.1.4.1.99999.1.1",
        "1.3.6.1.4.1.99999.1.2",
        "1.3.6.1.4.1.99999.1.1.1",
    };
    ASN1_OBJECT *obj;
    size_t i;
    int ok;

    for (i = 0; i < OSSL_NELEM(txt); i++) {
        if (!TEST_ptr(obj = OBJ_txt2obj(txt[i], 1)))
            return 0;
        ok = TEST_int_eq(OBJ_obj2nid(obj), NID_undef) && add_raw(x, obj, 0);
        ASN1_OBJECT_free(obj);
        if (!ok)
            return 0;
    }
    return 1;
}

static int test_scan_prefix_oids(void)
{
    return check_built(build_prefixes, 0, 0);
}

/*
 * An unsupported critical extension stops the scan: a duplicate behind it
 * is not reported, while a supported critical one (the two in
 * add_typical()) is passed over. The other way round the duplicate wins.
 */
static int build_critical(X509 *x, int dup_first)
{
    if (dup_first)
        return add_unknown(x, 3, 0)
            && add_unknown(x, 3, 0)
            && add_unknown(x, 4, 1);
    return add_typical(x)
        && add_unknown(x, 3, 1)
        && add_unknown(x, 3, 0);
}

static int test_scan_critical(void)
{
    return check_built(build_critical, 0, EXFLAG_CRITICAL)
        && check_built(build_critical, 1, EXFLAG_DUPLICATE);
}

/*
 * A NID registered at run time lies beyond the bitset and is deduplicated
 * through the table by encoding, like an unknown OID.
 */
static const char dynamic_oid[] = "1.3.6.1.4.1.99998.1";

static int build_dynamic(X509 *x, int repeat)
{
    ASN1_OBJECT *dyn = OBJ_txt2obj(dynamic_oid, 1); /* the registered object */

    return TEST_ptr(dyn)
        && TEST_int_ge(OBJ_obj2nid(dyn), NUM_NID)
        && add_typical(x)
        && add_raw(x, dyn, 0)
        && add_unknown(x, 5, 0)
        && (!repeat || add_raw(x, dyn, 0));
}

static int test_scan_dynamic_nid(void)
{
    int nid;

    if (!TEST_int_ne(nid = OBJ_create(dynamic_oid, "htableTestExt",
                         "htable test extension"),
            NID_undef)
        || !TEST_int_ge(nid, NUM_NID))
        return 0;
    return check_built(build_dynamic, 0, 0)
        && check_built(build_dynamic, 1, EXFLAG_DUPLICATE);
}

/*
 * A zero-length OID is invalid and stops the scan where it stands. Such an
 * extension cannot be added through the API (X509_add_ext() copies the
 * extension by encoding it, and an empty OBJECT IDENTIFIER does not encode),
 * so it is pushed onto the certificate's extension stack directly.
 */
static int build_zero_length(X509 *x, int variant)
{
    static const unsigned char der_null[] = { 0x05, 0x00 };
    ASN1_OBJECT *empty = NULL;
    ASN1_OCTET_STRING *data = NULL;
    X509_EXTENSION *ex = NULL;
    int ok = 0;

    if (!TEST_ptr(empty = ossl_asn1_object_new())
        || !TEST_size_t_eq(OBJ_length(empty), 0)
        || !TEST_ptr(data = ASN1_OCTET_STRING_new())
        || !TEST_true(ASN1_OCTET_STRING_set(data, der_null, sizeof(der_null)))
        || !add_unknown(x, 1, 0)
        || !TEST_ptr(ex = X509_EXTENSION_create_by_OBJ(NULL, empty, 0, data))
        || !TEST_true(sk_X509_EXTENSION_push(x->cert_info.extensions, ex)))
        goto end;
    ex = NULL; /* owned by the certificate now */
    ok = add_unknown(x, 1, 0) /* a duplicate the scan never reaches */
        && TEST_size_t_eq(
            OBJ_length(X509_EXTENSION_get_object(X509_get_ext(x, 1))), 0);
end:
    X509_EXTENSION_free(ex);
    ASN1_OCTET_STRING_free(data);
    ASN1_OBJECT_free(empty);
    return ok;
}

static int test_scan_zero_length_oid(void)
{
    return check_built(build_zero_length, 0, EXFLAG_INVALID);
}

/*
 * Hash flooding. An attacker who knows the key can pick OIDs that all share
 * a bucket; here the "known" key is all zeroes and the OIDs were chosen to
 * collide under it. On a table given that key every one of them lands in
 * one chain. On a table given a drawn key they spread like any other input,
 * and a certificate carrying them scans the same either way.
 */
#define FLOOD_OIDS 48

static ASN1_OBJECT *flood_oids[FLOOD_OIDS];

static int build_flood(X509 *x, int repeat)
{
    size_t i;

    for (i = 0; i < FLOOD_OIDS; i++)
        if (!add_raw(x, flood_oids[i], 0))
            return 0;
    return !repeat || add_raw(x, flood_oids[0], 0);
}

static size_t table_max_chain(const OSSL_HTABLE(oid) *t, size_t *used)
{
    size_t max_chain;

    chain_shape(t->buckets, OID_BUCKETS, used, &max_chain);
    return max_chain;
}

static int test_scan_flood(void)
{
    static const OSSL_HTABLE_KEY zero_key = { 0 };
    OSSL_HTABLE(oid) zero, salted;
    OID_ENTRY ents[FLOOD_OIDS];
    OSSL_HTABLE_KEY key;
    size_t i, n = 0, used;
    unsigned int cand;
    int ret = 0;

    memset(flood_oids, 0, sizeof(flood_oids));
    if (!TEST_true(ossl_rand_hash_salt(NULL, key, sizeof(key))))
        goto end;
    ossl_htable_oid_init(&zero, zero_key);
    ossl_htable_oid_init(&salted, key);

    /* Keep the candidates that hash to bucket 0 under the all-zero key */
    for (cand = 0; n < FLOOD_OIDS && cand < 100000; cand++) {
        char txt[64];
        ASN1_OBJECT *o;

        snprintf(txt, sizeof(txt), "1.3.6.1.4.1.99999.%u", cand);
        if (!TEST_ptr(o = OBJ_txt2obj(txt, 1)))
            goto end;
        if ((ossl_htable_oid_hash(&zero, OBJ_get0_data(o), OBJ_length(o))
                & ossl_htable_mask(&zero))
            == 0)
            flood_oids[n++] = o;
        else
            ASN1_OBJECT_free(o);
    }
    if (!TEST_size_t_eq(n, FLOOD_OIDS))
        goto end;

    /* Unsalted: one chain holding every OID */
    for (i = 0; i < n; i++) {
        ents[i].obj = flood_oids[i];
        ossl_queue_oid_init_elem(&ents[i]);
        ossl_htable_oid_add(&zero, &ents[i],
            ossl_htable_oid_hash(&zero, OBJ_get0_data(flood_oids[i]),
                OBJ_length(flood_oids[i])));
    }
    if (!TEST_size_t_eq(table_max_chain(&zero, &used), FLOOD_OIDS)
        || !TEST_size_t_eq(used, 1))
        goto end;

    /*
     * Salted: the chosen collisions do not carry over. 48 OIDs in 8
     * buckets: the longest chain is 6 on average and reaching even half of
     * them has odds below 1 in 10^12.
     */
    for (i = 0; i < n; i++) {
        ossl_htable_oid_del(&zero, &ents[i]);
        ossl_htable_oid_add(&salted, &ents[i],
            ossl_htable_oid_hash(&salted, OBJ_get0_data(flood_oids[i]),
                OBJ_length(flood_oids[i])));
    }
    if (!TEST_size_t_lt(table_max_chain(&salted, &used), FLOOD_OIDS / 2)
        || !TEST_size_t_gt(used, 1)
        || !TEST_true(ossl_htable_is_empty(&zero)))
        goto end;

    /* The scan of a certificate carrying the flood is unaffected by it */
    if (!check_built(build_flood, 0, 0)
        || !check_built(build_flood, 1, EXFLAG_DUPLICATE))
        goto end;

    ret = 1;
end:
    for (i = 0; i < OSSL_NELEM(flood_oids); i++)
        ASN1_OBJECT_free(flood_oids[i]);
    return ret;
}

/* Growable tables */

/* The bucket count a growable table has after holding at most |n| entries. */
static size_t dyn_expected_buckets(size_t n, unsigned int min_bits,
    unsigned int max_bits)
{
    size_t nb = (size_t)1 << min_bits;

    while (nb < n && nb < ((size_t)1 << max_bits))
        nb <<= 1;
    return nb;
}

#define DYN_N 1000

static int test_dyn_grow(void)
{
    OSSL_HTABLE(dyn) table;
    ENTRY *e = NULL, *p;
    size_t i, used, max_chain;
    int ret = 0;

    ossl_htable_dyn_init(&table);
    if (!TEST_ptr_eq(table.dyn_buckets, table.inline_buckets)
        || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table),
            (size_t)1 << DYN_MIN_BITS)
        || !TEST_true(ossl_htable_is_empty(&table))
        || !TEST_ptr(e = OPENSSL_malloc(DYN_N * sizeof(*e))))
        goto end;
    init_entries(e, DYN_N, 7);

    /* The buckets double as soon as the entries outnumber them */
    for (i = 0; i < DYN_N; i++) {
        ossl_htable_dyn_add(&table, &e[i], key_hash(e[i].key));
        if (!TEST_size_t_eq(ossl_htable_num(&table), i + 1)
            || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table),
                dyn_expected_buckets(i + 1, DYN_MIN_BITS, DYN_MAX_BITS))
            || !TEST_uint64_t_eq(ossl_htable_dyn_hash_of(&e[i]),
                key_hash(e[i].key)))
            goto end;
    }
    if (!TEST_ptr_ne(table.dyn_buckets, table.inline_buckets))
        goto end;

    /* Growing re-linked every entry under the hash it was added with */
    for (i = 0; i < DYN_N; i++) {
        OSSL_HTABLE_FIND(p, dyn, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            goto end;
    }
    chain_shape(table.dyn_buckets, ossl_htable_dyn_num_buckets(&table), &used,
        &max_chain);
    if (!TEST_size_t_le(max_chain, 8))
        goto end;

    /* Deleting never shrinks the buckets */
    for (i = 0; i < DYN_N; i += 2)
        ossl_htable_dyn_del(&table, &e[i]);
    if (!TEST_size_t_eq(ossl_htable_num(&table), DYN_N / 2)
        || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table),
            dyn_expected_buckets(DYN_N, DYN_MIN_BITS, DYN_MAX_BITS)))
        goto end;
    for (i = 0; i < DYN_N; i++) {
        OSSL_HTABLE_FIND(p, dyn, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, i % 2 == 0 ? NULL : &e[i]))
            goto end;
    }

    /* Cleanup gives back the grown buckets and leaves the table as new */
    ossl_htable_dyn_cleanup(&table);
    ret = TEST_ptr_eq(table.dyn_buckets, table.inline_buckets)
        && TEST_true(ossl_htable_is_empty(&table))
        && TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table),
            (size_t)1 << DYN_MIN_BITS);
end:
    ossl_htable_dyn_cleanup(&table);
    OPENSSL_free(e);
    return ret;
}

/* SipHash-2-4 of |x| as eight bytes, least significant first */
static uint64_t siphash_u64_ref(const unsigned char *key, uint64_t x)
{
    unsigned char b[8];
    size_t i;

    for (i = 0; i < sizeof(b); i++)
        b[i] = (unsigned char)(x >> (8 * i));
    return ossl_siphash24_u64(key, b, sizeof(b));
}

/*
 * The growable keyed table hashes under the key that _init() is given and
 * draws none of its own: SipHash-2-4 under that key, the same as a static
 * keyed table. Growing re-links the entries by their stored hashes, and
 * cleanup gives back the grown buckets but keeps the key.
 */
static int test_dyn_keyed(void)
{
    OSSL_HTABLE(dkey) table, other;
    OSSL_HTABLE_KEY key, key2;
    const unsigned char msg[] = "192.0.2.1:4433";
    ENTRY *e = NULL, *p;
    uint64_t h;
    size_t i;
    int ret = 0;

    for (i = 0; i < sizeof(key); i++) {
        key[i] = (unsigned char)(0x10 + i);
        key2[i] = (unsigned char)(0x80 + i);
    }
    ossl_htable_dkey_init(&table, key);
    ossl_htable_dkey_init(&other, key2);
    /* The table keeps a copy: changing the caller's buffer changes nothing */
    h = ossl_htable_dkey_hash(&table, msg, sizeof(msg) - 1);
    key[0] ^= 0xff;
    if (!TEST_uint64_t_eq(ossl_htable_dkey_hash(&table, msg, sizeof(msg) - 1),
            h))
        goto end;
    key[0] ^= 0xff;
    if (!TEST_ptr_ne(ossl_htable_dkey_key(&table), key)
        || !TEST_mem_eq(ossl_htable_dkey_key(&table), sizeof(key), key,
            sizeof(key))
        || !TEST_uint64_t_eq(h, ossl_siphash24_u64(key, msg, sizeof(msg) - 1))
        || !TEST_uint64_t_eq(ossl_htable_dkey_hash_u64(&table, 42),
            siphash_u64_ref(key, 42))
        /* Another key, another hash */
        || !TEST_uint64_t_ne(ossl_htable_dkey_hash(&other, msg, sizeof(msg) - 1),
            h)
        || !TEST_ptr_eq(table.dyn_buckets, table.inline_buckets)
        || !TEST_ptr(e = OPENSSL_malloc(DYN_N * sizeof(*e))))
        goto end;
    init_entries(e, DYN_N, 3);

    /* It grows as the plain growable table does */
    for (i = 0; i < DYN_N; i++)
        ossl_htable_dkey_add(&table, &e[i],
            ossl_htable_dkey_hash_u64(&table, e[i].key));
    if (!TEST_size_t_eq(ossl_htable_num(&table), DYN_N)
        || !TEST_size_t_eq(ossl_htable_dkey_num_buckets(&table),
            dyn_expected_buckets(DYN_N, DYN_MIN_BITS, DYN_MAX_BITS))
        || !TEST_mem_eq(ossl_htable_dkey_key(&table), sizeof(key), key,
            sizeof(key)))
        goto end;
    for (i = 0; i < DYN_N; i++) {
        OSSL_HTABLE_FIND(p, dkey, &table,
            ossl_htable_dkey_hash_u64(&table, e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            goto end;
    }

    /* Cleanup keeps the key, so the emptied table hashes as before */
    ossl_htable_dkey_cleanup(&table);
    ret = TEST_ptr_eq(table.dyn_buckets, table.inline_buckets)
        && TEST_true(ossl_htable_is_empty(&table))
        && TEST_mem_eq(ossl_htable_dkey_key(&table), sizeof(key), key,
            sizeof(key))
        && TEST_uint64_t_eq(ossl_htable_dkey_hash(&table, msg, sizeof(msg) - 1),
            h);
end:
    ossl_htable_dkey_cleanup(&table);
    ossl_htable_dkey_cleanup(&other);
    OPENSSL_free(e);
    return ret;
}

/* Past max_bits the table stops growing and its chains lengthen instead. */
static int test_dyn_max_bits(void)
{
    OSSL_HTABLE(cap) table;
    ENTRY e[64], *p;
    size_t i;
    int ret = 0;

    ossl_htable_cap_init(&table);
    init_entries(e, OSSL_NELEM(e), 1);
    for (i = 0; i < OSSL_NELEM(e); i++)
        ossl_htable_cap_add(&table, &e[i], key_hash(e[i].key));
    if (!TEST_size_t_eq(ossl_htable_cap_num_buckets(&table), 8)
        || !TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(e))
        || !TEST_true(ossl_htable_cap_reserve(&table, 1000))
        || !TEST_size_t_eq(ossl_htable_cap_num_buckets(&table), 8))
        goto end;
    for (i = 0; i < OSSL_NELEM(e); i++) {
        OSSL_HTABLE_FIND(p, cap, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            goto end;
    }
    ret = 1;
end:
    ossl_htable_cap_cleanup(&table);
    return ret;
}

/*
 * In a growable table FIND compares the stored hash before evaluating the
 * caller's condition; in a static table every element of the bucket reaches
 * the condition.
 */
static int cond_calls;

static int counted_eq(const ENTRY *p, uint64_t key)
{
    cond_calls++;
    return p->key == key;
}

static int test_dyn_hash_compare(void)
{
    OSSL_HTABLE(dyn) dyn;
    OSSL_HTABLE(ent) ent;
    ENTRY e[4], *p;
    uint64_t h;
    size_t i;
    int ret = 0;

    ossl_htable_dyn_init(&dyn);
    ossl_htable_ent_init(&ent);
    init_entries(e, OSSL_NELEM(e), 1);
    /* Four hashes that share bucket 1 in either table, all distinct */
    for (i = 0; i < OSSL_NELEM(e); i++) {
        ossl_htable_dyn_add(&dyn, &e[i], 1 + (uint64_t)i * 1024);
        ossl_htable_ent_add(&ent, &e[i], 1 + (uint64_t)i * 1024);
    }
    if (!TEST_size_t_eq(ossl_htable_dyn_num_buckets(&dyn), 4)
        || !TEST_ptr_eq(ossl_htable_dyn_head(&dyn, 1), &e[3]))
        goto end;

    /* e[0] is the tail of its chain: three hash mismatches, one compare */
    cond_calls = 0;
    OSSL_HTABLE_FIND(p, dyn, &dyn, 1, counted_eq(p, e[0].key));
    if (!TEST_ptr_eq(p, &e[0]) || !TEST_int_eq(cond_calls, 1))
        goto end;
    cond_calls = 0;
    OSSL_HTABLE_FIND(p, dyn, &dyn, 1 + 4096, counted_eq(p, e[0].key));
    if (!TEST_ptr_null(p) || !TEST_int_eq(cond_calls, 0))
        goto end;

    /* A matching hash with a different key still misses */
    cond_calls = 0;
    OSSL_HTABLE_FIND(p, dyn, &dyn, 1 + 1024, counted_eq(p, e[0].key));
    if (!TEST_ptr_null(p) || !TEST_int_eq(cond_calls, 1))
        goto end;

    cond_calls = 0;
    OSSL_HTABLE_FIND(p, ent, &ent, 1, counted_eq(p, e[0].key));
    if (!TEST_ptr_eq(p, &e[0]) || !TEST_int_eq(cond_calls, 4))
        goto end;

    /* |hash| is evaluated once, however long the chain is */
    h = 1;
    OSSL_HTABLE_FIND(p, dyn, &dyn, h++, p->key == e[0].key);
    if (!TEST_ptr_eq(p, &e[0]) || !TEST_uint64_t_eq(h, 2))
        goto end;
    ret = 1;
end:
    ossl_htable_dyn_cleanup(&dyn);
    return ret;
}

/*
 * In a growable table the promotion also replaces the hash that the element
 * is stored under, which FIND compares and growing re-links by.
 */
static int test_dyn_ruc(void)
{
    OSSL_HTABLE(dyn) table;
    ENTRY e[3], *p;
    size_t i;
    int ret = 0;

    ossl_htable_dyn_init(&table);
    init_entries(e, OSSL_NELEM(e), 1);
    for (i = 0; i < OSSL_NELEM(e); i++)
        ossl_htable_dyn_add(&table, &e[i], 5);

    /* Under its own hash: to the head of the bucket */
    ossl_htable_dyn_ruc(&table, &e[0], 5);
    if (!TEST_ptr_eq(ossl_htable_dyn_head(&table, 5), &e[0])
        || !TEST_ptr_eq(ossl_queue_dyn_next(&e[0]), &e[2])
        || !TEST_uint64_t_eq(ossl_htable_dyn_hash_of(&e[0]), 5)
        || !TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(e)))
        goto end;

    /* Under another hash of the same bucket: found under that one only */
    ossl_htable_dyn_ruc(&table, &e[1], 9);
    if (!TEST_ptr_eq(ossl_htable_dyn_bucket(&table, 9),
            ossl_htable_dyn_bucket(&table, 5))
        || !TEST_ptr_eq(ossl_htable_dyn_head(&table, 9), &e[1])
        || !TEST_uint64_t_eq(ossl_htable_dyn_hash_of(&e[1]), 9)
        || !TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(e)))
        goto end;
    OSSL_HTABLE_FIND(p, dyn, &table, 9, p->key == e[1].key);
    if (!TEST_ptr_eq(p, &e[1]))
        goto end;
    OSSL_HTABLE_FIND(p, dyn, &table, 5, p->key == e[1].key);
    if (!TEST_ptr_null(p))
        goto end;

    /* Growing re-links it by the hash it was promoted under */
    if (!TEST_true(ossl_htable_dyn_reserve(&table, 64))
        || !TEST_ptr_ne(ossl_htable_dyn_bucket(&table, 9),
            ossl_htable_dyn_bucket(&table, 5))
        || !TEST_ptr_eq(ossl_htable_dyn_head(&table, 9), &e[1]))
        goto end;
    ret = 1;
end:
    ossl_htable_dyn_cleanup(&table);
    return ret;
}

static int test_dyn_reserve(void)
{
    OSSL_HTABLE(dyn) table;
    ENTRY e[3], *p;
    size_t i;
    int ret = 0;

    ossl_htable_dyn_init(&table);
    init_entries(e, OSSL_NELEM(e), 1);
    for (i = 0; i < OSSL_NELEM(e); i++)
        ossl_htable_dyn_add(&table, &e[i], key_hash(e[i].key));

    /* Fewer than there are buckets: nothing to do */
    if (!TEST_true(ossl_htable_dyn_reserve(&table, 2))
        || !TEST_ptr_eq(table.dyn_buckets, table.inline_buckets)
        /* As many as there are buckets: nothing to do either */
        || !TEST_true(ossl_htable_dyn_reserve(&table, (size_t)1 << DYN_MIN_BITS))
        || !TEST_ptr_eq(table.dyn_buckets, table.inline_buckets)
        /* Up to the next power of two, entries carried over */
        || !TEST_true(ossl_htable_dyn_reserve(&table, 100))
        || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table), 128)
        /* A power of two is its own bucket count; one more is the next */
        || !TEST_true(ossl_htable_dyn_reserve(&table, 128))
        || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table), 128)
        || !TEST_true(ossl_htable_dyn_reserve(&table, 129))
        || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table), 256)
        /* Bounded by max_bits */
        || !TEST_true(ossl_htable_dyn_reserve(&table, 100000))
        || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table),
            (size_t)1 << DYN_MAX_BITS))
        goto end;
    for (i = 0; i < OSSL_NELEM(e); i++) {
        OSSL_HTABLE_FIND(p, dyn, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            goto end;
    }
    ret = 1;
end:
    ossl_htable_dyn_cleanup(&table);
    return ret;
}

/* Allocation failure while growing: the table carries on with its buckets. */
static CRYPTO_malloc_fn sv_malloc;
static CRYPTO_realloc_fn sv_realloc;
static CRYPTO_free_fn sv_free;
static int fail_mallocs;

static void *failing_malloc(size_t num, const char *file, int line)
{
    if (fail_mallocs)
        return NULL;
    return sv_malloc(num, file, line);
}

static int test_dyn_grow_failure(void)
{
    OSSL_HTABLE(dyn) table;
    ENTRY e[16], *p;
    size_t i;
    int wrapped = 0, ret = 0;

    /*
     * The library lets its allocator be replaced only until the default one
     * has been used, which the test framework prevents by installing its
     * own (mfail) first. Without that one, as with
     * OPENSSL_TEST_MFAIL_DISABLE=1, there is nothing that may be wrapped.
     */
    if (!mfail_is_installed())
        return TEST_skip("needs the mfail allocator, which is not installed");

    ossl_htable_dyn_init(&table);
    init_entries(e, OSSL_NELEM(e), 1);
    CRYPTO_get_mem_functions(&sv_malloc, &sv_realloc, &sv_free);
    if (!TEST_true(CRYPTO_set_mem_functions(failing_malloc, sv_realloc,
            sv_free)))
        goto end;
    wrapped = 1;

    fail_mallocs = 1;
    for (i = 0; i < 8; i++)
        ossl_htable_dyn_add(&table, &e[i], key_hash(e[i].key));
    if (!TEST_false(ossl_htable_dyn_reserve(&table, 64)))
        goto end;
    fail_mallocs = 0;
    if (!TEST_ptr_eq(table.dyn_buckets, table.inline_buckets)
        || !TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table),
            (size_t)1 << DYN_MIN_BITS)
        || !TEST_size_t_eq(ossl_htable_num(&table), 8))
        goto end;
    for (i = 0; i < 8; i++) {
        OSSL_HTABLE_FIND(p, dyn, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            goto end;
    }

    /* An add whose grow fails still adds, and raises no error */
    ERR_clear_error();
    fail_mallocs = 1;
    ossl_htable_dyn_add(&table, &e[8], key_hash(e[8].key));
    fail_mallocs = 0;
    if (!TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table), (size_t)1 << DYN_MIN_BITS)
        || !TEST_size_t_eq(ossl_htable_num(&table), 9)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    /* The next add grows by one doubling, not to fit every entry */
    ossl_htable_dyn_add(&table, &e[9], key_hash(e[9].key));
    if (!TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table), (size_t)2 << DYN_MIN_BITS))
        goto end;
    for (i = 10; i < OSSL_NELEM(e); i++)
        ossl_htable_dyn_add(&table, &e[i], key_hash(e[i].key));
    if (!TEST_size_t_eq(ossl_htable_dyn_num_buckets(&table), 16))
        goto end;
    for (i = 0; i < OSSL_NELEM(e); i++) {
        OSSL_HTABLE_FIND(p, dyn, &table, key_hash(e[i].key), p->key == e[i].key);
        if (!TEST_ptr_eq(p, &e[i]))
            goto end;
    }
    ret = 1;
end:
    fail_mallocs = 0;
    if (wrapped
        && !TEST_true(CRYPTO_set_mem_functions(sv_malloc, sv_realloc, sv_free)))
        ret = 0;
    ossl_htable_dyn_cleanup(&table);
    return ret;
}

/*
 * Cleanup neither visits nor unlinks the elements. They may be gone by the
 * time it runs, as the objects of an X509_STORE are. One that is kept still
 * has the link it had in the table, into buckets that were freed, which
 * init_elem clears before the element is added again.
 */
static int test_dyn_cleanup(void)
{
    OSSL_HTABLE(dyn) table;
    ENTRY *e[64], keep[8], *p;
    size_t i;
    int ret = 0;

    memset(e, 0, sizeof(e));
    ossl_htable_dyn_init(&table);
    for (i = 0; i < OSSL_NELEM(e); i++) {
        /* Zeroed, so the links need no init_elem */
        if (!TEST_ptr(e[i] = OPENSSL_zalloc(sizeof(*e[i]))))
            goto end;
        e[i]->key = i;
        ossl_htable_dyn_add(&table, e[i], key_hash(i));
    }
    if (!TEST_ptr_ne(table.dyn_buckets, table.inline_buckets))
        goto end;

    /* Freed while in the table: cleanup has no business with them */
    for (i = 0; i < OSSL_NELEM(e); i++) {
        OPENSSL_free(e[i]);
        e[i] = NULL;
    }
    ossl_htable_dyn_cleanup(&table);
    /* A second cleanup finds nothing left to free */
    ossl_htable_dyn_cleanup(&table);

    /* Kept across a cleanup of grown buckets: their links are stale */
    ossl_htable_dyn_init(&table);
    init_entries(keep, OSSL_NELEM(keep), 1);
    for (i = 0; i < OSSL_NELEM(keep); i++)
        ossl_htable_dyn_add(&table, &keep[i], key_hash(keep[i].key));
    if (!TEST_ptr_ne(table.dyn_buckets, table.inline_buckets))
        goto end;
    ossl_htable_dyn_cleanup(&table);

    /* Cleared, they go into the table again once it is initialised again */
    ossl_htable_dyn_init(&table);
    for (i = 0; i < OSSL_NELEM(keep); i++) {
        ossl_queue_dyn_init_elem(&keep[i]);
        ossl_htable_dyn_add(&table, &keep[i], key_hash(keep[i].key));
    }
    if (!TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(keep)))
        goto end;
    for (i = 0; i < OSSL_NELEM(keep); i++) {
        OSSL_HTABLE_FIND(p, dyn, &table, key_hash(keep[i].key),
            p->key == keep[i].key);
        if (!TEST_ptr_eq(p, &keep[i]))
            goto end;
    }
    ret = 1;
end:
    for (i = 0; i < OSSL_NELEM(e); i++)
        OPENSSL_free(e[i]);
    ossl_htable_dyn_cleanup(&table);
    return ret;
}

static void dyn_del_visited(ENTRY *el, void *arg)
{
    el->visits++;
    ossl_htable_dyn_del(arg, el);
}

/* doall visits every entry once, across grown buckets, and may delete it. */
static int test_dyn_doall_del(void)
{
    OSSL_HTABLE(dyn) table;
    ENTRY e[100];
    size_t i;
    int ret = 0;

    ossl_htable_dyn_init(&table);
    init_entries(e, OSSL_NELEM(e), 3);
    for (i = 0; i < OSSL_NELEM(e); i++)
        ossl_htable_dyn_add(&table, &e[i], key_hash(e[i].key));
    ossl_htable_dyn_doall_arg(&table, dyn_del_visited, &table);
    if (!TEST_true(ossl_htable_is_empty(&table)))
        goto end;
    for (i = 0; i < OSSL_NELEM(e); i++)
        if (!TEST_int_eq(e[i].visits, 1)
            || !TEST_false(ossl_queue_dyn_hashed(&e[i])))
            goto end;
    ret = 1;
end:
    ossl_htable_dyn_cleanup(&table);
    return ret;
}

/* The reader macros see what _add_rcu() published, newest first. */
static int test_rcu_add_find(void)
{
    OSSL_HTABLE(pub) table;
    ENTRY e[64], *p;
    size_t i, n;

    ossl_htable_pub_init(&table);
    memset(e, 0, sizeof(e));

    for (i = 0; i < OSSL_NELEM(e); i++) {
        e[i].key = i;
        /* Not there until it is published */
        OSSL_HTABLE_FIND_RCU(p, pub, &table, key_hash(i), p->key == i);
        if (!TEST_ptr_null(p))
            return 0;
        ossl_htable_pub_add_rcu(&table, &e[i], key_hash(i));
        OSSL_HTABLE_FIND_RCU(p, pub, &table, key_hash(i), p->key == i);
        if (!TEST_ptr_eq(p, &e[i]))
            return 0;
    }
    if (!TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(e)))
        return 0;

    /* The locked and the lock-free views of a chain agree */
    for (i = 0; i < OSSL_NELEM(e); i++) {
        OSSL_HTABLE_FIND(p, pub, &table, key_hash(i), p->key == i);
        if (!TEST_ptr_eq(p, &e[i]))
            return 0;
    }
    n = 0;
    for (i = 0; i < ossl_htable_num_buckets(&table); i++)
        OSSL_HTABLE_FOREACH_RCU (p, pub, &table, i)
            n++;
    if (!TEST_size_t_eq(n, OSSL_NELEM(e)))
        return 0;

    /* A published element is an ordinary one to the writer side */
    ossl_htable_pub_del(&table, &e[0]);
    OSSL_HTABLE_FIND_RCU(p, pub, &table, key_hash(0), p->key == 0);
    return TEST_ptr_null(p)
        && TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(e) - 1);
}

/*
 * _del_rcu() hides an element from new readers, and leaves the element its
 * way onward for the readers that stand on it.
 */
static int test_rcu_del(void)
{
    static const size_t left[] = { 6, 5, 2, 1 };
    OSSL_HTABLE(rem) table;
    OSSL_QUEUE *bucket;
    ENTRY e[8], *p, *last;
    size_t i, n;

    ossl_htable_rem_init(&table);
    memset(e, 0, sizeof(e));
    /* One chain, newest first: e[7], e[6], ... e[0] */
    for (i = 0; i < OSSL_NELEM(e); i++) {
        e[i].key = i;
        ossl_htable_rem_add_rcu(&table, &e[i], 0);
    }
    bucket = ossl_htable_rem_bucket(&table, 0);

    /* From the middle: a reader standing on e[4] still goes on to e[3] */
    ossl_htable_rem_del_rcu(&table, &e[4]);
    if (!TEST_false(ossl_queue_rem_hashed(&e[4]))
        || !TEST_ptr_eq(ossl_htable_rem_next_rcu(&e[4]), &e[3])
        || !TEST_ptr_eq(ossl_htable_rem_next_rcu(&e[5]), &e[3])
        || !TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(e) - 1))
        return 0;
    /* Then its neighbour: that reader gets to e[2], by way of e[3] */
    ossl_htable_rem_del_rcu(&table, &e[3]);
    if (!TEST_ptr_eq(ossl_htable_rem_next_rcu(&e[4]), &e[3])
        || !TEST_ptr_eq(ossl_htable_rem_next_rcu(&e[3]), &e[2])
        || !TEST_ptr_eq(ossl_htable_rem_next_rcu(&e[5]), &e[2]))
        return 0;
    /* The head and the tail */
    ossl_htable_rem_del_rcu(&table, &e[7]);
    ossl_htable_rem_del_rcu(&table, &e[0]);
    if (!TEST_ptr_eq(ossl_htable_rem_head_rcu(&table, 0), &e[6])
        || !TEST_ptr_eq(ossl_htable_rem_next_rcu(&e[7]), &e[6])
        || !TEST_ptr_null(ossl_htable_rem_next_rcu(&e[1]))
        || !TEST_ptr_null(ossl_htable_rem_next_rcu(&e[0]))
        || !TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(left)))
        return 0;

    /* What is left, to a reader and, back links included, to the writer */
    n = 0;
    OSSL_HTABLE_FOREACH_RCU (p, rem, &table, 0) {
        if (!TEST_size_t_lt(n, OSSL_NELEM(left))
            || !TEST_ptr_eq(p, &e[left[n]]))
            return 0;
        n++;
    }
    if (!TEST_size_t_eq(n, OSSL_NELEM(left)))
        return 0;
    n = 0;
    last = NULL;
    OSSL_HTABLE_FOREACH (p, rem, &table, 0) {
        if (!TEST_size_t_lt(n, OSSL_NELEM(left))
            || !TEST_ptr_eq(p, &e[left[n]])
            || !TEST_ptr_eq(ossl_queue_rem_prev(bucket, p), last))
            return 0;
        last = p;
        n++;
    }
    for (i = 0; i < OSSL_NELEM(e); i++) {
        OSSL_HTABLE_FIND_RCU(p, rem, &table, 0, p->key == i);
        if (!TEST_ptr_eq(p, ossl_queue_rem_hashed(&e[i]) ? &e[i] : NULL))
            return 0;
    }

    /* With no reader about, a removed element can go straight back in */
    ossl_htable_rem_add_rcu(&table, &e[4], 0);
    if (!TEST_ptr_eq(ossl_htable_rem_head_rcu(&table, 0), &e[4])
        || !TEST_ptr_eq(ossl_htable_rem_next_rcu(&e[4]), &e[6])
        || !TEST_size_t_eq(ossl_htable_num(&table), OSSL_NELEM(left) + 1))
        return 0;

    /* The last one out leaves an empty bucket */
    for (i = 0; i < OSSL_NELEM(e); i++)
        if (ossl_queue_rem_hashed(&e[i]))
            ossl_htable_rem_del_rcu(&table, &e[i]);
    return TEST_ptr_null(ossl_htable_rem_head_rcu(&table, 0))
        && TEST_true(ossl_queue_empty(bucket))
        && TEST_true(ossl_htable_is_empty(&table));
}

#ifdef HTABLE_TEST_THREADS
/*
 * The two orders of a reader's loads, and the uses that need each.
 *
 * A reader loads the head of a bucket and then one link after another. A
 * load with OSSL_RCU_CONSUME orders what the reader gets to through the
 * pointer it loaded and nothing else: the element and the rest of the chain
 * are as the writer left them before it stored the pointer. A load with
 * OSSL_RCU_ACQUIRE orders everything that the writer wrote before that
 * store, wherever it wrote it: a count, a flag, another table.
 *
 * The table has one set of readers, OSSL_HTABLE_FIND_RCU and
 * OSSL_HTABLE_FOREACH_RCU and the functions under them, and they load with
 * an acquire. It is the stronger order, so it serves both kinds of use, and
 * every test below is a use of one kind or the other, written with those
 * readers:
 *
 * - The uses that need the consume only. A reader looks an element up and
 *   goes by what it reads in the element. Most uses are of this kind, and
 *   so are test_rcu_threads, test_rcu_del_threads,
 *   test_rcu_del_reuse_threads and test_rcu_del_fast_lock_threads.
 *
 * - The uses that need the acquire. To a reader, finding an element, or no
 *   longer finding it, means something that is not read through the element:
 *   that the element is in another table as well, or that the writer has
 *   announced it somewhere. These are test_rcu_order_threads,
 *   test_rcu_del_order_threads and test_rcu_del_move_threads. What they
 *   catch is a reader that orders less than an acquire, and they catch it on
 *   a CPU that runs loads out of order, in an optimised build. On a CPU that
 *   orders every load, as x86 does, they pass with any load.
 *
 * The uses of the first kind are the ones that could gain from readers that
 * load with a consume, if the table had them: on a CPU where an acquire is
 * more than a plain load they would be cheaper, and on AArch64, for one, it
 * is ldar in place of ldr. That also takes a build in which a consume is a
 * plain load. There is none today: the compilers make an acquire of a
 * consume, and the builds without the compiler's builtins do not tell the
 * two orders apart. The comment of each such test says that it is one.
 */

/*
 * One writer publishes elements while readers look them up without a lock.
 * A reader must find every key below the count the writer has announced,
 * and whatever it finds must be completely initialised.
 *
 * This is the use that needs no ordering beyond the element: the readers
 * rely on the elements they find and on nothing else. The count, which is
 * not reached through the table, is announced with an atomic that has an
 * ordering of its own. A consume would be enough here, so this is a use
 * that could gain from readers that load with one.
 */
#define RCU_ELEMS 20000
#define RCU_READERS 4

static OSSL_HTABLE(pub) rcu_table;
static ENTRY *rcu_elems;
static CRYPTO_RWLOCK *rcu_count_lock;
static int rcu_published;
static int rcu_reader_errors;

static void rcu_reader_fn(void)
{
    ENTRY *p;
    int n = 0, i, errs = 0;

    while (n < RCU_ELEMS) {
        if (!CRYPTO_atomic_load_int(&rcu_published, &n, rcu_count_lock)) {
            errs++;
            break;
        }
        /* Announced keys: the newest, the oldest and a few in between */
        for (i = n - 1; i >= 0; i -= 1 + n / 8) {
            OSSL_HTABLE_FIND_RCU(p, pub, &rcu_table, key_hash(i),
                p->key == (uint64_t)i);
            if (p == NULL || p->visits != i + 1)
                errs++;
        }
        /* Keys being added right now: found or not, but never half done */
        for (i = n; i < n + 8 && i < RCU_ELEMS; i++) {
            OSSL_HTABLE_FIND_RCU(p, pub, &rcu_table, key_hash(i),
                p->key == (uint64_t)i);
            if (p != NULL && p->visits != i + 1)
                errs++;
        }
    }
    if (errs != 0) {
        int dummy;

        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
    }
}

static int test_rcu_threads(void)
{
    thread_t readers[RCU_READERS];
    int i, started = 0, ret = 0, errs = -1;

    rcu_published = 0;
    rcu_reader_errors = 0;
    ossl_htable_pub_init(&rcu_table);
    rcu_elems = OPENSSL_calloc(RCU_ELEMS, sizeof(*rcu_elems));
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(rcu_elems) || !TEST_ptr(rcu_count_lock))
        goto end;

    for (; started < RCU_READERS; started++)
        if (!TEST_true(run_thread(&readers[started], rcu_reader_fn)))
            break;

    for (i = 0; i < RCU_ELEMS; i++) {
        /* Complete the element, then publish it */
        rcu_elems[i].visits = i + 1;
        rcu_elems[i].key = (uint64_t)i;
        ossl_htable_pub_add_rcu(&rcu_table, &rcu_elems[i], key_hash(i));
        if (!CRYPTO_atomic_store_int(&rcu_published, i + 1, rcu_count_lock))
            break;
    }
    /* Let the readers finish even if the writer gave up */
    (void)CRYPTO_atomic_store_int(&rcu_published, RCU_ELEMS, rcu_count_lock);

    ret = TEST_int_eq(i, RCU_ELEMS) && TEST_int_eq(started, RCU_READERS);
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;
end:
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    OPENSSL_free(rcu_elems);
    return ret;
}

/*
 * The use of an insert-only table that does need ordering. The writer adds
 * every element to |order_fst| first and to |order_snd| second, and the
 * readers take that for granted: an element that they find in the second
 * table has to be in the first. That is not something they read through the
 * element, so it holds only because the reader macros load with an acquire:
 * finding the element there shows a reader everything the writer did before
 * it added it there. A consume would not do.
 *
 * |order_hint| only tells the readers where the writer is, so that they look
 * at the elements while these are being added. It is stored and loaded with
 * no ordering at all.
 */
#define ORDER_ELEMS 400000

static OSSL_HTABLE(fst) order_fst;
static OSSL_HTABLE(snd) order_snd;
static ORDER_ENTRY *order_elems;
static TSAN_QUALIFIER int order_hint;

static void rcu_order_reader_fn(void)
{
    ORDER_ENTRY *p, *q;
    int n = 0, i, errs = 0;

    while (n < ORDER_ELEMS) {
        n = tsan_load(&order_hint);
        /* The element that is being added, and the one after it */
        for (i = n; i < n + 2 && i < ORDER_ELEMS; i++) {
            OSSL_HTABLE_FIND_RCU(p, snd, &order_snd, key_hash(i),
                p->key == (uint64_t)i);
            if (p == NULL)
                continue;
            OSSL_HTABLE_FIND_RCU(q, fst, &order_fst, key_hash(i),
                q->key == (uint64_t)i);
            if (q != p || p->visits != i + 1)
                errs++;
        }
    }
    if (errs != 0) {
        int dummy;

        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
    }
}

static int test_rcu_order_threads(void)
{
    thread_t readers[RCU_READERS];
    ORDER_ENTRY *p;
    int i, started = 0, ret = 0, errs = -1;

    rcu_reader_errors = 0;
    tsan_store(&order_hint, 0);
    ossl_htable_fst_init(&order_fst);
    ossl_htable_snd_init(&order_snd);
    order_elems = OPENSSL_calloc(ORDER_ELEMS, sizeof(*order_elems));
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(order_elems) || !TEST_ptr(rcu_count_lock))
        goto end;

    for (; started < RCU_READERS; started++)
        if (!TEST_true(run_thread(&readers[started], rcu_order_reader_fn)))
            break;

    for (i = 0; i < ORDER_ELEMS; i++) {
        order_elems[i].visits = i + 1;
        order_elems[i].key = (uint64_t)i;
        /* The order that the readers rely on */
        ossl_htable_fst_add_rcu(&order_fst, &order_elems[i], key_hash(i));
        ossl_htable_snd_add_rcu(&order_snd, &order_elems[i], key_hash(i));
        tsan_store(&order_hint, i + 1);
    }

    ret = TEST_int_eq(started, RCU_READERS);
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;
    /* The writer's own view of both tables */
    for (i = 0; ret && i < ORDER_ELEMS; i += 1 + ORDER_ELEMS / 64) {
        OSSL_HTABLE_FIND(p, snd, &order_snd, key_hash(i),
            p->key == (uint64_t)i);
        if (!TEST_ptr_eq(p, &order_elems[i]))
            ret = 0;
        OSSL_HTABLE_FIND(p, fst, &order_fst, key_hash(i),
            p->key == (uint64_t)i);
        if (!TEST_ptr_eq(p, &order_elems[i]))
            ret = 0;
    }
end:
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    OPENSSL_free(order_elems);
    return ret;
}

/*
 * The uses of a table with removal that need no ordering beyond the element,
 * of which this is the first: the readers look elements up and use them, and
 * to miss one means nothing more to them. A consume would be enough for
 * these, so they are uses that could gain from readers that load with one.
 *
 * One writer adds elements and takes others out again, freeing them through
 * the RCU lock, while readers walk the table inside its read side. The
 * elements that stay were added first and so end their chains, behind the
 * ones that come and go: a reader must get to each of them whatever is taken
 * out under it on the way, and must never come across a freed element.
 */
#define RCU_DEL_STABLE 64
#define RCU_DEL_CHURN 64
#define RCU_DEL_ROUNDS 20000
#define RCU_DEL_SYNC 8
/*
 * A writer that waits for grace periods stops after this long with fewer
 * rounds done. A grace period lasts until every reader has left the read
 * side, and a reader that is not running leaves it a time slice later, which
 * is most rounds on a machine with fewer processors than the test has
 * threads.
 */
#define RCU_MAX_MS 2000

static OSSL_HTABLE(rem) rcu_rem_table;
static CRYPTO_RCU_LOCK *rcu_del_lock;
static ENTRY rcu_del_stable[RCU_DEL_STABLE];
static int rcu_del_stop;
static int rcu_del_freed;

/* Called by ossl_synchronize_rcu(), and so by the writer */
static void rcu_del_free(void *data)
{
    ENTRY *e = data;

    /* No element in the table has this: see the reader */
    e->visits = 0;
    OPENSSL_free(e);
    rcu_del_freed++;
}

static void rcu_del_reader_fn(void)
{
    ENTRY *p;
    int stop = 0, errs = 0, i;

    while (!stop && errs == 0) {
        if (!ossl_rcu_read_lock(rcu_del_lock)) {
            errs++;
            break;
        }
        for (i = 0; i < RCU_DEL_STABLE; i++) {
            OSSL_HTABLE_FIND_RCU(p, rem, &rcu_rem_table, key_hash(i),
                p->key == (uint64_t)i);
            if (p != &rcu_del_stable[i])
                errs++;
        }
        ossl_rcu_read_unlock(rcu_del_lock);

        if (!ossl_rcu_read_lock(rcu_del_lock)) {
            errs++;
            break;
        }
        /* In the table or just out of it, an element is whole */
        for (i = 0; i < (int)REM_BUCKETS; i++)
            OSSL_HTABLE_FOREACH_RCU (p, rem, &rcu_rem_table, i)
                if (p->visits != (int)p->key + 1)
                    errs++;
        ossl_rcu_read_unlock(rcu_del_lock);

        if (!CRYPTO_atomic_load_int(&rcu_del_stop, &stop, rcu_count_lock))
            errs++;
    }
    if (errs != 0) {
        int dummy;

        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
    }
}

static OSSL_TIME rcu_writer_deadline(void)
{
    return ossl_time_add(ossl_time_now(), ossl_ms2time(RCU_MAX_MS));
}

static int rcu_writer_time_is_up(OSSL_TIME deadline)
{
    return ossl_time_compare(ossl_time_now(), deadline) >= 0;
}

/* Take |e| out of the table and have it freed after a grace period */
static int rcu_del_retire(ENTRY *e)
{
    CRYPTO_RCU_CB_ITEM *item = ossl_rcu_cb_item_new();

    if (!TEST_ptr(item))
        return 0;
    ossl_rcu_write_lock(rcu_del_lock);
    ossl_htable_rem_del_rcu(&rcu_rem_table, e);
    ossl_rcu_call(rcu_del_lock, item, rcu_del_free, e);
    ossl_rcu_write_unlock(rcu_del_lock);
    return 1;
}

static int test_rcu_del_threads(void)
{
    thread_t readers[RCU_READERS];
    ENTRY *churn[RCU_DEL_CHURN] = { NULL }, *e, *p;
    OSSL_TIME deadline;
    int i, slot, started = 0, allocated = 0, failed = 0, ret = 0, errs = -1;

    rcu_del_stop = 0;
    rcu_del_freed = 0;
    rcu_reader_errors = 0;
    ossl_htable_rem_init(&rcu_rem_table);
    memset(rcu_del_stable, 0, sizeof(rcu_del_stable));
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    rcu_del_lock = ossl_rcu_lock_new(1, NULL);
    if (!TEST_ptr(rcu_count_lock) || !TEST_ptr(rcu_del_lock))
        goto end;

    for (i = 0; i < RCU_DEL_STABLE; i++) {
        rcu_del_stable[i].key = (uint64_t)i;
        rcu_del_stable[i].visits = i + 1;
        ossl_htable_rem_add_rcu(&rcu_rem_table, &rcu_del_stable[i], key_hash(i));
    }

    for (; started < RCU_READERS; started++)
        if (!TEST_true(run_thread(&readers[started], rcu_del_reader_fn)))
            break;

    deadline = rcu_writer_deadline();
    for (i = 0; i < RCU_DEL_ROUNDS && !rcu_writer_time_is_up(deadline); i++) {
        /* Any of the elements that come and go makes room for a new one */
        slot = (int)(key_hash(i) % RCU_DEL_CHURN);
        if (churn[slot] != NULL && !rcu_del_retire(churn[slot])) {
            failed = 1;
            break;
        }
        churn[slot] = NULL;
        if (!TEST_ptr(e = OPENSSL_zalloc(sizeof(*e)))) {
            failed = 1;
            break;
        }
        allocated++;
        e->key = (uint64_t)RCU_DEL_STABLE + i;
        e->visits = (int)e->key + 1;
        ossl_rcu_write_lock(rcu_del_lock);
        ossl_htable_rem_add_rcu(&rcu_rem_table, e, key_hash(e->key));
        ossl_rcu_write_unlock(rcu_del_lock);
        churn[slot] = e;
        /* The grace period; not under the write lock, which it takes */
        if (i % RCU_DEL_SYNC == 0)
            ossl_synchronize_rcu(rcu_del_lock);
    }
    ret = !failed && TEST_int_eq(started, RCU_READERS);

    (void)CRYPTO_atomic_store_int(&rcu_del_stop, 1, rcu_count_lock);
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;

    for (slot = 0; slot < RCU_DEL_CHURN; slot++)
        if (churn[slot] != NULL && !rcu_del_retire(churn[slot])) {
            /* Not out of the table, but no reader is left to mind */
            OPENSSL_free(churn[slot]);
            rcu_del_freed++;
            ret = 0;
        }
    ossl_synchronize_rcu(rcu_del_lock);
    if (!TEST_int_eq(rcu_del_freed, allocated))
        ret = 0;
    /* The writer's own view: the elements that stayed, and only those */
    if (ret) {
        if (!TEST_size_t_eq(ossl_htable_num(&rcu_rem_table), RCU_DEL_STABLE))
            ret = 0;
        for (i = 0; i < RCU_DEL_STABLE; i++) {
            OSSL_HTABLE_FIND(p, rem, &rcu_rem_table, key_hash(i),
                p->key == (uint64_t)i);
            if (!TEST_ptr_eq(p, &rcu_del_stable[i]))
                ret = 0;
        }
    }
end:
    if (rcu_del_lock != NULL)
        ossl_rcu_lock_free(rcu_del_lock);
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    return ret;
}

/*
 * The second such use: the elements are not freed but used again. The writer
 * takes one out, waits for the readers that may still see it, gives it
 * another key and adds it again, at the address it had before. A reader
 * reads an element through the pointer that the table gave it, so it sees
 * the element as it was added, one time or the other, and never a mix.
 */
#define RCU_REUSE_ELEMS 8
#define RCU_REUSE_ROUNDS 20000

static ENTRY rcu_reuse_elems[RCU_REUSE_ELEMS];

static void rcu_del_reuse_reader_fn(void)
{
    ENTRY *p;
    int stop = 0, errs = 0, i;

    while (!stop && errs == 0) {
        if (!ossl_rcu_read_lock(rcu_del_lock)) {
            errs++;
            break;
        }
        for (i = 0; i < (int)REM_BUCKETS; i++)
            OSSL_HTABLE_FOREACH_RCU (p, rem, &rcu_rem_table, i)
                if (p < rcu_reuse_elems
                    || p >= rcu_reuse_elems + RCU_REUSE_ELEMS
                    || p->visits != (int)p->key + 1)
                    errs++;
        ossl_rcu_read_unlock(rcu_del_lock);

        if (!CRYPTO_atomic_load_int(&rcu_del_stop, &stop, rcu_count_lock))
            errs++;
    }
    if (errs != 0) {
        int dummy;

        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
    }
}

static int test_rcu_del_reuse_threads(void)
{
    thread_t readers[RCU_READERS];
    ENTRY *e;
    OSSL_TIME deadline;
    int i, started = 0, ret = 0, errs = -1;

    rcu_del_stop = 0;
    rcu_reader_errors = 0;
    ossl_htable_rem_init(&rcu_rem_table);
    memset(rcu_reuse_elems, 0, sizeof(rcu_reuse_elems));
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    rcu_del_lock = ossl_rcu_lock_new(1, NULL);
    if (!TEST_ptr(rcu_count_lock) || !TEST_ptr(rcu_del_lock))
        goto end;

    for (; started < RCU_READERS; started++)
        if (!TEST_true(run_thread(&readers[started], rcu_del_reuse_reader_fn)))
            break;

    /* The only writer, so there is no writers' lock to take */
    deadline = rcu_writer_deadline();
    for (i = 0; i < RCU_REUSE_ROUNDS; i++) {
        /* The first rounds fill the table, and wait for nothing */
        if (i >= RCU_REUSE_ELEMS && rcu_writer_time_is_up(deadline))
            break;
        e = &rcu_reuse_elems[i % RCU_REUSE_ELEMS];
        if (ossl_queue_rem_hashed(e)) {
            ossl_htable_rem_del_rcu(&rcu_rem_table, e);
            /* The grace period: |e| is the writer's again after it */
            ossl_synchronize_rcu(rcu_del_lock);
        }
        e->key = (uint64_t)i;
        e->visits = i + 1;
        ossl_htable_rem_add_rcu(&rcu_rem_table, e, key_hash(e->key));
    }
    ret = TEST_int_eq(started, RCU_READERS)
        && TEST_size_t_eq(ossl_htable_num(&rcu_rem_table), RCU_REUSE_ELEMS);

    (void)CRYPTO_atomic_store_int(&rcu_del_stop, 1, rcu_count_lock);
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;
end:
    if (rcu_del_lock != NULL)
        ossl_rcu_lock_free(rcu_del_lock);
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    return ret;
}

/*
 * The same use with the read side and the grace period of the lock that
 * libssl can have, OSSL_RCU_LOCK_FAST of internal/rcu/lock.h, in place of the
 * CRYPTO_RCU_LOCK. A reader stays with every element it finds for a while:
 * the element must not change under it, which it would if the writer's
 * ossl_synchronize_rcu_fast() returned while the reader was still there.
 */
#define RCU_FAST_LOOKS 16

static OSSL_RCU_LOCK_FAST rcu_fast_lock;
static int rcu_fast_ready;

static void rcu_del_fast_reader_fn(void)
{
    ENTRY *p;
    const volatile ENTRY *v;
    uint64_t key;
    unsigned int token;
    int stop = 0, errs = 0, i, j;

    /* The writer waits for the readers, so that they see it at work */
    if (!CRYPTO_atomic_add(&rcu_fast_ready, 1, &i, rcu_count_lock))
        errs++;
    while (!stop && errs == 0) {
        ossl_rcu_read_lock_fast(&rcu_fast_lock, &token);
        for (i = 0; i < (int)REM_BUCKETS; i++)
            OSSL_HTABLE_FOREACH_RCU (p, rem, &rcu_rem_table, i) {
                if (p < rcu_reuse_elems
                    || p >= rcu_reuse_elems + RCU_REUSE_ELEMS) {
                    errs++;
                    break;
                }
                /* Volatile, or the compiler looks only once */
                v = p;
                key = v->key;
                for (j = 0; j < RCU_FAST_LOOKS; j++)
                    if (v->key != key || v->visits != (int)key + 1)
                        errs++;
            }
        ossl_rcu_read_unlock_fast(&rcu_fast_lock, token);

        if (!CRYPTO_atomic_load_int(&rcu_del_stop, &stop, rcu_count_lock))
            errs++;
    }
    if (errs != 0) {
        int dummy;

        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
    }
}

static int test_rcu_del_fast_lock_threads(void)
{
    thread_t readers[RCU_READERS];
    ENTRY *e;
    OSSL_TIME deadline;
    unsigned int token = 0;
    int i, started = 0, ready = 0, ret = 0, errs = -1;

    rcu_del_stop = 0;
    rcu_reader_errors = 0;
    rcu_fast_ready = 0;
    ossl_htable_rem_init(&rcu_rem_table);
    memset(rcu_reuse_elems, 0, sizeof(rcu_reuse_elems));
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(rcu_count_lock))
        goto end;
    if (!ossl_rcu_lock_init_fast(&rcu_fast_lock)) {
        ret = TEST_skip("no OSSL_RCU_LOCK_FAST in this build");
        goto end;
    }

    /* With no reader about there is nothing to wait for */
    ossl_synchronize_rcu_fast(&rcu_fast_lock);
    ossl_rcu_read_lock_fast(&rcu_fast_lock, &token);
    ossl_rcu_read_unlock_fast(&rcu_fast_lock, token);
    ossl_synchronize_rcu_fast(&rcu_fast_lock);
    ossl_synchronize_rcu_fast(&rcu_fast_lock);

#if defined(__aarch64__) && defined(__linux__)
    /*
     * No readers on AArch64 Linux, where the tests may run under qemu-user,
     * for the reason that test_rcu_fast of threadstest.c gives: QEMU without
     * its fix "target/arm: Fix RCsc ordering of store-release instructions"
     * lets ossl_synchronize_rcu_fast() return with a reader on the read
     * side. The reader then sees the element that the writer sets up again
     * below, through no fault of the table or of the lock.
     */
    ret = TEST_skip("QEMU can reorder a stlr and the ldar after it");
    goto end;
#endif /* defined(__aarch64__) && defined(__linux__) */

    for (; started < RCU_READERS; started++)
        if (!TEST_true(run_thread(&readers[started],
                rcu_del_fast_reader_fn)))
            break;
    while (ready < started)
        if (!TEST_true(CRYPTO_atomic_load_int(&rcu_fast_ready, &ready,
                rcu_count_lock)))
            goto stop;

    /* The only writer, so there is no writers' lock to take */
    deadline = rcu_writer_deadline();
    for (i = 0; i < RCU_REUSE_ROUNDS; i++) {
        /* The first rounds fill the table, and wait for nothing */
        if (i >= RCU_REUSE_ELEMS && rcu_writer_time_is_up(deadline))
            break;
        e = &rcu_reuse_elems[i % RCU_REUSE_ELEMS];
        if (ossl_queue_rem_hashed(e)) {
            ossl_htable_rem_del_rcu(&rcu_rem_table, e);
            /* The grace period: |e| is the writer's again after it */
            ossl_synchronize_rcu_fast(&rcu_fast_lock);
        }
        e->key = (uint64_t)i;
        e->visits = i + 1;
        ossl_htable_rem_add_rcu(&rcu_rem_table, e, key_hash(e->key));
    }
    ret = TEST_int_eq(started, RCU_READERS)
        && TEST_size_t_eq(ossl_htable_num(&rcu_rem_table), RCU_REUSE_ELEMS);

stop:
    (void)CRYPTO_atomic_store_int(&rcu_del_stop, 1, rcu_count_lock);
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;
end:
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    return ret;
}

/*
 * The uses of a table with removal that do need ordering, of which this is
 * the first: its readers take what they find, or no longer find, to mean
 * that the writer has announced it. These take the acquire.
 *
 * One element comes and goes, at the same address every time. The writer
 * announces each addition in |rcu_order_added| and each removal in
 * |rcu_order_removed| beforehand. Neither is reached through the table, and
 * both are plain, so the order can only come from the table's stores and
 * loads. A reader that finds the element must find its addition announced,
 * and a reader that then loses it must find its removal announced.
 *
 * A reader loads each only after the lookup that entitles it to, and the
 * writer does not store them again before that reader has left the read side.
 * So there is no data race as long as the table orders them, and there is one
 * for ThreadSanitizer to report when it does not, on any CPU.
 *
 * The element is in the table only briefly, and the readers can miss it
 * every time. In the first RCU_ORDER_SYNC_ROUNDS rounds the writer therefore
 * waits for a reader to find it, and the readers wait for its removal. Both
 * give up after RCU_ORDER_WAIT_MS.
 */
#define RCU_ORDER_ROUNDS 50000
#define RCU_ORDER_SYNC_ROUNDS 4
#define RCU_ORDER_WAIT_MS 50
#define RCU_ORDER_KEY 42
#define RCU_ORDER_SPINS 100000
#define RCU_ORDER_LOOKUPS 32

static OSSL_HTABLE(mva) move_a;
static OSSL_HTABLE(mvb) move_b;
static MOVE_ENTRY move_elem;
static int rcu_order_added;
static int rcu_order_removed;
static int rcu_order_seen;
static int rcu_order_observed;

static void rcu_del_order_reader_fn(void)
{
    const uint64_t hash = key_hash(RCU_ORDER_KEY);
    MOVE_ENTRY *p;
    int stop = 0, errs = 0, observed = 0, round, spins, i;

    while (!stop && errs == 0) {
        if (!ossl_rcu_read_lock(rcu_del_lock)) {
            errs++;
            break;
        }
        /* Wait a little for the element to come */
        p = NULL;
        for (i = 0; p == NULL && i < RCU_ORDER_LOOKUPS; i++)
            OSSL_HTABLE_FIND_RCU(p, mva, &move_a, hash,
                p->key == RCU_ORDER_KEY);
        if (p != NULL) {
            OSSL_TIME wait_end = ossl_time_zero();

            /* The round of the addition, as the element has it */
            round = p->visits;
            if (round <= 0 || rcu_order_added < round)
                errs++;
            if (round <= RCU_ORDER_SYNC_ROUNDS) {
                (void)CRYPTO_atomic_store_int(&rcu_order_seen, round,
                    rcu_count_lock);
                wait_end = ossl_time_add(ossl_time_now(),
                    ossl_ms2time(RCU_ORDER_WAIT_MS));
            }
            /*
             * The element can go while this reader is here, but it cannot
             * come back, so the removal that follows is this round's.
             */
            do {
                for (spins = 0; p != NULL && spins < RCU_ORDER_SPINS; spins++) {
                    if (p->visits != round)
                        errs++;
                    OSSL_HTABLE_FIND_RCU(p, mva, &move_a, hash,
                        p->key == RCU_ORDER_KEY);
                }
            } while (p != NULL && round <= RCU_ORDER_SYNC_ROUNDS
                && ossl_time_compare(ossl_time_now(), wait_end) < 0);
            if (p == NULL) {
                observed = 1;
                if (rcu_order_removed < round)
                    errs++;
            }
        }
        ossl_rcu_read_unlock(rcu_del_lock);

        if (!CRYPTO_atomic_load_int(&rcu_del_stop, &stop, rcu_count_lock))
            errs++;
    }
    if (observed != 0) {
        int dummy;

        if (!CRYPTO_atomic_add(&rcu_order_observed, observed, &dummy,
                rcu_count_lock))
            errs++;
    }
    if (errs != 0) {
        int dummy;

        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
    }
}

static int test_rcu_del_order_threads(void)
{
    const uint64_t hash = key_hash(RCU_ORDER_KEY);
    thread_t readers[RCU_READERS];
    OSSL_TIME deadline;
    int i, started = 0, ret = 0, errs = -1, observed = 0;

    rcu_del_stop = 0;
    rcu_reader_errors = 0;
    rcu_order_added = 0;
    rcu_order_removed = 0;
    rcu_order_seen = 0;
    rcu_order_observed = 0;
    ossl_htable_mva_init(&move_a);
    memset(&move_elem, 0, sizeof(move_elem));
    move_elem.key = RCU_ORDER_KEY;
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    rcu_del_lock = ossl_rcu_lock_new(1, NULL);
    if (!TEST_ptr(rcu_count_lock) || !TEST_ptr(rcu_del_lock))
        goto end;

    for (; started < RCU_READERS; started++)
        if (!TEST_true(run_thread(&readers[started],
                rcu_del_order_reader_fn)))
            break;

    /* The only writer, so there is no writers' lock to take */
    deadline = rcu_writer_deadline();
    for (i = 1; i <= RCU_ORDER_ROUNDS && !rcu_writer_time_is_up(deadline); i++) {
        /* Out of the table for a grace period: the writer's to change */
        move_elem.visits = i;
        rcu_order_added = i;
        ossl_htable_mva_add_rcu(&move_a, &move_elem, hash);

        /* Have the element found before it goes */
        if (i <= RCU_ORDER_SYNC_ROUNDS) {
            OSSL_TIME wait_end = ossl_time_add(ossl_time_now(),
                ossl_ms2time(RCU_ORDER_WAIT_MS));
            int seen = 0, polls = 0;

            while (seen < i
                && ossl_time_compare(ossl_time_now(), wait_end) < 0) {
                if (!CRYPTO_atomic_load_int(&rcu_order_seen, &seen,
                        rcu_count_lock))
                    break;
                if (++polls > 10000)
                    OSSL_sleep(1);
            }
        }

        rcu_order_removed = i;
        ossl_htable_mva_del_rcu(&move_a, &move_elem);
        ossl_synchronize_rcu(rcu_del_lock);
    }
    ret = TEST_int_eq(started, RCU_READERS)
        && TEST_true(ossl_htable_is_empty(&move_a));

    (void)CRYPTO_atomic_store_int(&rcu_del_stop, 1, rcu_count_lock);
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_order_observed, &observed,
            rcu_count_lock)))
        ret = 0;
    if (ret && observed == 0)
        ret = TEST_skip("no reader observed a removal in the same read section");
end:
    if (rcu_del_lock != NULL)
        ossl_rcu_lock_free(rcu_del_lock);
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    return ret;
}

/*
 * The second such use: an element moves between two tables, and the readers
 * must not lose it on the way. The writer adds it to the table it moves to
 * before it takes it out of the table it leaves, so the element is in one
 * of them at any time, or in both. A reader that misses it in a table has
 * seen it taken out, and since the reader macros load with an acquire it has
 * then also seen it added to the other table.
 *
 * The element moves both ways, and a reader cannot tell which. It looks in
 * the first table, in the second, and in the first again: the element
 * cannot leave the table it has just moved to before the reader is done,
 * because the writer waits for the readers between two moves.
 */
#define RCU_MOVE_ROUNDS 50000
#define RCU_MOVE_KEY 7
#define RCU_MOVE_LOOKUPS 32
#define RCU_MOVE_LATE 32

/*
 * |hash|, but not at once: every division waits for the one before it, and
 * the compiler cannot tell that they divide by one. A key that takes long
 * to hash does the same to a lookup.
 */
static uint64_t rcu_move_late_hash(uint64_t hash)
{
    volatile uint64_t one = 1;
    int i;

    for (i = 0; i < RCU_MOVE_LATE; i++)
        hash /= one;
    return hash;
}

static void rcu_del_move_reader_fn(void)
{
    const uint64_t hash = key_hash(RCU_MOVE_KEY);
    MOVE_ENTRY *p, *pa, *pb;
    uint64_t hash_a, hash_b;
    int stop = 0, errs = 0, i;

    while (!stop && errs == 0) {
        if (!ossl_rcu_read_lock(rcu_del_lock)) {
            errs++;
            break;
        }
        /*
         * At most one move begins while this reader is in here.
         *
         * Two things are there to let a CPU that may run loads out of order
         * do so, or the test passes with loads that order nothing. All
         * three lookups are made every time, and not each only after the
         * one before it missed, so that none of them waits behind a branch.
         * And the first two take turns at getting their hash late, so that
         * the load of one bucket starts well after the load of the other,
         * whichever of the two the writer stored to last.
         */
        for (i = 0; i < RCU_MOVE_LOOKUPS; i++) {
            hash_a = hash_b = hash;
            if (i % 2 == 0)
                hash_b = rcu_move_late_hash(hash);
            else
                hash_a = rcu_move_late_hash(hash);
            OSSL_HTABLE_FIND_RCU(pa, mva, &move_a, hash_a,
                pa->key == RCU_MOVE_KEY);
            OSSL_HTABLE_FIND_RCU(pb, mvb, &move_b, hash_b,
                pb->key == RCU_MOVE_KEY);
            OSSL_HTABLE_FIND_RCU(p, mva, &move_a, hash,
                p->key == RCU_MOVE_KEY);
            if (pa != NULL)
                p = pa;
            else if (pb != NULL)
                p = pb;
            if (p != &move_elem)
                errs++;
        }
        ossl_rcu_read_unlock(rcu_del_lock);

        if (!CRYPTO_atomic_load_int(&rcu_del_stop, &stop, rcu_count_lock))
            errs++;
    }
    if (errs != 0) {
        int dummy;

        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
    }
}

static int test_rcu_del_move_threads(void)
{
    const uint64_t hash = key_hash(RCU_MOVE_KEY);
    thread_t readers[RCU_READERS];
    OSSL_TIME deadline;
    int i, started = 0, ret = 0, errs = -1;

    rcu_del_stop = 0;
    rcu_reader_errors = 0;
    ossl_htable_mva_init(&move_a);
    ossl_htable_mvb_init(&move_b);
    memset(&move_elem, 0, sizeof(move_elem));
    move_elem.key = RCU_MOVE_KEY;
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    rcu_del_lock = ossl_rcu_lock_new(1, NULL);
    if (!TEST_ptr(rcu_count_lock) || !TEST_ptr(rcu_del_lock))
        goto end;

    /* It starts in the first table, before there is a reader */
    ossl_htable_mva_add_rcu(&move_a, &move_elem, hash);

    for (; started < RCU_READERS; started++)
        if (!TEST_true(run_thread(&readers[started],
                rcu_del_move_reader_fn)))
            break;

    /* The only writer, so there is no writers' lock to take */
    deadline = rcu_writer_deadline();
    for (i = 0; i < RCU_MOVE_ROUNDS && !rcu_writer_time_is_up(deadline); i++) {
        if (i % 2 == 0) {
            ossl_htable_mvb_add_rcu(&move_b, &move_elem, hash);
            ossl_htable_mva_del_rcu(&move_a, &move_elem);
        } else {
            ossl_htable_mva_add_rcu(&move_a, &move_elem, hash);
            ossl_htable_mvb_del_rcu(&move_b, &move_elem);
        }
        /* The grace period that the link just taken out needs */
        ossl_synchronize_rcu(rcu_del_lock);
    }
    ret = TEST_int_eq(started, RCU_READERS)
        && TEST_size_t_eq(ossl_htable_num(&move_a)
                + ossl_htable_num(&move_b),
            1);

    (void)CRYPTO_atomic_store_int(&rcu_del_stop, 1, rcu_count_lock);
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;
end:
    if (rcu_del_lock != NULL)
        ossl_rcu_lock_free(rcu_del_lock);
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    return ret;
}
#endif /* HTABLE_TEST_THREADS */

/*
 * OSSL_CPU_PREFETCH() in the lookups of a batch.
 *
 * A lookup in a table that is too large for the cache waits twice: for the
 * bucket, and for the element that the bucket points at. A caller that has
 * several keys at once, as a receiver has that took a batch of datagrams
 * from the socket, knows every bucket before it has searched one, and when
 * the buckets are there it knows the first element of every chain. Asking
 * for them up front lets the misses of the batch overlap, where one lookup
 * after the other waits for each in turn, the more so the more is done with
 * what a lookup finds: here a MAC of a small datagram under the element's
 * secret.
 *
 * An element is one cache line on most CPUs, and the test puts each on a
 * line of its own. The member and the key, which are what a search reads,
 * come first in it, as "Growable tables" of ossl_htable(7) asks. The member
 * holds two pointers, so the padding that fills the line is worked out from
 * the size of the fields and not written down as a number.
 */
#define PF_LINE 64

#define PF_ENTRY_FIELDS     \
    OSSL_HTABLE_MEMBER(pf); \
    uint64_t key;           \
    uint64_t mac;           \
    unsigned char secret[OSSL_SIPHASH24_KEY_SIZE]

struct pf_entry_fields_st {
    PF_ENTRY_FIELDS;
};

typedef struct pf_entry_st {
    PF_ENTRY_FIELDS;
    unsigned char pad[PF_LINE - sizeof(struct pf_entry_fields_st) % PF_LINE];
} PF_ENTRY;

#define PF_DEFAULT_BITS 12
#define PF_MAX_BITS 24
#define PF_BATCH 32
#define PF_ROUNDS 2

DEFINE_QUEUE_OF(pf, PF_ENTRY);
DEFINE_HTABLE_DYN_OF(pf, PF_ENTRY, 4, PF_MAX_BITS);

/* The table has 1 << pf_bits elements; the times are reported if asked for */
static int pf_bits = PF_DEFAULT_BITS;
static int pf_report = 0;

static unsigned char pf_dgram[256];

static uint64_t pf_handle(PF_ENTRY *p)
{
    p->mac = ossl_siphash24_u64(p->secret, pf_dgram, sizeof(pf_dgram));
    return p->mac;
}

/*
 * Look up the |n| keys of a batch, leaving in |found| the element of each
 * or NULL, and handle the elements that were found. Returns a digest of
 * what that did.
 */
typedef uint64_t (*pf_lookup_fn)(OSSL_HTABLE(pf) *table, const uint64_t *keys,
    size_t n, PF_ENTRY **found);

static uint64_t pf_lookup_plain(OSSL_HTABLE(pf) *table, const uint64_t *keys,
    size_t n, PF_ENTRY **found)
{
    PF_ENTRY *p;
    uint64_t digest = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        OSSL_HTABLE_FIND(p, pf, table, key_hash(keys[i]), p->key == keys[i]);
        found[i] = p;
        if (p != NULL)
            digest = ossl_hash_mix64(digest ^ pf_handle(p));
    }
    return digest;
}

static uint64_t pf_lookup_prefetch(OSSL_HTABLE(pf) *table,
    const uint64_t *keys, size_t n, PF_ENTRY **found)
{
    PF_ENTRY *p;
    uint64_t hash[PF_BATCH], digest = 0;
    size_t i;

    /* The buckets, which take no more than the keys to find */
    for (i = 0; i < n; i++) {
        hash[i] = key_hash(keys[i]);
        OSSL_CPU_PREFETCH(ossl_htable_pf_bucket(table, hash[i]));
    }
    /* The head of each chain, NULL for an empty bucket */
    for (i = 0; i < n; i++)
        OSSL_CPU_PREFETCH(ossl_htable_pf_head(table, hash[i]));
    for (i = 0; i < n; i++) {
        OSSL_HTABLE_FIND(p, pf, table, hash[i], p->key == keys[i]);
        found[i] = p;
        if (p != NULL)
            digest = ossl_hash_mix64(digest ^ pf_handle(p));
    }
    return digest;
}

/*
 * The key of lookup |i| in a table of the keys 0 .. n - 1, |n| a power of
 * two: any of them, or one in eight times a key that is not there.
 */
static uint64_t pf_key(size_t i, size_t n)
{
    uint64_t r = ossl_hash_mix64(~(uint64_t)i);

    return (r & (n - 1)) + ((r >> 61) == 0 ? n : 0);
}

/* Look up |n| keys, a batch at a time, and check what each lookup found. */
static int pf_time_lookups(pf_lookup_fn lookup, OSSL_HTABLE(pf) *table,
    PF_ENTRY *e, size_t n, uint64_t *digest, uint64_t *best)
{
    OSSL_TIME start = ossl_time_now();
    PF_ENTRY *found[PF_BATCH], *exp;
    uint64_t keys[PF_BATCH], ticks;
    size_t i, j;

    *digest = 0;
    for (i = 0; i < n; i += PF_BATCH) {
        for (j = 0; j < PF_BATCH; j++)
            keys[j] = pf_key(i + j, n);
        *digest = ossl_hash_mix64(*digest
            ^ lookup(table, keys, PF_BATCH, found));
        for (j = 0; j < PF_BATCH; j++) {
            exp = keys[j] < n ? &e[keys[j]] : NULL;
            if (found[j] != exp && !TEST_ptr_eq(found[j], exp))
                return 0;
        }
    }
    ticks = ossl_time2ticks(ossl_time_subtract(ossl_time_now(), start));
    if (ticks < *best)
        *best = ticks;
    return 1;
}

static int test_prefetch_lookup(void)
{
    OSSL_HTABLE(pf) table;
    const size_t n = (size_t)1 << pf_bits;
    unsigned char *raw = NULL;
    PF_ENTRY *e;
    uint64_t plain, prefetched, t_plain = UINT64_MAX, t_prefetched = UINT64_MAX;
    size_t i;
    int ret = 0;

    ossl_htable_pf_init(&table);
    if (!TEST_size_t_eq(sizeof(PF_ENTRY) % PF_LINE, 0)
        || !TEST_ptr(raw = OPENSSL_zalloc((n + 1) * sizeof(*e)))
        || !TEST_true(ossl_htable_pf_reserve(&table, n)))
        goto end;
    e = (PF_ENTRY *)(raw + PF_LINE - (uintptr_t)raw % PF_LINE);

    for (i = 0; i < sizeof(pf_dgram); i++)
        pf_dgram[i] = (unsigned char)i;
    for (i = 0; i < n; i++) {
        e[i].key = i;
        memcpy(e[i].secret, &e[i].key, sizeof(e[i].key));
        ossl_htable_pf_add(&table, &e[i], key_hash(e[i].key));
    }

    /* With and without the prefetches, the lookups find the same */
    for (i = 0; i < PF_ROUNDS; i++) {
        if (!pf_time_lookups(pf_lookup_plain, &table, e, n, &plain, &t_plain)
            || !pf_time_lookups(pf_lookup_prefetch, &table, e, n, &prefetched,
                &t_prefetched)
            || !TEST_uint64_t_eq(plain, prefetched))
            goto end;
    }
    if (pf_report)
        TEST_info("%zu lookups in %zu elements: %.1f ns a lookup, "
                  "%.1f ns with the batches of %d prefetched",
            n, n, (double)t_plain / (double)n, (double)t_prefetched / (double)n,
            PF_BATCH);
    ret = 1;
end:
    ossl_htable_pf_cleanup(&table);
    OPENSSL_free(raw);
    return ret;
}

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_PREFETCH_BITS,
    OPT_TEST_ENUM
} OPTION_CHOICE;

const OPTIONS *test_get_options(void)
{
    static const OPTIONS options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "prefetch_bits", OPT_PREFETCH_BITS, 'p',
            "Use 1 << n elements in test_prefetch_lookup and report the times" },
        { NULL }
    };
    return options;
}

int setup_tests(void)
{
    OPTION_CHOICE o;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_PREFETCH_BITS:
            if (!opt_int(opt_arg(), &pf_bits)
                || !TEST_int_ge(pf_bits, 5)
                || !TEST_int_le(pf_bits, PF_MAX_BITS))
                return 0;
            pf_report = 1;
            break;
        case OPT_TEST_CASES:
            break;
        default:
            return 0;
        }
    }

    ADD_TEST(test_init);
    ADD_TEST(test_add_find_del);
    ADD_TEST(test_single_bucket);
    ADD_TEST(test_ruc);
    ADD_TEST(test_hash_mixing);
    ADD_TEST(test_dyn_grow);
    ADD_TEST(test_dyn_keyed);
    ADD_TEST(test_dyn_max_bits);
    ADD_TEST(test_dyn_hash_compare);
    ADD_TEST(test_dyn_ruc);
    ADD_TEST(test_dyn_reserve);
    ADD_TEST(test_dyn_grow_failure);
    ADD_TEST(test_dyn_cleanup);
    ADD_TEST(test_dyn_doall_del);
    ADD_TEST(test_prefetch_lookup);
    ADD_TEST(test_rcu_add_find);
    ADD_TEST(test_rcu_del);
#ifdef HTABLE_TEST_THREADS
    ADD_TEST(test_rcu_threads);
    ADD_TEST(test_rcu_order_threads);
    ADD_TEST(test_rcu_del_threads);
    ADD_TEST(test_rcu_del_reuse_threads);
    ADD_TEST(test_rcu_del_fast_lock_threads);
    ADD_TEST(test_rcu_del_order_threads);
    ADD_TEST(test_rcu_del_move_threads);
#endif
    ADD_TEST(test_keyed_hash);
    ADD_TEST(test_scan_typical);
    ADD_TEST(test_scan_duplicate_known);
    ADD_ALL_TESTS(test_scan_unknown, OSSL_NELEM(unknown_counts));
    ADD_TEST(test_scan_duplicate_unknown);
    ADD_ALL_TESTS(test_scan_no_rand, 2);
    ADD_TEST(test_scan_prefix_oids);
    ADD_TEST(test_scan_critical);
    ADD_TEST(test_scan_dynamic_nid);
    ADD_TEST(test_scan_zero_length_oid);
    ADD_TEST(test_scan_flood);
    return 1;
}
