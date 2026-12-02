/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/ssl.h>
#include "ssl_local.h"
#include "internal/ssl_unwrap.h"
#include "internal/common.h"
#include "internal/dgram_conn_lookup.h"
#include "internal/queue.h"
#include "internal/hashtable.h"
#include "internal/rcu/queue.h"

#ifndef OPENSSL_NO_DTLS

/*
 * Address-based lookup. Connections are linked into a growable intrusive
 * hash table (internal/hashtable.h) through a DGRAM_CONN_LINK, part of the
 * block a connection is given at its first registration and keeps for its
 * lifetime (DTLS_LISTENER_CONN). Apart from that, neither registration nor
 * lookup allocates, except when the table doubles its buckets because the
 * entries outnumber them. The buckets start in the lookup itself and are
 * grown up front, when the lookup is created, for the number of entries its
 * owner expects, so a listener's tables start at a few hundred bytes rather
 * than 128 KB each: its pending table holds at most max_pending_conns
 * entries, 256 by default, and its established table has no bound. Every
 * link carries its hash, so growing re-links the entries without hashing
 * them, an O(n) step at each power of two under the lock the caller holds; a
 * table never shrinks. A link also carries the key bytes of its address,
 * where they fit, so a probe compares them without building them again.
 * Every registered link is also on the |all| list, in registration order,
 * which iteration walks instead of the buckets: the listener expires a
 * pending table from its oldest entry and stops at the first one that is not
 * due, so a tick walks neither the buckets nor the entries behind it.
 *
 * A lookup given an RCU lock (ossl_dgram_conn_lookup_set_rcu()) is also
 * searched by readers that do not hold the owner's lock, on the read side of
 * that lock: ossl_dgram_conn_lookup_find_key_rcu(). Its writers, still under
 * the owner's lock, then link and unlink with the _rcu operations of
 * internal/rcu/queue.h, and an unregistered connection is owed a grace
 * period, after which no reader stands on the link or uses the connection it
 * found through it. ossl_dgram_conn_lookup_unregister() waits for it;
 * ossl_dgram_conn_lookup_unregister_nowait() leaves that to its caller, who
 * can release the owner's lock first. Growing re-links every entry, which no
 * reader survives: readers find the buckets through |rcu_buckets|, which is
 * NULL while the table grows. A reader that finds it NULL reports no
 * connection, and its caller searches again with the owner's lock.
 *
 * Only one thread at a time may wait for a grace period of an RCU lock. The
 * owner's lock sees to that as long as every wait is made under it. An owner
 * that also waits without it gives the lookup the mutex it takes for those
 * waits (|rcu_sync|), and the lookup takes it for its own.
 */
#define ADDR_LOOKUP_MIN_BITS 6 /* 64 buckets, 512 bytes on LP64 */
#define ADDR_LOOKUP_MAX_BITS 20 /* 1M buckets, 8 MB */

DEFINE_QUEUE_OF(addr, DGRAM_CONN_LINK);
DEFINE_HTABLE_DYN_KEYED_OF(addr, DGRAM_CONN_LINK, ADDR_LOOKUP_MIN_BITS,
    ADDR_LOOKUP_MAX_BITS);
DEFINE_QUEUE_OF(addr_all, DGRAM_CONN_LINK);

struct dgram_conn_lookup_st {
    OSSL_HTABLE(addr) table; /* by keyed hash of the peer address */
    OSSL_QUEUE all; /* every registered link, oldest registration first */
    DGRAM_CONN_LINK *last; /* the newest, i.e. the tail of |all|, or NULL */
    /* For the readers without the owner's lock; see above. Else NULL. */
    OSSL_RCU_LOCK_FAST *rcu;
    /* The buckets for those readers, NULL while the table grows */
    OSSL_QUEUE *rcu_buckets;
    /* Taken for each wait on |rcu|; NULL if the owner's lock serialises them */
    CRYPTO_MUTEX *rcu_sync;
};

/*
 * The bytes of a key, derived from a BIO_ADDR: family (int) + port
 * (uint16_t) + raw address bytes.
 */
static int addr_key_build(const BIO_ADDR *peer, DGRAM_CONN_KEY *key)
{
    int family = BIO_ADDR_family(peer);
    uint16_t port;
    size_t addr_len = 0;
    unsigned char *p = key->buf;

    memcpy(p, &family, sizeof(family));
    p += sizeof(family);

    /* For AF_UNSPEC (no peer address), use a minimal key */
    if (family == AF_UNSPEC) {
        key->len = sizeof(family);
        return 1;
    }

    if (!BIO_ADDR_rawaddress(peer, NULL, &addr_len)
        || addr_len > DGRAM_CONN_KEY_MAX_ADDR_LEN)
        return 0;

    port = BIO_ADDR_rawport(peer);
    memcpy(p, &port, sizeof(port));
    p += sizeof(port);

    if (!BIO_ADDR_rawaddress(peer, p, NULL))
        return 0;

    key->len = sizeof(family) + sizeof(port) + addr_len;
    return 1;
}

/*
 * The first bytes of the lookup's hashing key, which tell the keys of the
 * lookups apart well enough for the check below.
 */
static ossl_inline uint64_t addr_hashing_key_id(const DGRAM_CONN_LOOKUP *lookup)
{
    uint64_t id;

    memcpy(&id, ossl_htable_addr_key(&lookup->table), sizeof(id));
    return id;
}

/*
 * Keyed hash of a built key: the table's SipHash under the key the lookup
 * was created with, which a peer cannot predict, against hash flooding. The
 * key records which hashing key it was hashed with, and every lookup it is
 * used with checks that.
 */
static ossl_inline void addr_key_hash(const DGRAM_CONN_LOOKUP *lookup,
    DGRAM_CONN_KEY *key)
{
    key->hash = ossl_htable_addr_hash(&lookup->table, key->buf, key->len);
    key->hashed_with = addr_hashing_key_id(lookup);
}

static ossl_inline int addr_key_matches(const DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_CONN_KEY *key)
{
    return key->hashed_with == addr_hashing_key_id(lookup);
}

/*
 * Is |link| registered under the address |key| was built from? The link
 * keeps its own key bytes unless they were too long for it, and then they
 * are built from its address.
 */
static ossl_inline int addr_link_matches(const DGRAM_CONN_LINK *link,
    const DGRAM_CONN_KEY *key)
{
    DGRAM_CONN_KEY ckey;

    if (link->key_len != 0)
        return link->key_len == key->len
            && memcmp(link->key, key->buf, key->len) == 0;

    return addr_key_build(&link->peer, &ckey)
        && ckey.len == key->len
        && memcmp(ckey.buf, key->buf, key->len) == 0;
}

/* Find the link registered under the hashed |key|. */
static ossl_inline DGRAM_CONN_LINK *
addr_find_key(const DGRAM_CONN_LOOKUP *lookup, const DGRAM_CONN_KEY *key)
{
    DGRAM_CONN_LINK *link;

    OSSL_HTABLE_FIND(link, addr, &lookup->table, key->hash,
        addr_link_matches(link, key));
    return link;
}

/*
 * The link of a connection, or NULL if |ssl| is not a connection or has no
 * link. With |create|, a connection that has none is given the block that
 * holds it, which it keeps until it is freed; NULL then also means that the
 * allocation failed.
 */
static DGRAM_CONN_LINK *conn_link_of(SSL *ssl, int create)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);

    if (sc == NULL)
        return NULL;

    if (sc->listener_conn == NULL) {
        if (!create)
            return NULL;
        sc->listener_conn = OPENSSL_zalloc(sizeof(*sc->listener_conn));
        if (sc->listener_conn == NULL)
            return NULL;
        sc->listener_conn->sc = sc;
    }
    return &sc->listener_conn->lookup_link;
}

/* The connection a link belongs to. */
static ossl_inline SSL *link_conn(DGRAM_CONN_LINK *link)
{
    DTLS_LISTENER_CONN *lc
        = OSSL_CONTAINER_OF(link, DTLS_LISTENER_CONN, lookup_link);

    return SSL_CONNECTION_GET_SSL(lc->sc);
}

/*
 * Wait for the readers without the owner's lock that are on the read side
 * of |rcu| now.
 */
static void addr_wait_readers(DGRAM_CONN_LOOKUP *lookup)
{
    if (lookup->rcu_sync != NULL)
        ossl_crypto_mutex_lock(lookup->rcu_sync);
    ossl_synchronize_rcu_fast(lookup->rcu);
    if (lookup->rcu_sync != NULL)
        ossl_crypto_mutex_unlock(lookup->rcu_sync);
}

/*
 * Unlink from the table and from |all|. In a lookup with readers without
 * the owner's lock (|rcu|), the link is taken out for them, unless |quiet|
 * says that there are none, and the readers already on it are waited for
 * here if |wait|. Returns 1 if they are still to be waited for, by the
 * caller, else 0.
 */
static int addr_unlink(DGRAM_CONN_LOOKUP *lookup, DGRAM_CONN_LINK *link,
    int quiet, int wait)
{
    int owed = 0;

    if (lookup->rcu != NULL && !quiet) {
        ossl_qnode_del_rcu(&link->ossl_queue_addr);
        lookup->table.num--;
        if (wait)
            addr_wait_readers(lookup);
        else
            owed = 1;
    } else {
        ossl_htable_addr_del(&lookup->table, link);
    }
    ossl_queue_addr_all_del_keep_tail(&lookup->all, &lookup->last, link);
    link->lookup = NULL;
    return owed;
}

/*
 * Link into the table under |hash|. In a lookup with readers without the
 * owner's lock, the link is published to them, and a table that is due to
 * grow, as ossl_htable_addr_add() would grow it, grows with them kept out.
 */
static void addr_link(DGRAM_CONN_LOOKUP *lookup, DGRAM_CONN_LINK *link,
    uint64_t hash)
{
    OSSL_HTABLE(addr) *ht = &lookup->table;
    size_t nb = ossl_htable_addr_num_buckets(ht);

    if (lookup->rcu == NULL) {
        ossl_htable_addr_add(ht, link, hash);
        return;
    }

    if (ossl_htable_num(ht) + 1 > nb
        && nb < ((size_t)1 << ADDR_LOOKUP_MAX_BITS)) {
        ossl_rcu_store_fast(&lookup->rcu_buckets, (OSSL_QUEUE *)NULL);
        addr_wait_readers(lookup);
        /* Best effort, as when the table grows by itself */
        (void)ossl_htable_addr_reserve(ht, ossl_htable_num(ht) + 1);
        ossl_rcu_store_fast(&lookup->rcu_buckets, ossl_htable_addr_bucket(ht, 0));
    }
    link->ossl_htable_hash_addr = hash;
    ossl_queue_add_head_rcu(ossl_htable_addr_bucket(ht, hash),
        &link->ossl_queue_addr);
    ht->num++;
}

/*
 * Create a new address-based connection lookup for DTLS, hashing with
 * |hashing_key|, which the caller draws: the lookup calls no RAND function.
 * Lookups created with the same key take each other's hashed keys, so that
 * the listener hashes each datagram's peer address once for its two tables
 * and draws the key once for its lifetime. The buckets start at
 * the smallest power of two not below |expected|, within the bounds (or
 * fewer, if growing them for |expected| fails), and double whenever the
 * entries outnumber them.
 */
DGRAM_CONN_LOOKUP *ossl_dgram_conn_lookup_new_addr(
    const unsigned char hashing_key[DGRAM_CONN_LOOKUP_KEY_SIZE],
    size_t expected)
{
    DGRAM_CONN_LOOKUP *lookup;

    if (hashing_key == NULL)
        return NULL;
    lookup = OPENSSL_zalloc(sizeof(*lookup));
    if (lookup == NULL)
        return NULL;

    ossl_htable_addr_init(&lookup->table, hashing_key);
    /* Best effort: a table that could not grow up front grows as it fills. */
    (void)ossl_htable_addr_reserve(&lookup->table, expected);
    ossl_queue_init(&lookup->all);

    return lookup;
}

/* Build and hash |peer| for the lookups created with this one's hashing key. */
int ossl_dgram_conn_lookup_hash(const DGRAM_CONN_LOOKUP *lookup,
    const BIO_ADDR *peer, DGRAM_CONN_KEY *key)
{
    if (lookup == NULL || peer == NULL || key == NULL
        || !addr_key_build(peer, key))
        return 0;

    addr_key_hash(lookup, key);
    return 1;
}

/*
 * Lookup a connection by a hashed key.
 */
SSL *ossl_dgram_conn_lookup_find_key(DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_CONN_KEY *key)
{
    DGRAM_CONN_LINK *link;

    if (lookup == NULL || key == NULL
        || !ossl_assert(addr_key_matches(lookup, key)))
        return NULL;

    link = addr_find_key(lookup, key);
    return link == NULL ? NULL : link_conn(link);
}

/*
 * The same for a reader on the read side of the lookup's RCU lock, which
 * does not hold the owner's lock. The link it finds stays linked, and the
 * connection is not freed, until the reader leaves the read side. NULL says
 * no more than that this search found nothing: the table may be growing.
 */
SSL *ossl_dgram_conn_lookup_find_key_rcu(const DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_CONN_KEY *key)
{
    OSSL_QUEUE *buckets;
    DGRAM_CONN_LINK *link;

    if (lookup == NULL || lookup->rcu == NULL || key == NULL
        || !ossl_assert(addr_key_matches(lookup, key)))
        return NULL;

    /* The bucket count does not change while this is not NULL */
    buckets = (OSSL_QUEUE *)ossl_rcu_load_fast(
        &((DGRAM_CONN_LOOKUP *)lookup)->rcu_buckets, OSSL_RCU_ACQUIRE);
    if (buckets == NULL)
        return NULL;

    OSSL_QUEUE_FOREACH_RCU_FAST (link, addr,
        &buckets[(size_t)key->hash
            & (ossl_htable_addr_num_buckets(&lookup->table) - 1)])
        if (ossl_htable_addr_hash_eq(link, key->hash)
            && addr_link_matches(link, key))
            break;
    return link == NULL ? NULL : link_conn(link);
}

/*
 * Let readers without the owner's lock search |lookup|, on the read side of
 * |rcu|. Once, before anything is registered. Refused in a build that has no
 * such lock, where ossl_rcu_lock_init_fast() returned 0 for |rcu|: the
 * lookup then never waits on it, and is searched with the owner's lock only.
 * |sync| is the mutex to take for each wait on |rcu|, or NULL.
 */
int ossl_dgram_conn_lookup_set_rcu(DGRAM_CONN_LOOKUP *lookup,
    OSSL_RCU_LOCK_FAST *rcu, CRYPTO_MUTEX *sync)
{
    if (!OSSL_RCU_HAVE_LOCK_FAST)
        return 0;
    if (lookup == NULL || rcu == NULL || lookup->rcu != NULL
        || !ossl_htable_is_empty(&lookup->table))
        return 0;

    lookup->rcu = rcu;
    lookup->rcu_sync = sync;
    lookup->rcu_buckets = ossl_htable_addr_bucket(&lookup->table, 0);
    return 1;
}

/*
 * Lookup a connection by peer address from URXE.
 */
SSL *ossl_dgram_conn_lookup_find(DGRAM_CONN_LOOKUP *lookup, const DGRAM_URXE *e)
{
    DGRAM_CONN_KEY key;

    if (e == NULL || !ossl_dgram_conn_lookup_hash(lookup, &e->peer, &key))
        return NULL;
    return ossl_dgram_conn_lookup_find_key(lookup, &key);
}

/*
 * Register a connection under a hashed key, |peer| being the address the key
 * was hashed from.
 *
 * A peer that is already registered is refused rather than replaced. That is
 * not a broken invariant but something a caller must expect: the listener
 * registers a new connection only after it found none for the address, but
 * it promotes one under the peer address the connection has by then, which
 * the application may have set to that of another connection
 * (SSL_set1_initial_peer_addr()). A connection is never registered in two
 * lookups at once; that one is an invariant, and is checked as such.
 *
 * The lookup is an ownership-agnostic index: it never frees the SSL objects
 * it stores. The owning layer (the DTLS listener) manages their lifecycle.
 */
int ossl_dgram_conn_lookup_register_key(DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_CONN_KEY *key, const BIO_ADDR *peer, SSL *ssl)
{
    DGRAM_CONN_LINK *link;

    if (lookup == NULL || key == NULL || peer == NULL || ssl == NULL)
        return 0;
    if (!ossl_assert(addr_key_matches(lookup, key)))
        return 0;
    if (addr_find_key(lookup, key) != NULL)
        return 0;

    /* Allocates the link the first time this connection is registered. */
    if ((link = conn_link_of(ssl, 1)) == NULL)
        return 0;
    if (!ossl_assert(!ossl_queue_addr_hashed(link)))
        return 0;

    link->lookup = lookup;
    BIO_ADDR_copy(&link->peer, peer);
    /* The key bytes, for probes to compare in place, if the link has room. */
    link->key_len = 0;
    if (key->len <= sizeof(link->key)) {
        link->key_len = (unsigned char)key->len;
        memcpy(link->key, key->buf, key->len);
    }
    addr_link(lookup, link, key->hash);
    /* Append: |all| is kept in registration order. */
    ossl_queue_addr_all_add_tail(&lookup->all, &lookup->last, link);
    return 1;
}

/* Allocate the link of a connection ahead of its first registration. */
int ossl_dgram_conn_lookup_prepare(SSL *ssl)
{
    return conn_link_of(ssl, 1) != NULL;
}

/*
 * Register a connection by peer address.
 */
int ossl_dgram_conn_lookup_register_addr(DGRAM_CONN_LOOKUP *lookup,
    const BIO_ADDR *peer, SSL *ssl)
{
    DGRAM_CONN_KEY key;

    if (!ossl_dgram_conn_lookup_hash(lookup, peer, &key))
        return 0;
    return ossl_dgram_conn_lookup_register_key(lookup, &key, peer, ssl);
}

/*
 * Unregister a connection. It is unlinked through its own node, so this
 * neither rebuilds nor hashes an address and cannot miss: the connection's
 * peer address may have changed since it was registered. |*owed| is set to
 * 1 if readers without the owner's lock may still be on the link, which
 * happens only without |wait|, else to 0.
 */
static int conn_unregister(SSL *ssl, int wait, int *owed)
{
    DGRAM_CONN_LINK *link = conn_link_of(ssl, 0);

    *owed = 0;
    if (link == NULL || link->lookup == NULL)
        return 0;
    if (!ossl_assert(ossl_queue_addr_hashed(link)))
        return 0;

    *owed = addr_unlink(link->lookup, link, 0, wait);
    return 1;
}

int ossl_dgram_conn_lookup_unregister(SSL *ssl)
{
    int owed;

    return conn_unregister(ssl, 1, &owed);
}

int ossl_dgram_conn_lookup_unregister_nowait(SSL *ssl, int *owed)
{
    return conn_unregister(ssl, 0, owed);
}

/*
 * The list of all entries is a dependent pointer chase through links that
 * are cold at large counts; fetching the next one while the callback works
 * on this one overlaps the misses.
 */
static ossl_inline void addr_prefetch(const DGRAM_CONN_LINK *link)
{
#if defined(__GNUC__) || defined(__clang__)
    if (link != NULL)
        __builtin_prefetch(link);
#endif
}

/*
 * Iterate over all connections, oldest registration first, calling the
 * callback for each. The callback may unregister (and then free) the
 * connection it is handed, but no other.
 */
void ossl_dgram_conn_lookup_foreach(DGRAM_CONN_LOOKUP *lookup,
    ossl_dgram_conn_lookup_iter_fn cb, void *arg)
{
    DGRAM_CONN_LINK *link, *next;

    if (lookup == NULL || cb == NULL)
        return;

    OSSL_QUEUE_FOREACH_DELSAFE (link, next, addr_all, &lookup->all) {
        addr_prefetch(next);
        cb(link_conn(link), &link->peer, arg);
    }
}

/*
 * The same, until the callback returns 0: the connections behind the one it
 * was handed are not visited.
 */
void ossl_dgram_conn_lookup_foreach_until(DGRAM_CONN_LOOKUP *lookup,
    ossl_dgram_conn_lookup_until_fn cb, void *arg)
{
    DGRAM_CONN_LINK *link, *next;

    if (lookup == NULL || cb == NULL)
        return;

    OSSL_QUEUE_FOREACH_DELSAFE (link, next, addr_all, &lookup->all) {
        addr_prefetch(next);
        if (!cb(link_conn(link), &link->peer, arg))
            break;
    }
}

/*
 * Free the lookup structure. Connections still registered are unlinked so
 * that they can be registered elsewhere; they are not freed.
 */
void ossl_dgram_conn_lookup_free(DGRAM_CONN_LOOKUP *lookup)
{
    DGRAM_CONN_LINK *link, *next;

    if (lookup == NULL)
        return;

    /* Its owner frees it when there are no readers left. */
    OSSL_QUEUE_FOREACH_DELSAFE (link, next, addr_all, &lookup->all)
        (void)addr_unlink(lookup, link, 1, 0);
    ossl_htable_addr_cleanup(&lookup->table);
    OPENSSL_free(lookup);
}

/*
 * Return the number of entries currently registered.
 *
 * The lookup is not internally synchronised: like the other lookup
 * operations, the caller must hold the lock that serialises access to it.
 * Reading the count without that lock held races with concurrent
 * register/unregister.
 */
size_t ossl_dgram_conn_lookup_num_items(const DGRAM_CONN_LOOKUP *lookup)
{
    return lookup == NULL ? 0 : ossl_htable_num(&lookup->table);
}

#endif /* OPENSSL_NO_DTLS */
