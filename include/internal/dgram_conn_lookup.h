/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_DGRAM_CONN_LOOKUP_H
#define OSSL_INTERNAL_DGRAM_CONN_LOOKUP_H
#pragma once

#include <openssl/ssl.h>
#include "internal/dgram_demux.h"
#include "internal/queue.h"
#include "internal/hashtable.h"
#include "internal/rcu/fast.h"
#include "internal/thread_arch.h"

#ifndef OPENSSL_NO_DTLS

/*
 * DGRAM_CONN_LOOKUP - Address-based connection lookup for DTLS
 * =============================================================
 *
 * This provides connection lookup by peer address (IP:port) for DTLS.
 * QUIC uses its own QUIC_LCIDM for CID-based lookup and does not use
 * this interface.
 *
 * The lookup uses the peer address from the DGRAM_URXE to find the
 * associated connection.
 *
 * Locking. A lookup has no lock: its owner's lock serialises every operation
 * on it.
 */

/* The lookup is opaque: see ssl/dtls_conn_lookup.c. */
typedef struct dgram_conn_lookup_st DGRAM_CONN_LOOKUP;

/*
 * DGRAM_CONN_KEY - a peer address as the lookup hashes it
 *
 * Built and hashed once by ossl_dgram_conn_lookup_hash(), a key probes and
 * registers in that lookup and in every lookup created with the same hashing
 * key (see ossl_dgram_conn_lookup_new_addr()), so that a listener hashes
 * each datagram's source address once for both of its tables. The fields
 * are the lookup's own.
 *
 * The bytes of a key are the address family (int), the port (uint16_t) and
 * the raw address. A raw address is copied out of a BIO_ADDR, so it is never
 * longer than one.
 */
#define DGRAM_CONN_KEY_MAX_ADDR_LEN sizeof(BIO_ADDR)
#define DGRAM_CONN_KEY_MAX_LEN \
    (sizeof(int) + sizeof(uint16_t) + DGRAM_CONN_KEY_MAX_ADDR_LEN)
typedef struct dgram_conn_key_st {
    unsigned char buf[DGRAM_CONN_KEY_MAX_LEN];
    size_t len;
    uint64_t hash;
    uint64_t hashed_with; /* identifies the hashing key, for checking */
} DGRAM_CONN_KEY;

/*
 * DGRAM_CONN_LINK - per-connection membership of a lookup table
 *
 * A connection is linked into the table through this structure. It is part
 * of the block a connection is given the first time it is registered
 * (DTLS_LISTENER_CONN, SSL_CONNECTION.listener_conn) and keeps until it is
 * freed, so a connection that is never registered does not pay for it, and
 * the lookup allocates nothing for a connection it has seen before: moving
 * one from a lookup to another cannot fail for want of memory. A connection
 * can be registered in at most one lookup at a time; |lookup| records which,
 * so that unregistering it never depends on its current peer address. The
 * table does not own the connection, and the link names it through the block
 * it is contained in rather than by a pointer of its own. Besides its hash
 * bucket, a registered link is also on the lookup's list of all entries, in
 * registration order, so that iteration costs the number of connections
 * rather than the number of buckets, and can stop early.
 *
 * The link keeps the key bytes of its address (see DGRAM_CONN_KEY) next to
 * its hash, so that a probe whose hash matches compares them in place instead
 * of building them from |peer| again. There is room for the key of an IPv6
 * address, 22 bytes with the family and the port. A longer key, that of an
 * AF_UNIX address, is not kept: |key_len| is then 0, which no key has for a
 * length, and the probe builds it from |peer|.
 */
#define DGRAM_CONN_LINK_KEY_LEN 23
typedef struct dgram_conn_link_st {
    OSSL_HTABLE_MEMBER(addr); /* bucket link + keyed hash of |peer| */
    unsigned char key_len; /* length of |key|, or 0 if it did not fit */
    unsigned char key[DGRAM_CONN_LINK_KEY_LEN]; /* the key bytes of |peer| */
    OSSL_QUEUE_MEMBER(addr_all);
    DGRAM_CONN_LOOKUP *lookup; /* the lookup it is registered in, else NULL */
    BIO_ADDR peer; /* the address it was registered under */
} DGRAM_CONN_LINK;

/*
 * Callback type for iterating over connections. They are visited in the
 * order they were registered, oldest first.
 */
typedef void (*ossl_dgram_conn_lookup_iter_fn)(SSL *ssl, const BIO_ADDR *peer,
    void *arg);

/*
 * Callback type for an iteration that can end early: as above, until the
 * callback returns 0. The entries of a pending table share one deadline, so
 * an expiry walk over it stops at the first entry that is not due.
 */
typedef int (*ossl_dgram_conn_lookup_until_fn)(SSL *ssl, const BIO_ADDR *peer,
    void *arg);

/* The size of the key a lookup hashes peer addresses with (SipHash-2-4) */
#define DGRAM_CONN_LOOKUP_KEY_SIZE OSSL_HTABLE_KEY_SIZE

/**
 * Create an address-based lookup (DTLS). A lookup hashes peer addresses with
 * SipHash under |hashing_key|, which the caller draws so that a peer cannot
 * predict it, with RAND_priv_bytes_ex() for instance; the lookup calls no
 * RAND function. Lookups created with the same key take each other's
 * DGRAM_CONN_KEYs. Its table starts sized for |expected| entries (0 for the
 * minimum) and grows as needed.
 *
 * @param hashing_key the key to hash peer addresses with, copied
 * @param expected    the number of entries to size the table for, 0 for the
 *                    minimum
 * @returns the new lookup, or NULL if |hashing_key| is NULL or on allocation
 *          failure
 */
DGRAM_CONN_LOOKUP *ossl_dgram_conn_lookup_new_addr(
    const unsigned char hashing_key[DGRAM_CONN_LOOKUP_KEY_SIZE],
    size_t expected);

/**
 * Let readers that do not hold the lock serialising |lookup| search it with
 * ossl_dgram_conn_lookup_find_key_rcu(), on the read side of |rcu|. Its
 * writers, who still hold that lock, then also wait for the readers: a
 * connection is not freed, nor its link reused, before
 * ossl_dgram_conn_lookup_unregister() returns, and it waits for every reader
 * that may have found the connection. Called once, while |lookup| is empty.
 * |rcu| and |sync| must outlive |lookup|.
 *
 * Only one thread at a time may wait on |rcu|, and the lookup waits with the
 * lock that serialises it held. A caller that makes every other wait on
 * |rcu| under that lock too passes NULL for |sync|. One that waits without
 * it, after ossl_dgram_conn_lookup_unregister_nowait(), passes the mutex
 * that it holds for those waits; the lookup takes it for each of its own,
 * inside the lock that serialises it.
 *
 * @param lookup the lookup
 * @param rcu    the lock whose read side the readers are on, initialised
 *               with ossl_rcu_lock_init_fast()
 * @param sync   the mutex that serialises the waits on |rcu|, or NULL if the
 *               lock that serialises |lookup| does
 * @returns 1 on success, 0 if |lookup| has a lock or entries already, or if
 *          the build has no such lock (OSSL_RCU_HAVE_LOCK_FAST is 0)
 */
int ossl_dgram_conn_lookup_set_rcu(DGRAM_CONN_LOOKUP *lookup,
    OSSL_RCU_LOCK_FAST *rcu, CRYPTO_MUTEX *sync);

/**
 * Find the connection registered under a hashed key without the lock that
 * serialises |lookup|, on the read side of the lock given to
 * ossl_dgram_conn_lookup_set_rcu(). The connection may be used until the
 * reader leaves the read side.
 *
 * @param lookup the lookup to search
 * @param key    a key hashed by ossl_dgram_conn_lookup_hash() with |lookup|
 *               or a lookup created with the same hashing key
 * @returns the registered connection, or NULL if none was found, which
 *          includes a lookup without such a lock and a table that is growing:
 *          the caller searches again with the lock to be sure
 */
SSL *ossl_dgram_conn_lookup_find_key_rcu(const DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_CONN_KEY *key);

/*
 * Find or register a connection by peer address, hashing it on the way. The
 * first registration of a connection allocates its link and can fail for
 * that; see DGRAM_CONN_LINK.
 */
SSL *ossl_dgram_conn_lookup_find(DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_URXE *e);
int ossl_dgram_conn_lookup_register_addr(DGRAM_CONN_LOOKUP *lookup,
    const BIO_ADDR *peer,
    SSL *ssl);

/**
 * Build and hash the key for |peer|, good for |lookup| and for every lookup
 * created with the same hashing key. Finding and registering by the key,
 * with the two functions below, hashes |peer| once for all of those lookups.
 *
 * @param lookup the lookup whose hashing key to use
 * @param peer   the peer address to hash
 * @param key    receives the built and hashed key
 * @returns 1 on success, 0 if |lookup| is NULL or the address cannot be
 *          represented in a key
 */
int ossl_dgram_conn_lookup_hash(const DGRAM_CONN_LOOKUP *lookup,
    const BIO_ADDR *peer, DGRAM_CONN_KEY *key);

/**
 * Find the connection registered under a hashed key.
 *
 * @param lookup the lookup to search
 * @param key    a key hashed by ossl_dgram_conn_lookup_hash() with |lookup|
 *               or a lookup created with the same hashing key
 * @returns the registered connection, or NULL if there is none
 */
SSL *ossl_dgram_conn_lookup_find_key(DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_CONN_KEY *key);

/**
 * Register a connection under a hashed key. The lookup does not take
 * ownership of |ssl|. Registering a peer that is already present, or a
 * connection that is already registered in a lookup, is refused. The first
 * registration of a connection allocates its link, unless
 * ossl_dgram_conn_lookup_prepare() did; later ones do not.
 *
 * @param lookup the lookup to register in
 * @param key    a key hashed from |peer| by ossl_dgram_conn_lookup_hash()
 *               with |lookup| or a lookup created with the same hashing key
 * @param peer   the address |key| was hashed from
 * @param ssl    the connection to register
 * @returns 1 on success, 0 on failure
 */
int ossl_dgram_conn_lookup_register_key(DGRAM_CONN_LOOKUP *lookup,
    const DGRAM_CONN_KEY *key,
    const BIO_ADDR *peer, SSL *ssl);

/**
 * Give |ssl| the link that its first registration would allocate, so that
 * registering it allocates nothing and cannot fail for want of memory. It
 * touches nothing but |ssl|, so it needs no lock: a connection can be made
 * ready for a lookup before the lock that serialises the lookup is taken.
 * A connection that has its link already is left as it is.
 *
 * @param ssl the connection
 * @returns 1 on success, 0 if |ssl| is not a connection or on allocation
 *          failure
 */
int ossl_dgram_conn_lookup_prepare(SSL *ssl);

/**
 * Unlink |ssl| from the lookup it is registered in, if any, whatever its
 * current peer address. Not being registered is not an error: a connection
 * being freed calls this unconditionally. The caller must hold the lock that
 * serialises access to that lookup. In a lookup with readers that do not
 * hold it (ossl_dgram_conn_lookup_set_rcu()), this waits for them with that
 * lock held, and can sleep.
 *
 * @param ssl the connection to unlink
 * @returns 1 if it was registered, 0 if it was not
 */
int ossl_dgram_conn_lookup_unregister(SSL *ssl);

/**
 * The same, without waiting for the readers that do not hold the lock, so
 * that the caller can release the lock first. Such readers may still be
 * using the connection when this returns with |*owed| set. The caller then
 * waits for them, with ossl_synchronize_rcu_fast() on the lookup's RCU lock
 * and the mutex given to ossl_dgram_conn_lookup_set_rcu() held, before it
 * frees the connection, changes what the readers use of it, or registers it
 * again.
 *
 * @param ssl  the connection to unlink
 * @param owed receives 1 if the caller has readers to wait for, else 0
 * @returns 1 if it was registered, 0 if it was not
 */
int ossl_dgram_conn_lookup_unregister_nowait(SSL *ssl, int *owed);
void ossl_dgram_conn_lookup_foreach(DGRAM_CONN_LOOKUP *lookup,
    ossl_dgram_conn_lookup_iter_fn cb,
    void *arg);

/**
 * Iterate over the connections registered in |lookup|, oldest registration
 * first, until |cb| returns 0 or there are no more. |cb| may unregister, and
 * then free, the connection it is handed, but no other.
 *
 * @param lookup the lookup to iterate over; may be NULL, which has no entries
 * @param cb     called for each connection with its registered peer address
 *               and |arg|; returns 0 to end the iteration
 * @param arg    the argument passed to |cb|
 */
void ossl_dgram_conn_lookup_foreach_until(DGRAM_CONN_LOOKUP *lookup,
    ossl_dgram_conn_lookup_until_fn cb,
    void *arg);
void ossl_dgram_conn_lookup_free(DGRAM_CONN_LOOKUP *lookup);
size_t ossl_dgram_conn_lookup_num_items(const DGRAM_CONN_LOOKUP *lookup);

#endif /* OPENSSL_NO_DTLS */
#endif /* OSSL_INTERNAL_DGRAM_CONN_LOOKUP_H */
