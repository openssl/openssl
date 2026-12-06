/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_INTERNAL_RCU_QUEUE_H)
#define OSSL_INTERNAL_RCU_QUEUE_H

#include <assert.h>
#include "internal/queue.h"
#include "internal/rcu/fast.h"

/*
 * Lock-free readers for an OSSL_QUEUE (internal/queue.h).
 *
 * ossl_queue_add_head_rcu() publishes a node: it links the node and then
 * stores the head with ossl_rcu_store_fast() (internal/rcu/fast.h), a
 * release, so a reader that sees the node sees everything written beforehand
 * to the object that embeds it. A reader walks forward only, following
 * |head| and |next| to a NULL; it never follows |prev|.
 *
 * There are two sets of readers, and no more than these two cases:
 *
 *     ossl_queue_head_rcu()         ossl_qnode_next_rcu()
 *     ossl_queue_head_rcu_fast()    ossl_qnode_next_rcu_fast()
 *
 * The first two guarantee ordering: the reader sees everything the writer
 * wrote before it stored the link, wherever it wrote it. That a node is
 * there, or no longer there, can then mean that something else is in place:
 * a counter, a flag, another queue that the object was added to first.
 *
 * The _fast ones do not guarantee ordering. They promise what is said at
 * the top and nothing else: the reader sees the nodes it finds, whole, and
 * relies on nothing that it does not read through them. That is all a
 * reader needs which looks something up and uses it, whether or not nodes
 * are ever removed.
 *
 * In terms of ossl_rcu_load() in internal/rcu.h, which has more to say on
 * the choice, the two are OSSL_RCU_ACQUIRE and OSSL_RCU_CONSUME.
 * When in doubt use the first two.
 *
 * The _fast readers save the ordering and nothing else. Without threads,
 * and where the compiler's atomic builtins are used inline, the two sets are
 * the same load. Elsewhere both sets call ossl_rcu_load() for every load,
 * and only what that function does for the two orders differs, by platform
 * (crypto/rcu/ptr.c).
 *
 * The rules that make this safe:
 *
 * - Writers serialise among themselves (the caller's lock). Readers never
 *   block and never retry.
 * - While a reader may be running, the queue is changed with the _rcu
 *   operations only: nodes are added at the head and nowhere else, and are
 *   taken out with ossl_qnode_del_rcu(). The other operations of
 *   internal/queue.h belong to the writer side, need the writers' lock, and
 *   the ones that change the queue need the readers gone as well.
 *
 * Insert-only queues. As long as no node is ever taken out, readers take no
 * lock and need no ossl_rcu_read_lock(), and there is no grace period to
 * wait for: the nodes are freed when the queue's owner is, once no reader
 * can exist. To a reader that uses the _fast readers, finding a node tells
 * nothing about what the writer wrote anywhere else, unless the writer
 * orders that by other means, such as a count that it stores with an atomic
 * of its own after the node. A reader for which finding a node has to mean
 * more, for instance that the object is in another queue as well, because
 * the writer added it there first, uses the readers that guarantee
 * ordering.
 *
 * Removal. ossl_qnode_del_rcu() takes a node out of the queue but leaves the
 * node's own |next| as it was, so a reader standing on the node goes on to
 * the rest of the queue. Readers that reached the node beforehand thus keep
 * using it, and a queue that nodes are removed from has two more rules:
 *
 * - A reader walks the queue between ossl_rcu_read_lock() and
 *   ossl_rcu_read_unlock() of a CRYPTO_RCU_LOCK that the queue's owner
 *   provides, and does not touch a node after the unlock.
 * - A removed node is neither freed, nor changed, nor added to a queue again
 *   before a grace period has passed: after an ossl_synchronize_rcu() that
 *   began after the removal, or in a callback given to ossl_rcu_call().
 *   Added back earlier, it would lead a reader standing on it into the queue
 *   it was added to.
 *
 * Which readers such a queue is read with is again a matter of what they
 * rely on. The _fast ones serve a reader that uses the nodes it finds and
 * for which not finding a node means no more than that, also where a node
 * is taken out, changed after the grace period and added again. The ones
 * that guarantee ordering serve a reader for which finding a node, or no
 * longer finding it, has to mean that something else is in place: a flag
 * that says why the node is gone, or another queue that the object was
 * added to before it was taken out of this one.
 *
 * Outside libcrypto. Everything here is made of ossl_rcu_load_fast() and
 * ossl_rcu_store_fast() of internal/rcu/fast.h, which libssl can use as
 * libcrypto does. With the compiler's atomic builtins they are the same
 * inline code in both libraries, and libssl calls nothing in libcrypto for
 * them. Only without the builtins do they become calls, of ossl_rcu_load()
 * and ossl_rcu_assign_uptr(), which a shared libssl has a copy of: a queue
 * is read and changed by the code of one library only. The CRYPTO_RCU_LOCK
 * itself is internal to libcrypto. Code outside it that removes nodes uses
 * OSSL_RCU_LOCK_FAST of internal/rcu/fast.h for the read side and the grace
 * period: ossl_rcu_read_lock_fast(), ossl_rcu_read_unlock_fast() and
 * ossl_synchronize_rcu_fast() in place of the three functions named under
 * "Removal" above.
 */

/**
 * @brief Publish a node at the head of a queue. Writer side.
 *
 * Links |n| and then stores the head with ossl_rcu_store_fast(): a reader
 * that finds |n| sees everything written beforehand to the object that
 * embeds it.
 *
 * @param q the queue
 * @param n the node to add, which is in no queue
 */
static ossl_unused ossl_inline void ossl_queue_add_head_rcu(OSSL_QUEUE *q,
    OSSL_QNODE *n)
{
    OSSL_QNODE *head = q->head;

    assert(!ossl_qnode_hashed(n));
    n->next = head;
    n->prev = &q->head;
    /* |prev| is never followed by a reader */
    if (head != NULL)
        head->prev = &n->next;
    ossl_rcu_store_fast(&q->head, n);
}

/**
 * @brief Take a node out of its queue while readers may be walking it.
 * Writer side.
 *
 * |n| is left unhashed but keeps its |next| for the readers that stand on
 * it; see "Removal" above for what may be done with it and when.
 *
 * @param n the node to take out, which is in a queue
 */
static ossl_unused ossl_inline void ossl_qnode_del_rcu(OSSL_QNODE *n)
{
    OSSL_QNODE *next = n->next, **prev = n->prev;

    assert(ossl_qnode_hashed(n));
    ossl_rcu_store_fast(prev, next);
    if (next != NULL)
        next->prev = prev;
    n->prev = NULL;
}

/**
 * @brief The first node of a queue, for a reader. Guarantees ordering.
 * @param q the queue
 * @returns the first node, or NULL if the queue is empty
 */
static ossl_unused ossl_inline OSSL_QNODE *
ossl_queue_head_rcu(const OSSL_QUEUE *q)
{
    return (OSSL_QNODE *)ossl_rcu_load_fast(&((OSSL_QUEUE *)q)->head,
        OSSL_RCU_ACQUIRE);
}

/**
 * @brief The node after a node, for a reader. Guarantees ordering.
 * @param n the node
 * @returns the next node, or NULL if |n| is the last
 */
static ossl_unused ossl_inline OSSL_QNODE *
ossl_qnode_next_rcu(const OSSL_QNODE *n)
{
    return (OSSL_QNODE *)ossl_rcu_load_fast(&((OSSL_QNODE *)n)->next,
        OSSL_RCU_ACQUIRE);
}

/**
 * @brief The first node of a queue, for a reader. Does not guarantee
 * ordering.
 * @param q the queue
 * @returns the first node, or NULL if the queue is empty
 */
static ossl_unused ossl_inline OSSL_QNODE *
ossl_queue_head_rcu_fast(const OSSL_QUEUE *q)
{
    return (OSSL_QNODE *)ossl_rcu_load_fast(&((OSSL_QUEUE *)q)->head,
        OSSL_RCU_CONSUME);
}

/**
 * @brief The node after a node, for a reader. Does not guarantee ordering.
 * @param n the node
 * @returns the next node, or NULL if |n| is the last
 */
static ossl_unused ossl_inline OSSL_QNODE *
ossl_qnode_next_rcu_fast(const OSSL_QNODE *n)
{
    return (OSSL_QNODE *)ossl_rcu_load_fast(&((OSSL_QNODE *)n)->next,
        OSSL_RCU_CONSUME);
}

/*
 * A reader's walks over |q|, from the head to the end: the counterparts of
 * OSSL_QUEUE_WALK, over the bare nodes, and OSSL_QUEUE_FOREACH, over the
 * elements of a DEFINE_QUEUE_OF(name, type), of internal/queue.h.
 *
 *     OSSL_QUEUE_WALK_RCU(it, q)               guarantee ordering
 *     OSSL_QUEUE_FOREACH_RCU(p, name, q)
 *
 *     OSSL_QUEUE_WALK_RCU_FAST(it, q)          do not guarantee ordering
 *     OSSL_QUEUE_FOREACH_RCU_FAST(p, name, q)
 *
 * The first two are made of ossl_queue_head_rcu() and ossl_qnode_next_rcu(),
 * the _FAST ones of ossl_queue_head_rcu_fast() and
 * ossl_qnode_next_rcu_fast(); see above for which a reader needs. Each
 * evaluates |q| once, and leaves |it| or |p| NULL when the walk reaches the
 * end; a break leaves it on the node where the walk stopped. In a queue that
 * nodes are removed from they run inside the read side, as every reader
 * does.
 *
 * There are no _DELSAFE forms: a reader does not take nodes out. A writer
 * walks under the writers' lock with the macros of internal/queue.h, and
 * since ossl_qnode_del_rcu() leaves the node's |next| as it was, even
 * OSSL_QUEUE_FOREACH goes on past a node that it has just taken out.
 */

/**
 * @def OSSL_QUEUE_WALK_RCU(it, q)
 * @brief Walk the nodes of a queue as a reader, from the head to the end.
 * Guarantees ordering.
 * @param it an OSSL_QNODE * that is set to each node in turn, and is NULL
 *        after a walk that reached the end
 * @param q the queue, evaluated once
 */
#define OSSL_QUEUE_WALK_RCU(it, q)                    \
    for ((it) = ossl_queue_head_rcu(q); (it) != NULL; \
        (it) = ossl_qnode_next_rcu(it))

/**
 * @def OSSL_QUEUE_WALK_RCU_FAST(it, q)
 * @brief Walk the nodes of a queue as a reader, from the head to the end.
 * Does not guarantee ordering.
 * @param it an OSSL_QNODE * that is set to each node in turn, and is NULL
 *        after a walk that reached the end
 * @param q the queue, evaluated once
 */
#define OSSL_QUEUE_WALK_RCU_FAST(it, q)                    \
    for ((it) = ossl_queue_head_rcu_fast(q); (it) != NULL; \
        (it) = ossl_qnode_next_rcu_fast(it))

/**
 * @def OSSL_QUEUE_FOREACH_RCU(p, name, q)
 * @brief Walk the elements of a queue as a reader, from the head to the
 * end. Guarantees ordering.
 * @param p a pointer to the element type that is set to each element in
 *        turn, and is NULL after a walk that reached the end
 * @param name the name that DEFINE_QUEUE_OF was given
 * @param q the queue, evaluated once
 */
#define OSSL_QUEUE_FOREACH_RCU(p, name, q)                        \
    for ((p) = ossl_queue_##name##_entry(ossl_queue_head_rcu(q)); \
        (p) != NULL;                                              \
        (p) = ossl_queue_##name##_entry(                          \
            ossl_qnode_next_rcu(&(p)->ossl_queue_##name)))

/**
 * @def OSSL_QUEUE_FOREACH_RCU_FAST(p, name, q)
 * @brief Walk the elements of a queue as a reader, from the head to the
 * end. Does not guarantee ordering.
 * @param p a pointer to the element type that is set to each element in
 *        turn, and is NULL after a walk that reached the end
 * @param name the name that DEFINE_QUEUE_OF was given
 * @param q the queue, evaluated once
 */
#define OSSL_QUEUE_FOREACH_RCU_FAST(p, name, q)                        \
    for ((p) = ossl_queue_##name##_entry(ossl_queue_head_rcu_fast(q)); \
        (p) != NULL;                                                   \
        (p) = ossl_queue_##name##_entry(                               \
            ossl_qnode_next_rcu_fast(&(p)->ossl_queue_##name)))

#endif /* !defined(OSSL_INTERNAL_RCU_QUEUE_H) */
