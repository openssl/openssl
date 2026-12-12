/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_RCU_QUEUE_H
#define OSSL_INTERNAL_RCU_QUEUE_H

#include <assert.h>
#include "internal/queue.h"
#include "internal/rcu/ptr.h"

/*
 * Lock-free readers for an OSSL_QUEUE (internal/queue.h).
 *
 * The readers are ossl_queue_head_rcu() and ossl_qnode_next_rcu(), and the
 * walks below that are made of them. Each load is ossl_rcu_deref_fast()
 * (internal/rcu/ptr.h), the inline form of ossl_rcu_deref() and an acquire
 * in every build with threads: the reader sees everything the writer wrote
 * before it stored the link, to the object that embeds the node and
 * anywhere else. That a node is there, or no longer there, can then mean
 * that something else is in place: a counter, a flag, another queue that
 * the object was added to first.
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
 * can exist.
 *
 * Removal. ossl_qnode_del_rcu() takes a node out of the queue but leaves the
 * node's own |next| as it was, so a reader standing on the node goes on to
 * the rest of the queue. Readers that reached the node beforehand thus keep
 * using it, and a queue that nodes are removed from has two more rules:
 *
 * - A removed node is neither freed, nor changed, nor added to a queue again
 *   before a grace period has passed: after an ossl_synchronize_rcu() that
 *   began after the removal, or in a callback given to ossl_rcu_call().
 *   Added back earlier, it would lead a reader standing on it into the queue
 *   it was added to.
 */

/**
 * @brief Publish a node at the head of a queue. Writer side.
 *
 * Links |n| and then stores the head with ossl_rcu_store_fast(): a reader
 * that finds |n| sees everything written beforehand.
 *
 * @param q the queue
 * @param n the node to add, which is in no queue
 */
static ossl_unused ossl_inline void
ossl_queue_add_head_rcu(OSSL_QUEUE *q, OSSL_QNODE *n)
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
static ossl_unused ossl_inline void
ossl_qnode_del_rcu(OSSL_QNODE *n)
{
    OSSL_QNODE *next = n->next, **prev = n->prev;

    assert(ossl_qnode_hashed(n));
    ossl_rcu_store_fast(prev, next);
    if (next != NULL)
        next->prev = prev;
    n->prev = NULL;
}

/**
 * @brief The first node of a queue, for a reader.
 * @param q the queue
 * @returns the first node, or NULL if the queue is empty
 */
static ossl_unused ossl_inline OSSL_QNODE *
ossl_queue_head_rcu(const OSSL_QUEUE *q)
{
    return (OSSL_QNODE *)ossl_rcu_deref_fast(&((OSSL_QUEUE *)q)->head);
}

/**
 * @brief The node after a node, for a reader.
 * @param n the node
 * @returns the next node, or NULL if |n| is the last
 */
static ossl_unused ossl_inline OSSL_QNODE *
ossl_qnode_next_rcu(const OSSL_QNODE *n)
{
    return (OSSL_QNODE *)ossl_rcu_deref_fast(&((OSSL_QNODE *)n)->next);
}

/*
 * A reader's walks over |q|, from the head to the end: the counterparts of
 * OSSL_QUEUE_WALK, over the bare nodes, and OSSL_QUEUE_FOREACH, over the
 * elements of a DEFINE_QUEUE_OF(name, type), of internal/queue.h.
 *
 *     OSSL_QUEUE_WALK_RCU(it, q)
 *     OSSL_QUEUE_FOREACH_RCU(p, name, q)
 *
 * They are made of ossl_queue_head_rcu() and ossl_qnode_next_rcu(). Each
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
 * @param it an OSSL_QNODE * that is set to each node in turn, and is NULL
 *        after a walk that reached the end
 * @param q the queue, evaluated once
 */
#define OSSL_QUEUE_WALK_RCU(it, q)                    \
    for ((it) = ossl_queue_head_rcu(q); (it) != NULL; \
        (it) = ossl_qnode_next_rcu(it))

/**
 * @def OSSL_QUEUE_FOREACH_RCU(p, name, q)
 * @brief Walk the elements of a queue as a reader, from the head to the
 * end.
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

#endif /* !defined(OSSL_INTERNAL_RCU_QUEUE_H) */
