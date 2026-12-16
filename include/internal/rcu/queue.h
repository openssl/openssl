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
#include "internal/rcu/ptr.h"

/*
 * Lock-free readers for an OSSL_QUEUE (internal/queue.h). The API, the rules
 * for the writers and for removal, and examples are in
 * doc/internal/man7/ossl_queue.pod.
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
 * it, so it is not freed, changed or added again before a grace period has
 * passed.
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
    return (OSSL_QNODE *)ossl_rcu_load_fast(&((OSSL_QUEUE *)q)->head,
        OSSL_RCU_ACQUIRE);
}

/**
 * @brief The node after a node, for a reader.
 * @param n the node
 * @returns the next node, or NULL if |n| is the last
 */
static ossl_unused ossl_inline OSSL_QNODE *
ossl_qnode_next_rcu(const OSSL_QNODE *n)
{
    return (OSSL_QNODE *)ossl_rcu_load_fast(&((OSSL_QNODE *)n)->next,
        OSSL_RCU_ACQUIRE);
}

/*
 * A reader's walks over |q|, from the head to the end: the counterparts of
 * OSSL_QUEUE_WALK and OSSL_QUEUE_FOREACH of internal/queue.h. There are no
 * _DELSAFE forms: a reader does not take nodes out.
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
