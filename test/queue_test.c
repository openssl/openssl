/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdint.h>
#include <string.h>

#include <openssl/crypto.h>

#include "internal/common.h"
#include "internal/hashfunc.h"
#include "internal/queue.h"
#include "internal/rcu/queue.h"
#include "internal/rcu/lock.h"
#include "internal/nelem.h"
#include "internal/time.h"
#include "testutil.h"

#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
#define QUEUE_TEST_THREADS
#include "threadstest.h"
#include "internal/tsan_assist.h"
#endif /* defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG) */

typedef struct qitem_st {
    int n;
    OSSL_QUEUE_MEMBER(fizz);
    OSSL_QUEUE_MEMBER(buzz);
} QITEM;

DEFINE_QUEUE_OF(fizz, QITEM);
DEFINE_QUEUE_OF(buzz, QITEM);

/*
 * Walk |q| and check that it holds exactly the nodes in |exp|, in that order,
 * and that every back-link points at the slot which points at the node.
 */
static int check_node_order(const OSSL_QUEUE *q, OSSL_QNODE *const *exp,
    size_t n)
{
    const OSSL_QNODE *it;
    size_t i = 0;

    OSSL_QUEUE_WALK (it, q) {
        if (!TEST_size_t_lt(i, n)
            || !TEST_ptr_eq(it, exp[i])
            || !TEST_ptr_eq(*it->prev, it))
            return 0;
        i++;
    }
    return TEST_size_t_eq(i, n);
}

static int check_fizz_order(const OSSL_QUEUE *q, const int *exp, size_t n)
{
    const QITEM *p;
    size_t i = 0;

    OSSL_QUEUE_FOREACH (p, fizz, q) {
        if (!TEST_size_t_lt(i, n)
            || !TEST_int_eq(p->n, exp[i])
            || !TEST_ptr_eq(*p->ossl_queue_fizz.prev, &p->ossl_queue_fizz))
            return 0;
        i++;
    }
    return TEST_size_t_eq(i, n);
}

static int check_buzz_order(const OSSL_QUEUE *q, const int *exp, size_t n)
{
    const QITEM *p;
    size_t i = 0;

    OSSL_QUEUE_FOREACH (p, buzz, q) {
        if (!TEST_size_t_lt(i, n)
            || !TEST_int_eq(p->n, exp[i])
            || !TEST_ptr_eq(*p->ossl_queue_buzz.prev, &p->ossl_queue_buzz))
            return 0;
        i++;
    }
    return TEST_size_t_eq(i, n);
}

/* The node-level operations on bare OSSL_QNODEs. */
static int test_node_ops(void)
{
    OSSL_QUEUE q = OSSL_QUEUE_INIT, q2;
    OSSL_QNODE n[5], *it, *tmp;
    OSSL_QNODE *exp1[] = { &n[2], &n[1], &n[0] };
    OSSL_QNODE *exp2[] = { &n[2], &n[3], &n[1], &n[4], &n[0] };
    OSSL_QNODE *exp3[] = { &n[3], &n[4] };
    OSSL_QNODE *exp4[] = { &n[4] };
    size_t i, count = 0;

    ossl_queue_init(&q2);
    for (i = 0; i < OSSL_NELEM(n); i++)
        ossl_qnode_init(&n[i]);

    if (!TEST_true(ossl_queue_empty(&q))
        || !TEST_true(ossl_queue_empty(&q2))
        || !TEST_ptr_null(ossl_queue_head(&q))
        || !TEST_true(ossl_qnode_unhashed(&n[0]))
        || !TEST_false(ossl_qnode_hashed(&n[0])))
        return 0;

    /* Insertion is at the head, so the order is reversed */
    ossl_queue_add_head(&q, &n[0]);
    ossl_queue_add_head(&q, &n[1]);
    ossl_queue_add(&q, &n[2]);
    if (!TEST_false(ossl_queue_empty(&q))
        || !TEST_true(ossl_qnode_hashed(&n[0]))
        || !TEST_false(ossl_qnode_unhashed(&n[2]))
        || !TEST_ptr_eq(ossl_queue_head(&q), &n[2])
        || !TEST_ptr_eq(ossl_qnode_next(&n[2]), &n[1])
        || !TEST_ptr_null(ossl_qnode_next(&n[0]))
        || !check_node_order(&q, exp1, OSSL_NELEM(exp1)))
        return 0;

    /* Relative insertion before and behind a node in the middle */
    ossl_qnode_add_before(&n[3], &n[1]);
    ossl_qnode_add_behind(&n[4], &n[1]);
    if (!check_node_order(&q, exp2, OSSL_NELEM(exp2)))
        return 0;

    /* prev() walks back through the back-links, to NULL at the head */
    if (!TEST_ptr_null(ossl_qnode_prev(&q, &n[2]))
        || !TEST_ptr_eq(ossl_qnode_prev(&q, &n[3]), &n[2])
        || !TEST_ptr_eq(ossl_qnode_prev(&q, &n[1]), &n[3])
        || !TEST_ptr_eq(ossl_qnode_prev(&q, &n[0]), &n[4]))
        return 0;

    /* Delete the head, the tail and a node in the middle */
    ossl_qnode_del(&n[2]);
    ossl_qnode_del(&n[0]);
    ossl_qnode_del(&n[1]);
    if (!TEST_true(ossl_qnode_unhashed(&n[2]))
        || !TEST_ptr_null(n[2].next)
        || !TEST_ptr_eq(ossl_queue_head(&q), &n[3])
        || !check_node_order(&q, exp3, OSSL_NELEM(exp3)))
        return 0;

    /* del_init removes a queued node and ignores one that is not queued */
    ossl_qnode_del_init(&n[2]);
    ossl_qnode_del_init(&n[3]);
    if (!TEST_true(ossl_qnode_unhashed(&n[3]))
        || !check_node_order(&q, exp4, OSSL_NELEM(exp4)))
        return 0;

    /* A move re-points the head's back-link, so deletion still works */
    ossl_queue_move(&q2, &q);
    if (!TEST_true(ossl_queue_empty(&q))
        || !check_node_order(&q2, exp4, OSSL_NELEM(exp4)))
        return 0;
    ossl_qnode_del(&n[4]);
    if (!TEST_true(ossl_queue_empty(&q2)))
        return 0;
    /* A move of an empty queue leaves both empty */
    ossl_queue_move(&q, &q2);
    if (!TEST_true(ossl_queue_empty(&q)) || !TEST_true(ossl_queue_empty(&q2)))
        return 0;

    /* A deletion-safe walk may remove every node it visits */
    for (i = 0; i < OSSL_NELEM(n); i++)
        ossl_queue_add_head(&q, &n[i]);
    OSSL_QUEUE_WALK_DELSAFE (it, tmp, &q) {
        ossl_qnode_del(it);
        count++;
    }
    if (!TEST_size_t_eq(count, OSSL_NELEM(n))
        || !TEST_true(ossl_queue_empty(&q)))
        return 0;
    for (i = 0; i < OSSL_NELEM(n); i++)
        if (!TEST_true(ossl_qnode_unhashed(&n[i])))
            return 0;
    return 1;
}

/* The typed operations of DEFINE_QUEUE_OF, with elements in two queues. */
static int test_typed_queue(void)
{
    OSSL_QUEUE a = OSSL_QUEUE_INIT, b = OSSL_QUEUE_INIT;
    QITEM elem[16], *p, *pn;
    const int fizz1[] = { 15, 12, 9, 6, 3 };
    const int fizz2[] = { 15, 12, 9, 6, 1, 3, 2 };
    const int buzz1[] = { 15, 10, 5 };
    int i, na = 0, nb = 0;
    size_t count = 0;

    for (i = 0; i < (int)OSSL_NELEM(elem); i++) {
        elem[i].n = i;
        ossl_queue_fizz_init_elem(&elem[i]);
        ossl_queue_buzz_init_elem(&elem[i]);
    }

    /* entry() maps a node back to its element, and NULL to NULL */
    if (!TEST_ptr_eq(ossl_queue_fizz_entry(&elem[3].ossl_queue_fizz), &elem[3])
        || !TEST_ptr_eq(ossl_queue_buzz_entry(&elem[3].ossl_queue_buzz),
            &elem[3])
        || !TEST_ptr_null(ossl_queue_fizz_entry(NULL))
        || !TEST_ptr_null(ossl_queue_fizz_head(&a))
        || !TEST_ptr_null(ossl_queue_buzz_head(&b)))
        return 0;

    for (i = 1; i < (int)OSSL_NELEM(elem); i++) {
        if (i % 3 == 0) {
            ossl_queue_fizz_add(&a, &elem[i]);
            na++;
        }
        if (i % 5 == 0) {
            ossl_queue_buzz_add(&b, &elem[i]);
            nb++;
        }
    }

    /* An element sits in two queues at once through its two members */
    if (!TEST_true(ossl_queue_fizz_hashed(&elem[15]))
        || !TEST_true(ossl_queue_buzz_hashed(&elem[15]))
        || !TEST_true(ossl_queue_fizz_hashed(&elem[3]))
        || !TEST_false(ossl_queue_buzz_hashed(&elem[3]))
        || !TEST_false(ossl_queue_fizz_hashed(&elem[5]))
        || !TEST_true(ossl_queue_buzz_hashed(&elem[5]))
        || !TEST_ptr_eq(ossl_queue_fizz_head(&a), &elem[15])
        || !TEST_ptr_eq(ossl_queue_fizz_next(&elem[15]), &elem[12])
        || !TEST_ptr_null(ossl_queue_fizz_next(&elem[3]))
        || !check_fizz_order(&a, fizz1, OSSL_NELEM(fizz1))
        || !check_buzz_order(&b, buzz1, OSSL_NELEM(buzz1)))
        return 0;

    /* Relative insertion around the tail */
    ossl_queue_fizz_add_before(&elem[1], &elem[3]);
    ossl_queue_fizz_add_behind(&elem[2], &elem[3]);
    if (!check_fizz_order(&a, fizz2, OSSL_NELEM(fizz2))
        || !TEST_ptr_null(ossl_queue_fizz_prev(&a, &elem[15]))
        || !TEST_ptr_eq(ossl_queue_fizz_prev(&a, &elem[1]), &elem[6])
        || !TEST_ptr_eq(ossl_queue_fizz_prev(&a, &elem[2]), &elem[3]))
        return 0;

    ossl_queue_fizz_del(&elem[1]);
    ossl_queue_fizz_del_init(&elem[2]);
    ossl_queue_fizz_del_init(&elem[2]); /* a no-op once removed */
    if (!TEST_false(ossl_queue_fizz_hashed(&elem[1]))
        || !TEST_false(ossl_queue_fizz_hashed(&elem[2]))
        || !check_fizz_order(&a, fizz1, OSSL_NELEM(fizz1)))
        return 0;

    /* Emptying one queue while walking it leaves the other untouched */
    OSSL_QUEUE_FOREACH_DELSAFE (p, pn, fizz, &a) {
        ossl_queue_fizz_del(p);
        count++;
    }
    if (!TEST_size_t_eq(count, (size_t)na)
        || !TEST_ptr_null(ossl_queue_fizz_head(&a))
        || !TEST_false(ossl_queue_fizz_hashed(&elem[15]))
        || !TEST_true(ossl_queue_buzz_hashed(&elem[15]))
        || !check_buzz_order(&b, buzz1, OSSL_NELEM(buzz1)))
        return 0;
    count = 0;
    OSSL_QUEUE_FOREACH (p, buzz, &b)
        count++;
    return TEST_size_t_eq(count, (size_t)nb);
}

/* _add_tail() and _del_keep_tail() keep a tail pointer the caller holds. */
static int test_tail(void)
{
    OSSL_QUEUE q = OSSL_QUEUE_INIT;
    QITEM elem[4], *tail = NULL;
    const int all[] = { 0, 1, 2, 3 };
    const int mid[] = { 1, 2 };
    const int back[] = { 1, 2, 3 };
    int i;

    for (i = 0; i < (int)OSSL_NELEM(elem); i++) {
        elem[i].n = i;
        ossl_queue_fizz_init_elem(&elem[i]);
    }

    /* Appending keeps the order of insertion and moves the tail along */
    for (i = 0; i < (int)OSSL_NELEM(elem); i++) {
        ossl_queue_fizz_add_tail(&q, &tail, &elem[i]);
        if (!TEST_ptr_eq(tail, &elem[i]))
            return 0;
    }
    if (!check_fizz_order(&q, all, OSSL_NELEM(all)))
        return 0;

    /* Removing the tail moves it back; removing the head leaves it */
    ossl_queue_fizz_del_keep_tail(&q, &tail, &elem[3]);
    if (!TEST_ptr_eq(tail, &elem[2]))
        return 0;
    ossl_queue_fizz_del_keep_tail(&q, &tail, &elem[0]);
    if (!TEST_ptr_eq(tail, &elem[2])
        || !check_fizz_order(&q, mid, OSSL_NELEM(mid)))
        return 0;

    /* An append after removals still goes behind the tail */
    ossl_queue_fizz_add_tail(&q, &tail, &elem[3]);
    if (!TEST_ptr_eq(tail, &elem[3])
        || !check_fizz_order(&q, back, OSSL_NELEM(back)))
        return 0;

    /* Emptied from the tail, the queue ends with no tail */
    for (i = 3; i >= 1; i--) {
        ossl_queue_fizz_del_keep_tail(&q, &tail, &elem[i]);
        if (!TEST_ptr_eq(tail, i > 1 ? &elem[i - 1] : NULL))
            return 0;
    }
    return TEST_true(ossl_queue_empty(&q));
}

/*
 * Check that each of the two reader walks of internal/rcu/queue.h finds
 * exactly the elements |exp| in |q|, in that order, and ends on NULL.
 */
static int check_rcu_walks(const OSSL_QUEUE *q, const int *exp, size_t n)
{
    OSSL_QNODE *it;
    QITEM *p;
    size_t i;

    i = 0;
    OSSL_QUEUE_WALK_RCU (it, q) {
        if (!TEST_size_t_lt(i, n)
            || !TEST_int_eq(ossl_queue_fizz_entry(it)->n, exp[i]))
            return 0;
        i++;
    }
    if (!TEST_size_t_eq(i, n) || !TEST_ptr_null(it))
        return 0;

    i = 0;
    OSSL_QUEUE_FOREACH_RCU (p, fizz, q) {
        if (!TEST_size_t_lt(i, n) || !TEST_int_eq(p->n, exp[i]))
            return 0;
        i++;
    }
    return TEST_size_t_eq(i, n) && TEST_ptr_null(p);
}

/*
 * The readers' walks and the writer's operations of internal/rcu/queue.h,
 * by one thread: what a walk finds, where a break leaves it, and that a
 * reader standing on a node that is taken out goes on to the rest.
 */
static int test_rcu_walks(void)
{
    OSSL_QUEUE a = OSSL_QUEUE_INIT, b = OSSL_QUEUE_INIT;
    QITEM elem[6], *p;
    const int all[] = { 5, 4, 3, 2, 1, 0 };
    const int no_mid[] = { 5, 4, 2, 1, 0 };
    const int no_head[] = { 4, 2, 1, 0 };
    const int no_tail[] = { 4, 2, 1 };
    const int back[] = { 3, 4, 2, 1 };
    const int rest[] = { 2, 1, 0 };
    size_t i, count = 0;

    for (i = 0; i < OSSL_NELEM(elem); i++) {
        elem[i].n = (int)i;
        ossl_queue_fizz_init_elem(&elem[i]);
        ossl_queue_buzz_init_elem(&elem[i]);
    }

    /* Nothing to find in an empty queue */
    if (!check_rcu_walks(&a, NULL, 0))
        return 0;

    for (i = 0; i < OSSL_NELEM(elem); i++)
        ossl_queue_add_head_rcu(&a, &elem[i].ossl_queue_fizz);
    /* The second member of an element is a queue of its own */
    ossl_queue_add_head_rcu(&b, &elem[1].ossl_queue_buzz);
    ossl_queue_add_head_rcu(&b, &elem[4].ossl_queue_buzz);
    if (!check_rcu_walks(&a, all, OSSL_NELEM(all))
        || !check_fizz_order(&a, all, OSSL_NELEM(all)))
        return 0;
    OSSL_QUEUE_FOREACH_RCU (p, buzz, &b)
        if (!TEST_int_eq(p->n, count++ == 0 ? 4 : 1))
            return 0;
    if (!TEST_size_t_eq(count, 2))
        return 0;

    /* A break leaves the walk on the node where it stopped */
    OSSL_QUEUE_FOREACH_RCU (p, fizz, &a)
        if (p->n == 3)
            break;
    if (!TEST_ptr_eq(p, &elem[3]))
        return 0;

    /*
     * A node taken out from the middle is unhashed but keeps its |next|, so
     * a reader that stands on it goes on to the rest of the queue.
     */
    ossl_qnode_del_rcu(&elem[3].ossl_queue_fizz);
    if (!TEST_false(ossl_queue_fizz_hashed(&elem[3]))
        || !check_rcu_walks(&a, no_mid, OSSL_NELEM(no_mid))
        || !check_fizz_order(&a, no_mid, OSSL_NELEM(no_mid)))
        return 0;
    count = 0;
    for (p = ossl_queue_fizz_entry(
             ossl_qnode_next_rcu(&elem[3].ossl_queue_fizz));
        p != NULL;
        p = ossl_queue_fizz_entry(ossl_qnode_next_rcu(&p->ossl_queue_fizz)))
        if (!TEST_size_t_lt(count, OSSL_NELEM(rest))
            || !TEST_int_eq(p->n, rest[count++]))
            return 0;
    if (!TEST_size_t_eq(count, OSSL_NELEM(rest)))
        return 0;

    /* The head and the tail */
    ossl_qnode_del_rcu(&elem[5].ossl_queue_fizz);
    if (!check_rcu_walks(&a, no_head, OSSL_NELEM(no_head))
        || !check_fizz_order(&a, no_head, OSSL_NELEM(no_head)))
        return 0;
    ossl_qnode_del_rcu(&elem[0].ossl_queue_fizz);
    if (!check_rcu_walks(&a, no_tail, OSSL_NELEM(no_tail))
        || !check_fizz_order(&a, no_tail, OSSL_NELEM(no_tail)))
        return 0;

    /*
     * Added again, after the grace period that one thread does not need, a
     * node goes to the head. The other queue has not been touched.
     */
    ossl_queue_add_head_rcu(&a, &elem[3].ossl_queue_fizz);
    if (!check_rcu_walks(&a, back, OSSL_NELEM(back))
        || !check_fizz_order(&a, back, OSSL_NELEM(back))
        || !TEST_ptr_eq(ossl_queue_buzz_head(&b), &elem[4])
        || !TEST_ptr_eq(ossl_queue_buzz_next(&elem[4]), &elem[1]))
        return 0;

    /* The writer goes past each node it takes out, even without _DELSAFE */
    count = 0;
    OSSL_QUEUE_FOREACH (p, fizz, &a) {
        ossl_qnode_del_rcu(&p->ossl_queue_fizz);
        count++;
    }
    return TEST_size_t_eq(count, OSSL_NELEM(back))
        && TEST_true(ossl_queue_empty(&a))
        && check_rcu_walks(&a, NULL, 0);
}

#if defined(QUEUE_TEST_THREADS)
/*
 * The readers of internal/rcu/queue.h against a writer: in a queue that is
 * only added to, in one that nodes are taken out of, freed and added to
 * again, and where finding a node, or no longer finding it, has to mean
 * that something else the writer did beforehand is in place.
 *
 * On a processor that orders every load, as x86 does, the last of these
 * passes with any load. It catches a walk that orders less than an acquire
 * on weakly ordered processors, and under the thread sanitizer, which
 * reports the race on what the reader reads beside the node.
 */
#define RCU_READERS 4

typedef struct ritem_st {
    int key;
    /* key + 1 while the element may be found, 0 while it is retired */
    int val;
    OSSL_QUEUE_MEMBER(pub);
} RITEM;

DEFINE_QUEUE_OF(pub, RITEM);

static CRYPTO_RWLOCK *rcu_count_lock;
static int rcu_reader_errors;
static int rcu_readers_ready;

/* A reader is running: the writer waits for all of them to be */
static void rcu_reader_ready(void)
{
    int dummy;

    (void)CRYPTO_atomic_add(&rcu_readers_ready, 1, &dummy, rcu_count_lock);
}

static void rcu_reader_done(int errs)
{
    int dummy;

    if (errs != 0)
        (void)CRYPTO_atomic_add(&rcu_reader_errors, errs, &dummy,
            rcu_count_lock);
}

/* Start the readers, and wait for them to run so that the writer meets them */
static int rcu_start_readers(thread_t *readers, int *started, void (*fn)(void))
{
    int ready = 0;

    rcu_reader_errors = 0;
    rcu_readers_ready = 0;
    for (*started = 0; *started < RCU_READERS; (*started)++)
        if (!TEST_true(run_thread(&readers[*started], fn)))
            return 0;
    while (ready < *started)
        if (!TEST_true(CRYPTO_atomic_load_int(&rcu_readers_ready, &ready,
                rcu_count_lock)))
            return 0;
    return 1;
}

static int rcu_join_readers(thread_t *readers, int started)
{
    int i, errs = -1, ret = 1;

    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(readers[i])))
            ret = 0;
    if (!TEST_true(CRYPTO_atomic_load_int(&rcu_reader_errors, &errs,
            rcu_count_lock))
        || !TEST_int_eq(errs, 0))
        ret = 0;
    return ret;
}

/*
 * A queue that is only added to. The writer completes each element, writes
 * |ins_side| for it, which is not part of the element, and then adds it at
 * the head. The readers look at the first few elements, where the writer is
 * at work, until they find the last one there. A reader relies on what it
 * reads through the elements: each is whole, the one after it is the one
 * added before it, and the head never goes back. It relies on |ins_side| as
 * well: that it finds an element has to mean that what the writer wrote
 * before adding it is in place.
 */
#define INS_ELEMS 200000
#define INS_PEEK 4

static OSSL_QUEUE ins_queue;
static RITEM *ins_elems;
static int *ins_side;

static void rcu_ins_reader_fn(void)
{
    RITEM *p;
    int errs = 0, last = -1, prev, steps;

    rcu_reader_ready();
    while (last < INS_ELEMS - 1 && errs == 0) {
        prev = -1;
        steps = 0;
        OSSL_QUEUE_FOREACH_RCU (p, pub, &ins_queue) {
            if (p->val != p->key + 1 || ins_side[p->key] != p->key + 1
                || (prev >= 0 && p->key != prev - 1))
                errs++;
            if (steps == 0 && p->key < last)
                errs++;
            if (steps == 0)
                last = p->key;
            prev = p->key;
            if (++steps == INS_PEEK)
                break;
        }
        /* Every element that was added before the first one is behind it */
        if (steps > 0 && steps != (last + 1 < INS_PEEK ? last + 1 : INS_PEEK))
            errs++;
    }
    rcu_reader_done(errs);
}

static int test_rcu_insert_threads(void)
{
    thread_t readers[RCU_READERS];
    RITEM *p;
    int i, started = 0, ret = 0, ok;

    ossl_queue_init(&ins_queue);
    ins_elems = OPENSSL_calloc(INS_ELEMS, sizeof(*ins_elems));
    ins_side = OPENSSL_calloc(INS_ELEMS, sizeof(*ins_side));
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(ins_elems) || !TEST_ptr(ins_side)
        || !TEST_ptr(rcu_count_lock))
        goto end;

    ok = rcu_start_readers(readers, &started, rcu_ins_reader_fn);
    /* All of them, even on failure: the readers wait for the last one */
    for (i = 0; i < INS_ELEMS; i++) {
        ins_elems[i].key = i;
        ins_elems[i].val = i + 1;
        /* Beside the element: the readers rely on it too */
        ins_side[i] = i + 1;
        ossl_queue_add_head_rcu(&ins_queue, &ins_elems[i].ossl_queue_pub);
    }
    if (!rcu_join_readers(readers, started) || !ok)
        goto end;
    /* The whole queue, newest first */
    i = INS_ELEMS;
    OSSL_QUEUE_FOREACH_RCU (p, pub, &ins_queue)
        if (!TEST_int_eq(p->key, --i))
            break;
    ret = TEST_int_eq(i, 0) && TEST_ptr_null(p);
end:
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    OPENSSL_free(ins_elems);
    OPENSSL_free(ins_side);
    return ret;
}

/*
 * A queue that elements are taken out of and added to again: a reader uses
 * the elements it finds, and to miss one means nothing more to it. The read
 * side and the grace period are those of OSSL_RCU_LOCK_FAST, which code
 * outside libcrypto has.
 *
 * The stable elements were added first and so end the queue, behind the
 * ones that come and go. A reader inside the read side must reach every one
 * of them whatever is taken out under it, must never find an element that
 * is retired, and must not find any element twice. The writer takes one
 * element out per round, retires it once the grace period has passed, and
 * adds back the one it retired half a cycle before.
 */
#define DEL_STABLE 32
#define DEL_CHURN 32
#define DEL_ROUNDS 20000
/*
 * The writer stops after this long with fewer rounds done. A grace period
 * lasts until every reader has left the read side, and a reader that is not
 * running leaves it a time slice later, which is most rounds on a machine
 * with fewer processors than the test has threads.
 */
#define DEL_MAX_MS 2000

static OSSL_QUEUE del_queue;
static RITEM del_elems[DEL_STABLE + DEL_CHURN];
static OSSL_RCU_LOCK_FAST del_lock;
static TSAN_QUALIFIER int del_stop;

static void rcu_del_reader_fn(void)
{
    RITEM *p;
    unsigned int token;
    int errs = 0, stable, steps;

    rcu_reader_ready();
    while (!tsan_load(&del_stop) && errs == 0) {
        ossl_rcu_read_lock_fast(&del_lock, &token);
        stable = steps = 0;
        OSSL_QUEUE_FOREACH_RCU (p, pub, &del_queue) {
            if (p->val != p->key + 1)
                errs++;
            if (p->key < DEL_STABLE)
                stable++;
            if (++steps > DEL_STABLE + DEL_CHURN) {
                errs++;
                break;
            }
        }
        ossl_rcu_read_unlock_fast(&del_lock, token);
        if (stable != DEL_STABLE)
            errs++;
    }
    rcu_reader_done(errs);
}

static int test_rcu_del_threads(void)
{
    thread_t readers[RCU_READERS];
    RITEM *e;
    OSSL_TIME deadline;
    int i, r, started = 0, ret = 0;

    if (!ossl_rcu_lock_init_fast(&del_lock))
        return TEST_skip("no OSSL_RCU_LOCK_FAST in this build");
#if defined(__aarch64__) && defined(__linux__)
    /*
     * Not on AArch64 Linux, where the tests may run under qemu-user, for the
     * reason that test_rcu_fast of threadstest.c gives: QEMU without its fix
     * "target/arm: Fix RCsc ordering of store-release instructions" lets
     * ossl_synchronize_rcu_fast() return with a reader on the read side. The
     * reader then sees the element that the writer retires below, through no
     * fault of the queue or of the lock.
     */
    return TEST_skip("QEMU can reorder a stlr and the ldar after it");
#endif /* defined(__aarch64__) && defined(__linux__) */
    tsan_store(&del_stop, 0);
    ossl_queue_init(&del_queue);
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(rcu_count_lock))
        goto end;
    for (i = 0; i < DEL_STABLE + DEL_CHURN; i++) {
        del_elems[i].key = i;
        del_elems[i].val = i + 1;
        ossl_queue_pub_init_elem(&del_elems[i]);
        ossl_queue_add_head_rcu(&del_queue, &del_elems[i].ossl_queue_pub);
    }

    if (!rcu_start_readers(readers, &started, rcu_del_reader_fn))
        goto join;
    deadline = ossl_time_add(ossl_time_now(), ossl_ms2time(DEL_MAX_MS));
    for (r = 0; r < DEL_ROUNDS; r++) {
        if (ossl_time_compare(ossl_time_now(), deadline) >= 0)
            break;
        e = &del_elems[DEL_STABLE + r % DEL_CHURN];
        if (ossl_queue_pub_hashed(e)) {
            ossl_qnode_del_rcu(&e->ossl_queue_pub);
            ossl_synchronize_rcu_fast(&del_lock);
            /* No reader can reach it now; one that did would see this */
            e->val = 0;
        }
        e = &del_elems[DEL_STABLE + (r + DEL_CHURN / 2) % DEL_CHURN];
        if (!ossl_queue_pub_hashed(e)) {
            e->val = e->key + 1;
            ossl_queue_add_head_rcu(&del_queue, &e->ossl_queue_pub);
        }
    }
    ret = 1;
join:
    tsan_store(&del_stop, 1);
    if (!rcu_join_readers(readers, started))
        ret = 0;
end:
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    return ret;
}

/*
 * A queue that elements are taken out of, read by readers to which no longer
 * finding an element has to mean something: the writer marks an element
 * retired in |ret_retired|, which is not part of the element, before it
 * takes the element out, and a reader that does not find an element relies
 * on the mark being there. That needs the acquire of the walk: the pointer
 * that took the reader past the element was stored after the mark was
 * written.
 *
 * Each round starts with every element in the queue and ends with none. The
 * readers walk until they find the queue empty, inside the read side as a
 * reader of such a queue does; the elements are not freed or added again
 * before the readers have gone, so the writer needs no grace period.
 */
#define RET_ELEMS 256
#define RET_ROUNDS 64

static OSSL_QUEUE ret_queue;
static RITEM ret_elems[RET_ELEMS];
static int ret_retired[RET_ELEMS];
static OSSL_RCU_LOCK_FAST ret_lock;

static void rcu_order_del_reader_fn(void)
{
    RITEM *p;
    unsigned char found[RET_ELEMS];
    unsigned int token;
    int errs = 0, n = -1, i;

    rcu_reader_ready();
    while (n != 0 && errs == 0) {
        memset(found, 0, sizeof(found));
        n = 0;
        ossl_rcu_read_lock_fast(&ret_lock, &token);
        OSSL_QUEUE_FOREACH_RCU (p, pub, &ret_queue) {
            if (n++ == RET_ELEMS || found[p->key]) {
                errs++;
                break;
            }
            found[p->key] = 1;
        }
        /*
         * What it no longer finds was marked retired first. This is checked
         * before the unlock, which is a full barrier on some platforms and
         * would hide that the walk is missing its acquire.
         */
        for (i = 0; i < RET_ELEMS; i++)
            if (!found[i] && ret_retired[i] != 1)
                errs++;
        ossl_rcu_read_unlock_fast(&ret_lock, token);
    }
    rcu_reader_done(errs);
}

static int test_rcu_order_del_threads(void)
{
    thread_t readers[RCU_READERS];
    int order[RET_ELEMS];
    int i, j, t, r, started = 0, ret = 0;

    if (!ossl_rcu_lock_init_fast(&ret_lock))
        return TEST_skip("no OSSL_RCU_LOCK_FAST in this build");
    rcu_count_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(rcu_count_lock))
        goto end;

    for (r = 0; r < RET_ROUNDS; r++) {
        /* No reader is running: the queue is set up by plain writes */
        ossl_queue_init(&ret_queue);
        for (i = 0; i < RET_ELEMS; i++) {
            ret_elems[i].key = i;
            ret_elems[i].val = i + 1;
            ret_retired[i] = 0;
            ossl_queue_pub_init_elem(&ret_elems[i]);
            ossl_queue_add_head_rcu(&ret_queue, &ret_elems[i].ossl_queue_pub);
            order[i] = i;
        }
        /* Take them out in no particular order */
        for (i = RET_ELEMS - 1; i > 0; i--) {
            j = (int)(test_random() % (uint32_t)(i + 1));
            t = order[i];
            order[i] = order[j];
            order[j] = t;
        }

        if (!rcu_start_readers(readers, &started, rcu_order_del_reader_fn)) {
            /* Let the readers that did start see the queue empty */
            for (i = 0; i < RET_ELEMS; i++) {
                ret_retired[order[i]] = 1;
                ossl_qnode_del_rcu(&ret_elems[order[i]].ossl_queue_pub);
            }
            (void)rcu_join_readers(readers, started);
            goto end;
        }
        for (i = 0; i < RET_ELEMS; i++) {
            /* The mark, then the removal: the order the readers rely on */
            ret_retired[order[i]] = 1;
            ossl_qnode_del_rcu(&ret_elems[order[i]].ossl_queue_pub);
        }
        if (!rcu_join_readers(readers, started))
            goto end;
    }
    ret = 1;
end:
    CRYPTO_THREAD_lock_free(rcu_count_lock);
    return ret;
}
#endif /* defined(QUEUE_TEST_THREADS) */

/*
 * OSSL_CPU_PREFETCH() in the walk of a queue.
 *
 * A queue is walked from one element to the next, and where its elements
 * are not in the cache each step waits for a miss before it knows where the
 * step after it goes. The walk cannot get ahead of that, but it need not
 * stand still either: OSSL_QUEUE_FOREACH_DELSAFE has the address of the next
 * element before its body runs, so the body can ask for that element first
 * and work on this one while it loads.
 *
 * That pays when the work is long enough to hide a miss, and not so long
 * that the miss is lost in it. What the walk does here to an element is a
 * MAC of a small datagram under the element's secret, which is of that
 * order. A walk that only reads a field of each element gains nothing: the
 * CPU is by itself at the next element as soon as its address is known.
 *
 * An element is one cache line on most CPUs, and the test puts each on a
 * line of its own, so that the prefetch of an element brings all of it. The
 * node is two pointers, so the padding that fills the line is worked out
 * from the size of the fields and not written down as a number.
 */
#define PF_LINE 64

#define PITEM_FIELDS       \
    OSSL_QUEUE_MEMBER(pf); \
    uint64_t visits;       \
    uint64_t mac;          \
    unsigned char secret[OSSL_SIPHASH24_KEY_SIZE]

struct pitem_fields_st {
    PITEM_FIELDS;
};

typedef struct pitem_st {
    PITEM_FIELDS;
    unsigned char pad[PF_LINE - sizeof(struct pitem_fields_st) % PF_LINE];
} PITEM;

DEFINE_QUEUE_OF(pf, PITEM);

#define PF_DEFAULT_BITS 12
#define PF_MAX_BITS 24
#define PF_ROUNDS 2

/* The queue has 1 << pf_bits elements; the times are reported if asked for */
static int pf_bits = PF_DEFAULT_BITS;
static int pf_report = 0;

static unsigned char pf_dgram[256];

static uint64_t pf_visit(PITEM *p)
{
    p->visits++;
    p->mac = ossl_siphash24_u64(p->secret, pf_dgram, sizeof(pf_dgram));
    return p->mac;
}

typedef uint64_t (*pf_walk_fn)(OSSL_QUEUE *q, size_t *count);

/* Both walks return a digest of what they did, which depends on the order */
static uint64_t pf_walk_plain(OSSL_QUEUE *q, size_t *count)
{
    PITEM *p, *pn;
    uint64_t digest = 0;

    *count = 0;
    OSSL_QUEUE_FOREACH_DELSAFE (p, pn, pf, q) {
        digest = ossl_hash_mix64(digest ^ pf_visit(p));
        (*count)++;
    }
    return digest;
}

static uint64_t pf_walk_prefetch(OSSL_QUEUE *q, size_t *count)
{
    PITEM *p, *pn;
    uint64_t digest = 0;

    *count = 0;
    OSSL_QUEUE_FOREACH_DELSAFE (p, pn, pf, q) {
        /* NULL behind the last element */
        OSSL_CPU_PREFETCH(pn);
        digest = ossl_hash_mix64(digest ^ pf_visit(p));
        (*count)++;
    }
    return digest;
}

/*
 * The body of such a walk may take the element it is on out of the queue
 * and free it, as the body of any OSSL_QUEUE_FOREACH_DELSAFE may. The
 * prefetch is of the next element, which the body leaves alone. This walk
 * removes every second element and overwrites it.
 */
static size_t pf_walk_del(OSSL_QUEUE *q)
{
    PITEM *p, *pn;
    size_t pos = 0, removed = 0;

    OSSL_QUEUE_FOREACH_DELSAFE (p, pn, pf, q) {
        OSSL_CPU_PREFETCH(pn);
        if (pos % 2 == 1) {
            ossl_queue_pf_del(p);
            memset(p, 0xa5, sizeof(*p));
            removed++;
        }
        pos++;
    }
    return removed;
}

static int pf_time_walk(pf_walk_fn walk, OSSL_QUEUE *q, size_t n,
    uint64_t *digest, uint64_t *best)
{
    OSSL_TIME start = ossl_time_now();
    uint64_t ticks;
    size_t count;

    *digest = walk(q, &count);
    ticks = ossl_time2ticks(ossl_time_subtract(ossl_time_now(), start));
    if (ticks < *best)
        *best = ticks;
    return TEST_size_t_eq(count, n);
}

static int test_prefetch_walk(void)
{
    OSSL_QUEUE q = OSSL_QUEUE_INIT;
    const size_t n = (size_t)1 << pf_bits;
    unsigned char *raw = NULL;
    uint32_t *order = NULL, tmp;
    PITEM *items, *p;
    const PITEM *cp;
    uint64_t plain, prefetched, t_plain = UINT64_MAX, t_prefetched = UINT64_MAX;
    size_t i, j, count = 0;
    int ret = 0;

    /* The argument is evaluated once, whatever the compiler; NULL is taken */
    OSSL_CPU_PREFETCH(&pf_dgram[count++]);
    OSSL_CPU_PREFETCH(NULL);
    if (!TEST_size_t_eq(count, 1)
        || !TEST_size_t_eq(sizeof(PITEM) % PF_LINE, 0))
        goto end;

    if (!TEST_ptr(raw = OPENSSL_zalloc((n + 1) * sizeof(*items)))
        || !TEST_ptr(order = OPENSSL_malloc(n * sizeof(*order))))
        goto end;
    items = (PITEM *)(raw + PF_LINE - (uintptr_t)raw % PF_LINE);

    /*
     * Link the elements in an order that has nothing to do with where they
     * are in memory, as elements that were allocated and freed for a while
     * are: order[] is shuffled.
     */
    for (i = 0; i < n; i++)
        order[i] = (uint32_t)i;
    for (i = n - 1; i > 0; i--) {
        j = test_random() % (i + 1);
        tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }
    for (i = 0; i < sizeof(pf_dgram); i++)
        pf_dgram[i] = (unsigned char)i;
    for (i = 0; i < n; i++) {
        p = &items[order[i]];
        memcpy(p->secret, &order[i], sizeof(order[i]));
        ossl_queue_pf_add(&q, p);
    }

    /* With and without the prefetch, the walk is the same walk */
    for (i = 0; i < PF_ROUNDS; i++) {
        if (!pf_time_walk(pf_walk_plain, &q, n, &plain, &t_plain)
            || !pf_time_walk(pf_walk_prefetch, &q, n, &prefetched,
                &t_prefetched)
            || !TEST_uint64_t_eq(plain, prefetched))
            goto end;
    }
    for (i = 0; i < n; i++)
        if (!TEST_uint64_t_eq(items[i].visits, 2 * PF_ROUNDS))
            goto end;
    if (pf_report)
        TEST_info("walk of %zu elements: %.1f ns an element, "
                  "%.1f ns with the next one prefetched",
            n, (double)t_plain / (double)n, (double)t_prefetched / (double)n);

    /*
     * The queue was walked from the element that was added last. Of the
     * walk that removes, what is left is every second element from there.
     */
    if (!TEST_size_t_eq(pf_walk_del(&q), n / 2))
        goto end;
    count = 0;
    OSSL_QUEUE_FOREACH (cp, pf, &q) {
        if (!TEST_size_t_lt(2 * count, n)
            || !TEST_ptr_eq(cp, &items[order[n - 1 - 2 * count]])
            || !TEST_ptr_eq(*cp->ossl_queue_pf.prev, &cp->ossl_queue_pf))
            goto end;
        count++;
    }
    ret = TEST_size_t_eq(count, n - n / 2);
end:
    OPENSSL_free(order);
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
            "Walk 1 << n elements in test_prefetch_walk and report the times" },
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
                || !TEST_int_ge(pf_bits, 0)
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

    ADD_TEST(test_node_ops);
    ADD_TEST(test_typed_queue);
    ADD_TEST(test_tail);
    ADD_TEST(test_rcu_walks);
#if defined(QUEUE_TEST_THREADS)
    ADD_TEST(test_rcu_insert_threads);
    ADD_TEST(test_rcu_del_threads);
    ADD_TEST(test_rcu_order_del_threads);
#endif /* defined(QUEUE_TEST_THREADS) */
    ADD_TEST(test_prefetch_walk);
    return 1;
}
