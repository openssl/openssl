/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/quic_pmtud.h"
#include "testutil.h"

/*
 * A path that carries datagrams of up to path_mtu bytes: each probe due is
 * sent and acknowledged or lost, until no probe is due. Returns the number of
 * probes sent.
 */
static size_t run_search(QUIC_PMTUD *p, size_t path_mtu, QUIC_PN *pn,
    OSSL_TIME now)
{
    size_t size, probes = 0;

    while ((size = ossl_quic_pmtud_get_probe_size(p, now)) != 0
        && probes < 100) {
        ossl_quic_pmtud_on_probe_sent(p, size, *pn);
        if (size <= path_mtu)
            ossl_quic_pmtud_on_pkt_acked(p, *pn, size, 1, now);
        else
            ossl_quic_pmtud_on_pkt_lost(p, *pn, size, 1, now);
        ++*pn;
        ++probes;
    }

    return probes;
}

static int test_disabled(void)
{
    QUIC_PMTUD p;

    ossl_quic_pmtud_init(&p);
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), QUIC_PMTUD_BASE)
        || !TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, ossl_time_zero()), 0))
        return 0;

    /* A peer which takes no more than the BASE_PLPMTU. */
    ossl_quic_pmtud_start(&p, QUIC_PMTUD_BASE, ossl_time_zero());
    if (!TEST_int_eq(p.state, QUIC_PMTUD_STATE_DISABLED)
        || !TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, ossl_time_zero()), 0))
        return 0;

    /* Nothing changes it then. */
    if (!TEST_false(ossl_quic_pmtud_on_pto(&p, 5, ossl_time_zero()))
        || !TEST_false(ossl_quic_pmtud_on_too_large(&p, 1300, ossl_time_zero()))
        || !TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, 1, 1300, 0,
            ossl_time_zero())))
        return 0;

    return TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), QUIC_PMTUD_BASE);
}

/* A path which carries the largest size takes one probe. */
static int test_search_max(void)
{
    QUIC_PMTUD p;
    QUIC_PN pn = 10;

    ossl_quic_pmtud_init(&p);
    ossl_quic_pmtud_start(&p, 1452, ossl_time_zero());
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, ossl_time_zero()),
            1452)
        || !TEST_size_t_eq(run_search(&p, 1500, &pn, ossl_time_zero()), 1)
        || !TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), 1452)
        || !TEST_int_eq(p.state, QUIC_PMTUD_STATE_COMPLETE))
        return 0;

    /* At the largest size, there is nothing to search for later. */
    return TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p,
                              ossl_seconds2time(100000)),
        0);
}

/*
 * Paths which carry less: the search ends below the size the path carries,
 * by less than QUIC_PMTUD_SEARCH_STEP, after QUIC_PMTUD_MAX_PROBES lost probes
 * of each size that failed.
 */
static const size_t path_mtus[] = { 1201, 1250, 1280, 1350, 1400, 1451 };

static int test_search_lower(int idx)
{
    QUIC_PMTUD p;
    QUIC_PN pn = 0;
    size_t mtu = path_mtus[idx], probes;

    ossl_quic_pmtud_init(&p);
    ossl_quic_pmtud_start(&p, 1452, ossl_time_zero());
    probes = run_search(&p, mtu, &pn, ossl_time_zero());

    if (!TEST_int_eq(p.state, QUIC_PMTUD_STATE_COMPLETE)
        || !TEST_size_t_le(ossl_quic_pmtud_get_plpmtu(&p), mtu)
        || !TEST_size_t_ge(ossl_quic_pmtud_get_plpmtu(&p) + QUIC_PMTUD_SEARCH_STEP,
            mtu)
        || !TEST_size_t_le(probes, 30))
        return 0;

    /* No size that the path carries was taken as failed. */
    return TEST_size_t_gt(p.fail, mtu);
}

/* A probe is lost twice, then gets through: the size works. */
static int test_probe_retry(void)
{
    QUIC_PMTUD p;
    OSSL_TIME now = ossl_time_zero();

    ossl_quic_pmtud_init(&p);
    ossl_quic_pmtud_start(&p, 1452, now);

    ossl_quic_pmtud_on_probe_sent(&p, 1452, 1);
    ossl_quic_pmtud_on_pkt_lost(&p, 1, 1452, 1, now);
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, now), 1452))
        return 0;

    ossl_quic_pmtud_on_probe_sent(&p, 1452, 2);
    ossl_quic_pmtud_on_pkt_lost(&p, 2, 1452, 1, now);
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, now), 1452))
        return 0;

    ossl_quic_pmtud_on_probe_sent(&p, 1452, 3);
    /* No new probe while one is in flight. */
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, now), 0))
        return 0;

    /* What becomes of an older packet number is not the probe's. */
    if (!TEST_false(ossl_quic_pmtud_on_pkt_acked(&p, 2, 1452, 1, now))
        || !TEST_true(ossl_quic_pmtud_on_pkt_acked(&p, 3, 1452, 1, now)))
        return 0;

    return TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), 1452);
}

/* Searches again PMTU_RAISE_TIMER after a search that ended low. */
static int test_raise_timer(void)
{
    QUIC_PMTUD p;
    QUIC_PN pn = 0;
    OSSL_TIME t0 = ossl_seconds2time(5);
    OSSL_TIME before = ossl_time_add(t0,
        ossl_ms2time(QUIC_PMTUD_RAISE_TIMER_MS - 1));
    OSSL_TIME after = ossl_time_add(t0, ossl_ms2time(QUIC_PMTUD_RAISE_TIMER_MS));

    ossl_quic_pmtud_init(&p);
    ossl_quic_pmtud_start(&p, 1452, t0);
    run_search(&p, 1300, &pn, t0);
    if (!TEST_size_t_le(ossl_quic_pmtud_get_plpmtu(&p), 1300)
        || !TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, before), 0)
        || !TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, after), 1452))
        return 0;

    /* The path carries all now. */
    run_search(&p, 1500, &pn, after);
    return TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), 1452);
}

/*
 * Black hole detection by losses: large packets are lost while a smaller one
 * sent after them gets through.
 */
static int test_black_hole_losses(void)
{
    QUIC_PMTUD p;
    QUIC_PN pn = 0;
    OSSL_TIME now = ossl_time_zero();
    unsigned int i;

    ossl_quic_pmtud_init(&p);
    ossl_quic_pmtud_start(&p, 1452, now);
    run_search(&p, 1500, &pn, now);
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), 1452))
        return 0;

    /* Large packets 100 to 102 are acknowledged. */
    for (i = 100; i <= 102; ++i)
        ossl_quic_pmtud_on_pkt_acked(&p, i, 1452, 0, now);

    /* Losses of packets sent before 102 do not count: 102 got through. */
    for (i = 90; i < 100; ++i)
        if (!TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, i, 1452, 0, now)))
            return 0;

    /* Nor do losses of packets no larger than the BASE_PLPMTU. */
    for (i = 103; i < 110; ++i)
        if (!TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, i, QUIC_PMTUD_BASE, 0,
                now)))
            return 0;

    /* Nor those of probes. */
    for (i = 110; i < 120; ++i)
        if (!TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, i, 1452, 1, now)))
            return 0;

    /* Two large ones are lost, then a large one is acknowledged. */
    if (!TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, 120, 1452, 0, now))
        || !TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, 121, 1452, 0, now)))
        return 0;
    ossl_quic_pmtud_on_pkt_acked(&p, 122, 1452, 0, now);

    /* Three after the last that was acknowledged make a black hole. */
    if (!TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, 123, 1452, 0, now))
        || !TEST_false(ossl_quic_pmtud_on_pkt_lost(&p, 124, 1300, 0, now))
        || !TEST_true(ossl_quic_pmtud_on_pkt_lost(&p, 125, 1452, 0, now))
        || !TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), QUIC_PMTUD_BASE))
        return 0;

    /* The size that failed is not tried again: the search goes below it. */
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, now),
            (QUIC_PMTUD_BASE + 1452) / 2))
        return 0;

    run_search(&p, 1400, &pn, now);
    return TEST_size_t_le(ossl_quic_pmtud_get_plpmtu(&p), 1400)
        && TEST_size_t_ge(ossl_quic_pmtud_get_plpmtu(&p),
            1400 - QUIC_PMTUD_SEARCH_STEP);
}

/* Black hole detection by probe timeouts: no size is taken as failed. */
static int test_black_hole_pto(void)
{
    QUIC_PMTUD p;
    QUIC_PN pn = 0;
    OSSL_TIME now = ossl_time_zero();

    ossl_quic_pmtud_init(&p);
    ossl_quic_pmtud_start(&p, 1452, now);
    run_search(&p, 1500, &pn, now);

    if (!TEST_false(ossl_quic_pmtud_on_pto(&p, 0, now))
        || !TEST_false(ossl_quic_pmtud_on_pto(&p, QUIC_PMTUD_BLACK_HOLE_PTOS - 1,
            now))
        || !TEST_true(ossl_quic_pmtud_on_pto(&p, QUIC_PMTUD_BLACK_HOLE_PTOS,
            now))
        || !TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), QUIC_PMTUD_BASE)
        /* Once is enough. */
        || !TEST_false(ossl_quic_pmtud_on_pto(&p, QUIC_PMTUD_BLACK_HOLE_PTOS + 1,
            now))
        || !TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, now), 1452))
        return 0;

    run_search(&p, 1500, &pn, now);
    return TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), 1452);
}

/* The system refuses datagrams that are too large to send (EMSGSIZE). */
static int test_too_large(void)
{
    QUIC_PMTUD p;
    QUIC_PN pn = 0;
    OSSL_TIME now = ossl_time_zero();

    ossl_quic_pmtud_init(&p);
    ossl_quic_pmtud_start(&p, 1452, now);

    /* A probe which never left: the next size is due at once. */
    ossl_quic_pmtud_on_probe_sent(&p, 1452, pn);
    if (!TEST_false(ossl_quic_pmtud_on_too_large(&p, 1452, now))
        || !TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, now),
            (QUIC_PMTUD_BASE + 1452) / 2))
        return 0;

    /* Its loss, found later, changes nothing. */
    ossl_quic_pmtud_on_pkt_lost(&p, pn++, 1452, 1, now);
    if (!TEST_size_t_eq(ossl_quic_pmtud_get_probe_size(&p, now),
            (QUIC_PMTUD_BASE + 1452) / 2))
        return 0;

    run_search(&p, 1400, &pn, now);
    if (!TEST_size_t_le(ossl_quic_pmtud_get_plpmtu(&p), 1400))
        return 0;

    /* The PLPMTU itself is too large now: back to the BASE_PLPMTU. */
    if (!TEST_true(ossl_quic_pmtud_on_too_large(&p,
            ossl_quic_pmtud_get_plpmtu(&p), now))
        || !TEST_size_t_eq(ossl_quic_pmtud_get_plpmtu(&p), QUIC_PMTUD_BASE))
        return 0;

    run_search(&p, 1300, &pn, now);
    if (!TEST_size_t_le(ossl_quic_pmtud_get_plpmtu(&p), 1300)
        || !TEST_size_t_ge(ossl_quic_pmtud_get_plpmtu(&p),
            1300 - QUIC_PMTUD_SEARCH_STEP))
        return 0;

    /* Datagrams no larger than the BASE_PLPMTU are not this object's matter. */
    return TEST_false(ossl_quic_pmtud_on_too_large(&p, QUIC_PMTUD_BASE, now));
}

int setup_tests(void)
{
    ADD_TEST(test_disabled);
    ADD_TEST(test_search_max);
    ADD_ALL_TESTS(test_search_lower, OSSL_NELEM(path_mtus));
    ADD_TEST(test_probe_retry);
    ADD_TEST(test_raise_timer);
    ADD_TEST(test_black_hole_losses);
    ADD_TEST(test_black_hole_pto);
    ADD_TEST(test_too_large);
    return 1;
}
