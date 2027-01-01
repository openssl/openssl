/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/quic_pmtud.h"

void ossl_quic_pmtud_init(QUIC_PMTUD *pmtud)
{
    pmtud->state = QUIC_PMTUD_STATE_DISABLED;
    pmtud->plpmtu = QUIC_PMTUD_BASE;
    pmtud->max = QUIC_PMTUD_BASE;
    pmtud->fail = QUIC_PMTUD_BASE + 1;
    pmtud->next = 0;
    pmtud->probe = 0;
    pmtud->probe_pn = QUIC_PN_INVALID;
    pmtud->probe_losses = 0;
    pmtud->largest_acked_large = QUIC_PN_INVALID;
    pmtud->large_losses = 0;
    pmtud->raise_time = ossl_time_infinite();
}

static void pmtud_complete(QUIC_PMTUD *pmtud, OSSL_TIME now)
{
    pmtud->state = QUIC_PMTUD_STATE_COMPLETE;
    pmtud->next = 0;

    if (pmtud->plpmtu < pmtud->max)
        pmtud->raise_time
            = ossl_time_add(now, ossl_ms2time(QUIC_PMTUD_RAISE_TIMER_MS));
    else
        pmtud->raise_time = ossl_time_infinite();
}

/* Picks the size of the next probe, or ends the search. */
static void pmtud_plan(QUIC_PMTUD *pmtud, OSSL_TIME now)
{
    pmtud->probe_losses = 0;

    if (pmtud->fail > pmtud->max) {
        /* No size failed: try the largest, which most paths carry. */
        if (pmtud->plpmtu >= pmtud->max)
            pmtud_complete(pmtud, now);
        else
            pmtud->next = pmtud->max;
        return;
    }

    if (pmtud->fail <= pmtud->plpmtu
        || pmtud->fail - pmtud->plpmtu <= QUIC_PMTUD_SEARCH_STEP) {
        pmtud_complete(pmtud, now);
        return;
    }

    pmtud->next = pmtud->plpmtu + (pmtud->fail - pmtud->plpmtu) / 2;
}

/*
 * Falls back to the BASE_PLPMTU and searches again, below fail (or up to max
 * if fail is above it).
 */
static void pmtud_restart(QUIC_PMTUD *pmtud, size_t fail, OSSL_TIME now)
{
    pmtud->state = QUIC_PMTUD_STATE_SEARCHING;
    pmtud->plpmtu = QUIC_PMTUD_BASE;
    pmtud->fail = fail;
    /* What becomes of a probe still in flight no longer counts. */
    pmtud->probe = 0;
    pmtud->large_losses = 0;
    pmtud_plan(pmtud, now);
}

void ossl_quic_pmtud_start(QUIC_PMTUD *pmtud, size_t max, OSSL_TIME now)
{
    if (max <= QUIC_PMTUD_BASE) {
        pmtud->state = QUIC_PMTUD_STATE_DISABLED;
        return;
    }

    pmtud->max = max;
    pmtud->largest_acked_large = QUIC_PN_INVALID;
    pmtud_restart(pmtud, max + 1, now);
}

size_t ossl_quic_pmtud_get_plpmtu(const QUIC_PMTUD *pmtud)
{
    return pmtud->plpmtu;
}

size_t ossl_quic_pmtud_get_probe_size(QUIC_PMTUD *pmtud, OSSL_TIME now)
{
    if (pmtud->state == QUIC_PMTUD_STATE_DISABLED || pmtud->probe != 0)
        return 0;

    if (pmtud->state == QUIC_PMTUD_STATE_COMPLETE) {
        if (ossl_time_compare(now, pmtud->raise_time) < 0)
            return 0;

        /* The path may carry more now (RFC 8899 s. 5.1.1). */
        pmtud->state = QUIC_PMTUD_STATE_SEARCHING;
        pmtud->fail = pmtud->max + 1;
        pmtud_plan(pmtud, now);
        if (pmtud->state != QUIC_PMTUD_STATE_SEARCHING)
            return 0;
    }

    return pmtud->next;
}

void ossl_quic_pmtud_on_probe_sent(QUIC_PMTUD *pmtud, size_t size, QUIC_PN pn)
{
    pmtud->probe = size;
    pmtud->probe_pn = pn;
}

/* Whether pn is the probe in flight. */
static int pmtud_is_probe(const QUIC_PMTUD *pmtud, QUIC_PN pn)
{
    return pmtud->probe != 0 && pn == pmtud->probe_pn;
}

int ossl_quic_pmtud_on_pkt_acked(QUIC_PMTUD *pmtud, QUIC_PN pn, size_t size,
    int is_probe, OSSL_TIME now)
{
    int changed = 0;

    if (pmtud->state == QUIC_PMTUD_STATE_DISABLED)
        return 0;

    if (is_probe) {
        if (!pmtud_is_probe(pmtud, pn))
            return 0;

        pmtud->probe = 0;
        if (size > pmtud->plpmtu) {
            pmtud->plpmtu = size;
            changed = 1;
        }

        pmtud_plan(pmtud, now);
    }

    if (size > QUIC_PMTUD_BASE
        && (pmtud->largest_acked_large == QUIC_PN_INVALID
            || pn > pmtud->largest_acked_large)) {
        pmtud->largest_acked_large = pn;
        pmtud->large_losses = 0;
    }

    return changed;
}

int ossl_quic_pmtud_on_pkt_lost(QUIC_PMTUD *pmtud, QUIC_PN pn, size_t size,
    int is_probe, OSSL_TIME now)
{
    if (pmtud->state == QUIC_PMTUD_STATE_DISABLED)
        return 0;

    if (is_probe) {
        if (!pmtud_is_probe(pmtud, pn))
            return 0;

        pmtud->probe = 0;
        if (size >= pmtud->fail) {
            /* The size already failed, for example as too large to send. */
            pmtud_plan(pmtud, now);
        } else if (++pmtud->probe_losses >= QUIC_PMTUD_MAX_PROBES) {
            pmtud->fail = size;
            pmtud_plan(pmtud, now);
        }

        return 0;
    }

    /*
     * Black hole detection. The ACKM declares a packet lost only once a packet
     * sent after it is acknowledged; if that packet had been larger than the
     * BASE_PLPMTU, largest_acked_large would be above pn.
     */
    if (pmtud->plpmtu <= QUIC_PMTUD_BASE || size <= QUIC_PMTUD_BASE)
        return 0;

    if (pmtud->largest_acked_large != QUIC_PN_INVALID
        && pn < pmtud->largest_acked_large)
        return 0;

    if (++pmtud->large_losses < QUIC_PMTUD_BLACK_HOLE_LOSSES)
        return 0;

    pmtud_restart(pmtud, pmtud->plpmtu, now);
    return 1;
}

int ossl_quic_pmtud_on_pto(QUIC_PMTUD *pmtud, uint32_t pto_count,
    OSSL_TIME now)
{
    if (pmtud->state == QUIC_PMTUD_STATE_DISABLED
        || pmtud->plpmtu <= QUIC_PMTUD_BASE
        || pto_count < QUIC_PMTUD_BLACK_HOLE_PTOS)
        return 0;

    /*
     * The path may have stopped carrying packets of any size, so no size is
     * taken as failed: the search tries the largest again.
     */
    pmtud_restart(pmtud, pmtud->max + 1, now);
    return 1;
}

int ossl_quic_pmtud_on_too_large(QUIC_PMTUD *pmtud, size_t size,
    OSSL_TIME now)
{
    if (pmtud->state == QUIC_PMTUD_STATE_DISABLED
        || size <= QUIC_PMTUD_BASE)
        return 0;

    if (size < pmtud->fail)
        pmtud->fail = size;

    if (size <= pmtud->plpmtu) {
        /* The PLPMTU itself is too large now. */
        pmtud_restart(pmtud, pmtud->fail, now);
        return 1;
    }

    if (pmtud->probe == size) {
        /* The probe never left: try the next size now. */
        pmtud->probe = 0;
        pmtud_plan(pmtud, now);
    }

    return 0;
}
