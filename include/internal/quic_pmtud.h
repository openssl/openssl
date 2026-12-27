/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_QUIC_PMTUD_H
#define OSSL_QUIC_PMTUD_H

#include <stddef.h>
#include "internal/quic_types.h"
#include "internal/time.h"

#ifndef OPENSSL_NO_QUIC

/*
 * QUIC Path MTU Discovery
 * =======================
 *
 * Datagram Packetization Layer PMTU Discovery (DPLPMTUD, RFC 8899, applied to
 * QUIC by RFC 9000 s. 14.3). A connection starts with datagrams of
 * QUIC_MIN_INITIAL_DGRAM_LEN (1200) bytes, the BASE_PLPMTU. Once the handshake
 * is confirmed, the channel sends probes: 1-RTT packets with a PING frame and
 * PADDING, which fill a datagram of the size to test. A probe that is
 * acknowledged raises the PLPMTU, the largest datagram the path is known to
 * carry. A size whose probe is lost QUIC_PMTUD_MAX_PROBES times in a row is
 * taken as too large. The search tries the largest size first, as most paths
 * carry it, and then halves the gap between the largest size that worked and
 * the smallest that failed.
 *
 * The PLPMTU falls back to the BASE_PLPMTU when the path stops carrying it
 * (black hole detection, RFC 8899 s. 4.3), and the search starts again:
 *
 *   - when QUIC_PMTUD_BLACK_HOLE_LOSSES packets larger than the BASE_PLPMTU
 *     are lost while a smaller packet sent after them is acknowledged, and no
 *     larger packet sent after them is;
 *
 *   - when QUIC_PMTUD_BLACK_HOLE_PTOS probe timeouts in a row bring no
 *     acknowledgement at all; or
 *
 *   - when the system refuses to send a datagram for its size (EMSGSIZE).
 *
 * This object only decides. The channel sends the probes, reports what became
 * of them and of the other packets of the application data packet number
 * space, and applies the PLPMTU to the QTX and the congestion controller.
 */

/* The size that each path must carry (BASE_PLPMTU). */
#define QUIC_PMTUD_BASE QUIC_MIN_INITIAL_DGRAM_LEN

/*
 * The default largest size to probe: an Ethernet MTU of 1500 bytes less the
 * headers of IPv6 (40) and UDP (8), as other QUIC stacks use.
 */
#define QUIC_PMTUD_DEFAULT_MAX 1452

/* The number of lost probes of one size that makes the size fail. */
#define QUIC_PMTUD_MAX_PROBES 3

/* The search stops when the sizes that work and fail are this close. */
#define QUIC_PMTUD_SEARCH_STEP 16

/* The black hole thresholds; see above. */
#define QUIC_PMTUD_BLACK_HOLE_LOSSES 3
#define QUIC_PMTUD_BLACK_HOLE_PTOS 2

/*
 * When a search ends below the largest size, a new search starts this long
 * after (PMTU_RAISE_TIMER, RFC 8899 s. 5.1.1).
 */
#define QUIC_PMTUD_RAISE_TIMER_MS (600 * 1000)

#define QUIC_PMTUD_STATE_DISABLED 0
#define QUIC_PMTUD_STATE_SEARCHING 1
#define QUIC_PMTUD_STATE_COMPLETE 2

typedef struct quic_pmtud_st {
    /* One of QUIC_PMTUD_STATE_*. */
    int state;

    /* The largest datagram the path is known to carry (PLPMTU). */
    size_t plpmtu;

    /* The largest size to probe (MAX_PLPMTU). */
    size_t max;

    /*
     * The smallest size known to fail, or max + 1 if none. The search tries
     * only sizes between plpmtu and this.
     */
    size_t fail;

    /* The size of the next probe, or 0 if none is due. */
    size_t next;

    /* The probe in flight: its size (0 if none) and packet number. */
    size_t probe;
    QUIC_PN probe_pn;

    /* The number of probes of size next that were lost in a row. */
    unsigned int probe_losses;

    /*
     * Black hole detection: the largest packet number of an acknowledged
     * packet larger than the BASE_PLPMTU (or QUIC_PN_INVALID), and the number
     * of larger packets sent after it that were lost.
     */
    QUIC_PN largest_acked_large;
    unsigned int large_losses;

    /* In state COMPLETE below max, when to search again. */
    OSSL_TIME raise_time;
} QUIC_PMTUD;

/* Initialises the state as DISABLED, with a PLPMTU of QUIC_PMTUD_BASE. */
void ossl_quic_pmtud_init(QUIC_PMTUD *pmtud);

/*
 * Starts the search for sizes up to max at the time now. Leaves the state
 * DISABLED if max is not larger than QUIC_PMTUD_BASE.
 */
void ossl_quic_pmtud_start(QUIC_PMTUD *pmtud, size_t max, OSSL_TIME now);

/* The PLPMTU: the largest datagram size to send. */
size_t ossl_quic_pmtud_get_plpmtu(const QUIC_PMTUD *pmtud);

/*
 * The size of the probe to send at the time now, or 0 if none is due. A probe
 * is due when the search needs one and no probe is in flight.
 */
size_t ossl_quic_pmtud_get_probe_size(QUIC_PMTUD *pmtud, OSSL_TIME now);

/* Records that the probe of the given size went out as packet pn. */
void ossl_quic_pmtud_on_probe_sent(QUIC_PMTUD *pmtud, size_t size, QUIC_PN pn);

/*
 * Report the acknowledgement or loss of a packet of the application data
 * packet number space: its number, its size in bytes and whether it was a
 * probe. They return 1 if the PLPMTU changed.
 */
int ossl_quic_pmtud_on_pkt_acked(QUIC_PMTUD *pmtud, QUIC_PN pn, size_t size,
    int is_probe, OSSL_TIME now);
int ossl_quic_pmtud_on_pkt_lost(QUIC_PMTUD *pmtud, QUIC_PN pn, size_t size,
    int is_probe, OSSL_TIME now);

/*
 * Reports the number of probe timeouts in a row (the PTO count of RFC 9002).
 * Returns 1 if the PLPMTU changed.
 */
int ossl_quic_pmtud_on_pto(QUIC_PMTUD *pmtud, uint32_t pto_count,
    OSSL_TIME now);

/*
 * Reports that the system refused to send a datagram of the given size as too
 * large. Returns 1 if the PLPMTU changed.
 */
int ossl_quic_pmtud_on_too_large(QUIC_PMTUD *pmtud, size_t size,
    OSSL_TIME now);

#endif

#endif
