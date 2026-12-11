/*
 * Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <assert.h>
#include <openssl/configuration.h>
#include <openssl/bio.h>
#include "internal/e_os.h" /* For struct timeval */
#include "quictestlib.h"
#include "ssltestlib.h"
#include "../testutil.h"
#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
#include "../threadstest.h"
#endif
#include "internal/quic_ssl.h"
#include "internal/quic_channel.h"
#include "internal/quic_port.h"
#include "internal/quic_reactor.h"
#include "internal/statem.h"
#include "internal/quic_wire_pkt.h"
#include "internal/quic_record_tx.h"
#include "internal/quic_error.h"
#include "internal/packet.h"
#include "internal/tsan_assist.h"

#define GROWTH_ALLOWANCE 1024

struct noise_args_data_st {
    BIO *cbio;
    BIO *sbio;
    BIO *tracebio;
    int flags;
};

struct qtest_fault {
    QUIC_TSERVER *qtserv;
    /* Latest server channel when using a listener */
    QUIC_CHANNEL *ch;
    unsigned int want_pplain_mutator : 1;
    unsigned int want_handshake_mutator : 1;

    /* Plain packet mutations */
    /* Header for the plaintext packet */
    QUIC_PKT_HDR pplainhdr;
    /* iovec for the plaintext packet data buffer */
    OSSL_QTX_IOVEC pplainio;
    /* Allocated size of the plaintext packet data buffer */
    size_t pplainbuf_alloc;
    qtest_fault_on_packet_plain_cb pplaincb;
    void *pplaincbarg;

    /* Handshake message mutations */
    /* Handshake message buffer */
    unsigned char *handbuf;
    /* Allocated size of the handshake message buffer */
    size_t handbufalloc;
    /* Actual length of the handshake message */
    size_t handbuflen;
    qtest_fault_on_handshake_cb handshakecb;
    void *handshakecbarg;
    qtest_fault_on_enc_ext_cb encextcb;
    void *encextcbarg;

    /* Cipher packet mutations */
    qtest_fault_on_packet_cipher_cb pciphercb;
    void *pciphercbarg;

    /* Datagram mutations */
    qtest_fault_on_datagram_cb datagramcb;
    void *datagramcbarg;
    /* The currently processed message */
    BIO_MSG msg;
    /* Allocated size of msg data buffer */
    size_t msgalloc;
    struct noise_args_data_st noiseargs;
};

static void packet_plain_finish(void *arg);
static void handshake_finish(void *arg);
static void fault_on_new_channel(SSL *conn, QUIC_CHANNEL *ch, void *arg);
static int select_alpn(SSL *ssl, const unsigned char **out,
    unsigned char *out_len, const unsigned char *in,
    unsigned int in_len, void *arg);
static OSSL_TIME qtest_get_time(void);
static void qtest_reset_time(void);

static int using_fake_time = 0;
static OSSL_TIME fake_now;
static CRYPTO_RWLOCK *fake_now_lock = NULL;
static OSSL_TIME start_time;

static OSSL_TIME fake_now_cb(void *arg)
{
    return qtest_get_time();
}

static void noise_msg_callback(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl,
    void *arg)
{
    struct noise_args_data_st *noiseargs = (struct noise_args_data_st *)arg;

    if (content_type == SSL3_RT_QUIC_FRAME_FULL) {
        PACKET pkt;
        uint64_t frame_type;

        if (!PACKET_buf_init(&pkt, buf, len))
            return;

        if (!ossl_quic_wire_peek_frame_header(&pkt, &frame_type, NULL))
            return;

        if (frame_type == OSSL_QUIC_FRAME_TYPE_PING) {
            /*
             * If either endpoint issues a ping frame then we are in danger
             * of our noise being too much such that the connection itself
             * fails. We back off on the noise for a bit to avoid that.
             */
            (void)BIO_ctrl(noiseargs->cbio, BIO_CTRL_NOISE_BACK_OFF, 1, NULL);
            (void)BIO_ctrl(noiseargs->sbio, BIO_CTRL_NOISE_BACK_OFF, 1, NULL);
        }
    }

#ifndef OPENSSL_NO_SSL_TRACE
    if ((noiseargs->flags & QTEST_FLAG_CLIENT_TRACE) != 0
        && !SSL_is_server(ssl))
        SSL_trace(write_p, version, content_type, buf, len, ssl,
            noiseargs->tracebio);
#endif
}

/* Exactly one of |qtserv| or |listener| must be non-NULL */
static int create_quic_objects(OSSL_LIB_CTX *libctx, SSL_CTX *clientctx,
    SSL_CTX *serverctx, char *certfile, char *keyfile,
    int flags, QUIC_TSERVER **qtserv, SSL **listener,
    SSL **cssl, QTEST_FAULT **fault, BIO **tracebio)
{
    /* ALPN value as recognised by QUIC_TSERVER */
    unsigned char alpn[] = { 8, 'o', 's', 's', 'l', 't', 'e', 's', 't' };
    QUIC_TSERVER_ARGS tserver_args = { 0 };
    BIO *cbio = NULL, *sbio = NULL, *fisbio = NULL;
    BIO_ADDR *peeraddr = NULL;
    struct in_addr ina = { 0 };
    BIO *tmpbio = NULL;
    QTEST_DATA *bdata = NULL;
    int own_bdata = 1;
    SSL_CTX *sctx = NULL;

    bdata = OPENSSL_zalloc(sizeof(QTEST_DATA));
    if (bdata == NULL)
        return 0;

    if (qtserv != NULL)
        *qtserv = NULL;
    else
        *listener = NULL;

    if (fault != NULL) {
        *fault = OPENSSL_zalloc(sizeof(**fault));
        if (*fault == NULL)
            goto err;
        bdata->fault = *fault;
    }

    if (*cssl == NULL) {
        *cssl = SSL_new(clientctx);
        if (!TEST_ptr(*cssl))
            goto err;
    }

#ifndef OPENSSL_NO_SSL_TRACE
    if ((flags & QTEST_FLAG_CLIENT_TRACE) != 0) {
        tmpbio = BIO_new_fp(stdout, BIO_NOCLOSE);
        if (!TEST_ptr(tmpbio))
            goto err;

        SSL_set_msg_callback(*cssl, SSL_trace);
        SSL_set_msg_callback_arg(*cssl, tmpbio);
    }
#endif
    if (tracebio != NULL)
        *tracebio = tmpbio;

    /* SSL_set_alpn_protos returns 0 for success! */
    if (!TEST_false(SSL_set_alpn_protos(*cssl, alpn, sizeof(alpn))))
        goto err;

    if (!TEST_ptr(peeraddr = BIO_ADDR_new()))
        goto err;

    if ((flags & QTEST_FLAG_BLOCK) != 0) {
#if !defined(OPENSSL_NO_POSIX_IO)
        int cfd, sfd;

        /*
         * For blocking mode we need to create actual sockets rather than doing
         * everything in memory
         */
        if (!TEST_true(create_test_sockets(&cfd, &sfd, SOCK_DGRAM, peeraddr)))
            goto err;
        cbio = BIO_new_dgram(cfd, 1);
        if (!TEST_ptr(cbio)) {
            close(cfd);
            close(sfd);
            goto err;
        }
        sbio = BIO_new_dgram(sfd, 1);
        if (!TEST_ptr(sbio)) {
            close(sfd);
            goto err;
        }
        if (!TEST_true(test_dgram_gso_guard(cbio))
            || !TEST_true(test_dgram_gso_guard(sbio)))
            goto err;
#else
        goto err;
#endif
    } else {
        BIO_ADDR *localaddr = NULL;

        if (!TEST_true(BIO_new_bio_dgram_pair(&cbio, 0, &sbio, 0)))
            goto err;

        if (!TEST_true(BIO_dgram_set_caps(cbio, BIO_DGRAM_CAP_HANDLES_DST_ADDR))
            || !TEST_true(BIO_dgram_set_caps(sbio, BIO_DGRAM_CAP_HANDLES_DST_ADDR)))
            goto err;

        if (!TEST_ptr(localaddr = BIO_ADDR_new()))
            goto err;
        /* Dummy client local addresses */
        if (!TEST_true(BIO_ADDR_rawmake(localaddr, AF_INET, &ina, sizeof(ina),
                htons(0)))) {
            BIO_ADDR_free(localaddr);
            goto err;
        }
        if (!TEST_int_eq(BIO_dgram_set0_local_addr(cbio, localaddr), 1)) {
            BIO_ADDR_free(localaddr);
            goto err;
        }
        /* Dummy server address */
        if (!TEST_true(BIO_ADDR_rawmake(peeraddr, AF_INET, &ina, sizeof(ina),
                htons(0))))
            goto err;
    }

    if ((flags & QTEST_FLAG_PACKET_SPLIT) != 0) {
        BIO *pktsplitbio = BIO_new(bio_f_pkt_split_dgram_filter());

        if (!TEST_ptr(pktsplitbio))
            goto err;
        cbio = BIO_push(pktsplitbio, cbio);
        BIO_set_data(pktsplitbio, bdata);

        pktsplitbio = BIO_new(bio_f_pkt_split_dgram_filter());
        if (!TEST_ptr(pktsplitbio))
            goto err;
        sbio = BIO_push(pktsplitbio, sbio);
        BIO_set_data(pktsplitbio, bdata);
    }

    if ((flags & QTEST_FLAG_NOISE) != 0) {
        BIO *noisebio;
        struct bio_noise_now_cb_st now_cb = { fake_now_cb, NULL };

        /*
         * It is an error to not have a QTEST_FAULT object when introducing noise
         */
        if (!TEST_ptr(fault))
            goto err;

        noisebio = BIO_new(bio_f_noisy_dgram_filter());

        if (!TEST_ptr(noisebio))
            goto err;
        cbio = BIO_push(noisebio, cbio);
        if ((flags & QTEST_FLAG_FAKE_TIME) != 0) {
            if (!TEST_int_eq(BIO_ctrl(cbio, BIO_CTRL_NOISE_SET_NOW_CB,
                                 0, &now_cb),
                    1))
                goto err;
        }

        noisebio = BIO_new(bio_f_noisy_dgram_filter());

        if (!TEST_ptr(noisebio))
            goto err;
        sbio = BIO_push(noisebio, sbio);
        if ((flags & QTEST_FLAG_FAKE_TIME) != 0) {
            if (!TEST_int_eq(BIO_ctrl(sbio, BIO_CTRL_NOISE_SET_NOW_CB,
                                 0, &now_cb),
                    1))
                goto err;
        }

        (void)BIO_ctrl(sbio, BIO_CTRL_NOISE_BACK_OFF, 2, NULL);

        (*fault)->noiseargs.cbio = cbio;
        (*fault)->noiseargs.sbio = sbio;
        (*fault)->noiseargs.tracebio = tmpbio;
        (*fault)->noiseargs.flags = flags;

        SSL_set_msg_callback(*cssl, noise_msg_callback);
        SSL_set_msg_callback_arg(*cssl, &(*fault)->noiseargs);
    }

    SSL_set_bio(*cssl, cbio, cbio);
    /* Ownership of cbio is now held by *cssl */
    cbio = NULL;

    if (!TEST_true(SSL_set_blocking_mode(*cssl,
            (flags & QTEST_FLAG_BLOCK) != 0 ? 1 : 0)))
        goto err;

    if (!TEST_true(SSL_set1_initial_peer_addr(*cssl, peeraddr)))
        goto err;

    fisbio = BIO_new(qtest_get_bio_method());
    if (!TEST_ptr(fisbio))
        goto err;

    BIO_set_data(fisbio, bdata);
    own_bdata = 0;

    if (!BIO_up_ref(sbio))
        goto err;
    if (!TEST_ptr(BIO_push(fisbio, sbio))) {
        BIO_free(sbio);
        goto err;
    }

    if (fake_now_lock == NULL) {
        fake_now_lock = CRYPTO_THREAD_lock_new();
        if (fake_now_lock == NULL)
            goto err;
    }
    if ((flags & QTEST_FLAG_FAKE_TIME) != 0) {
        using_fake_time = 1;
        qtest_reset_time();
        (void)ossl_quic_set_override_now_cb(*cssl, fake_now_cb, NULL);
    } else {
        using_fake_time = 0;
    }

    if (qtserv != NULL) {
        tserver_args.libctx = libctx;
        tserver_args.net_rbio = sbio;
        tserver_args.net_wbio = fisbio;
        tserver_args.alpn = NULL;
        if (serverctx != NULL && !TEST_true(SSL_CTX_up_ref(serverctx)))
            goto err;
        tserver_args.ctx = serverctx;
        if (using_fake_time)
            tserver_args.now_cb = fake_now_cb;

        if (!TEST_ptr(*qtserv = ossl_quic_tserver_new(&tserver_args, certfile,
                          keyfile)))
            goto err;

        bdata->short_conn_id_len = ossl_quic_tserver_get_short_header_conn_id_len(*qtserv);
        /* Ownership of fisbio and sbio is now held by *qtserv */
        sbio = NULL;
        fisbio = NULL;

        if ((flags & QTEST_FLAG_NOISE) != 0)
            ossl_quic_tserver_set_msg_callback(*qtserv, noise_msg_callback,
                &(*fault)->noiseargs);

        if (fault != NULL)
            (*fault)->qtserv = *qtserv;
    } else {
        QUIC_PORT *port;

        if (serverctx != NULL) {
            if (!TEST_true(SSL_CTX_up_ref(serverctx)))
                goto err;
            sctx = serverctx;
        } else {
            sctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method());
            if (!TEST_ptr(sctx))
                goto err;
        }

        if (certfile != NULL
            && !TEST_int_eq(SSL_CTX_use_certificate_file(sctx, certfile,
                                SSL_FILETYPE_PEM),
                1))
            goto err;
        if (keyfile != NULL
            && !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx, keyfile,
                                SSL_FILETYPE_PEM),
                1))
            goto err;
        SSL_CTX_set_alpn_select_cb(sctx, select_alpn, NULL);

        if (!TEST_ptr(*listener = SSL_new_listener(sctx, 0)))
            goto err;

        SSL_set0_rbio(*listener, sbio);
        SSL_set0_wbio(*listener, fisbio);
        /* Ownership of fisbio and sbio is now held by *listener */
        sbio = NULL;
        fisbio = NULL;

        if (!TEST_true(SSL_set_blocking_mode(*listener, 0)))
            goto err;

        if (using_fake_time
            && !TEST_true(ossl_quic_set_override_now_cb(*listener,
                fake_now_cb, NULL)))
            goto err;

        if (!TEST_ptr(port = ossl_quic_listener_get_port(*listener)))
            goto err;
        bdata->short_conn_id_len = ossl_quic_port_get_rx_short_dcid_len(port);

        /* Server channels don't exist yet, so set up faults when created */
        if (fault != NULL)
            ossl_quic_port_set_new_channel_cb(port, fault_on_new_channel,
                *fault);

        SSL_CTX_free(sctx);
        sctx = NULL;
    }

    BIO_ADDR_free(peeraddr);

    return 1;
err:
    SSL_CTX_free(tserver_args.ctx);
    SSL_CTX_free(sctx);
    BIO_ADDR_free(peeraddr);
    BIO_free_all(cbio);
    BIO_free_all(fisbio);
    BIO_free_all(sbio);
    SSL_free(*cssl);
    *cssl = NULL;
    if (qtserv != NULL) {
        ossl_quic_tserver_free(*qtserv);
        *qtserv = NULL;
    } else {
        SSL_free(*listener);
        *listener = NULL;
    }
    if (fault != NULL) {
        OPENSSL_free(*fault);
        *fault = NULL;
    }
    if (own_bdata)
        OPENSSL_free(bdata);
    BIO_free(tmpbio);
    if (tracebio != NULL)
        *tracebio = NULL;

    return 0;
}

int qtest_create_quic_objects(OSSL_LIB_CTX *libctx, SSL_CTX *clientctx,
    SSL_CTX *serverctx, char *certfile, char *keyfile,
    int flags, QUIC_TSERVER **qtserv, SSL **cssl,
    QTEST_FAULT **fault, BIO **tracebio)
{
    return create_quic_objects(libctx, clientctx, serverctx, certfile, keyfile,
        flags, qtserv, NULL, cssl, fault, tracebio);
}

int qtest_create_quic_objects_ex(OSSL_LIB_CTX *libctx, SSL_CTX *clientctx,
    SSL_CTX *serverctx, char *certfile, char *keyfile,
    int flags, SSL **listener, SSL **cssl,
    QTEST_FAULT **fault, BIO **tracebio)
{
    return create_quic_objects(libctx, clientctx, serverctx, certfile, keyfile,
        flags, NULL, listener, cssl, fault, tracebio);
}

void qtest_add_time(uint64_t millis)
{
    if (!CRYPTO_THREAD_write_lock(fake_now_lock))
        return;
    fake_now = ossl_time_add(fake_now, ossl_ms2time(millis));
    CRYPTO_THREAD_unlock(fake_now_lock);
}

static OSSL_TIME qtest_get_time(void)
{
    OSSL_TIME ret;

    if (!CRYPTO_THREAD_read_lock(fake_now_lock))
        return ossl_time_zero();
    ret = fake_now;
    CRYPTO_THREAD_unlock(fake_now_lock);
    return ret;
}

static void qtest_reset_time(void)
{
    if (!CRYPTO_THREAD_write_lock(fake_now_lock))
        return;
    fake_now = ossl_time_zero();
    CRYPTO_THREAD_unlock(fake_now_lock);
    /* zero time can have a special meaning, bump it */
    qtest_add_time(1);
}

void qtest_start_stopwatch(void)
{
    start_time = qtest_get_time();
}

uint64_t qtest_get_stopwatch_time(void)
{
    return ossl_time2ms(ossl_time_subtract(qtest_get_time(), start_time));
}

QTEST_FAULT *qtest_create_injector(QUIC_TSERVER *ts)
{
    QTEST_FAULT *f;

    f = OPENSSL_zalloc(sizeof(*f));
    if (f == NULL)
        return NULL;

    f->qtserv = ts;
    return f;
}

int qtest_supports_blocking(void)
{
#if !defined(OPENSSL_NO_POSIX_IO) && defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
    return 1;
#else
    return 0;
#endif
}

#define MAXLOOPS 1000

static int wait_for_timeout(SSL *s, QUIC_TSERVER *qtserv, SSL *listener)
{
    struct timeval tv;
    OSSL_TIME ctimeout, stimeout, mintimeout, now;
    int cinf, sinf;
    BIO *srbio;

    /* We don't need to wait in blocking mode */
    if (s == NULL || SSL_get_blocking_mode(s))
        return 1;

    srbio = qtserv != NULL ? ossl_quic_tserver_get0_rbio(qtserv)
                           : SSL_get_rbio(listener);

    /* Don't wait if either BIO has data waiting */
    if (BIO_pending(SSL_get_rbio(s)) > 0 || BIO_pending(srbio) > 0)
        return 1;

    /*
     * Neither endpoint has data waiting to be read. We assume data transmission
     * is instantaneous due to using mem based BIOs, so there is no data "in
     * flight" and no more data will be sent by either endpoint until some time
     * based event has occurred. Therefore, wait for a timeout to occur. This
     * might happen if we are using the noisy BIO and datagrams have been lost.
     */
    if (!SSL_get_event_timeout(s, &tv, &cinf))
        return 0;

    if (using_fake_time)
        now = qtest_get_time();
    else
        now = ossl_time_now();

    ctimeout = cinf ? ossl_time_infinite() : ossl_time_from_timeval(tv);
    if (qtserv != NULL) {
        stimeout = ossl_time_subtract(ossl_quic_tserver_get_deadline(qtserv),
            now);
    } else {
        if (!SSL_get_event_timeout(listener, &tv, &sinf))
            return 0;
        stimeout = sinf ? ossl_time_infinite() : ossl_time_from_timeval(tv);
    }
    mintimeout = ossl_time_min(ctimeout, stimeout);
    if (ossl_time_is_infinite(mintimeout))
        return 0;

    if (using_fake_time)
        qtest_add_time(ossl_time2ms(mintimeout));
    else
        OSSL_sleep(ossl_time2ms(mintimeout));

    return 1;
}

int qtest_wait_for_timeout(SSL *s, QUIC_TSERVER *qtserv)
{
    return wait_for_timeout(s, qtserv, NULL);
}

int qtest_wait_for_timeout_ssl(SSL *s, SSL *listener)
{
    return wait_for_timeout(s, NULL, listener);
}

static int tick_server(QUIC_TSERVER *qtserv, SSL *listener, SSL **sconn)
{
    uint64_t events;

    if (qtserv != NULL)
        return ossl_quic_tserver_tick(qtserv);

    if (!SSL_handle_events(listener))
        return 0;
    if (*sconn == NULL)
        *sconn = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);

    /* An empty accept queue and a failed port can both give us NULL. */
    if (!ossl_quic_conn_poll_events(listener, SSL_POLL_EVENT_EL, 0, &events))
        return 0;
    if ((events & SSL_POLL_EVENT_EL) != 0) {
        TEST_info("QUIC listener failed during handshake");
        return 0;
    }
    return 1;
}

/* The caller is the only thread driving the server. */
static int server_handshake_status(QUIC_TSERVER *qtserv, SSL **sconn)
{
    QUIC_CHANNEL *ch;

    if (qtserv != NULL)
        ch = ossl_quic_tserver_get_channel(qtserv);
    else if (*sconn == NULL)
        return 0;
    else
        ch = ossl_quic_conn_get_channel(*sconn);

    if (ossl_quic_channel_is_term_any(ch))
        return -1;
    return ossl_quic_channel_is_handshake_confirmed(ch);
}

static int connect_client(SSL *clientssl, int wanterr, int *paused)
{
    int ret = SSL_connect(clientssl);
    int err;

    if (ret > 0)
        return 1;
    err = SSL_get_error(clientssl, ret);
    if (err == wanterr) {
        *paused = 1;
        return 1;
    }
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;
    TEST_info("SSL_connect() failed %d, %d", ret, err);
    TEST_openssl_errors();
    return -1;
}

#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
#define BLOCKING_HANDSHAKE_TIMEOUT_MS 10000
#define BLOCKING_HANDSHAKE_POLL_MS 25

struct blocking_handshake {
    QUIC_TSERVER *qtserv;
    SSL *listener;
    SSL **sconn;
    QUIC_CHANNEL *client;
    OSSL_TIME deadline, tick_deadline;
    CRYPTO_MUTEX *mutex; /* Protects stop and server_failed. */
    int stop, server_failed;
    int client_aborted; /* Protected by the client engine mutex. */
    void (*tick_cb)(QUIC_TICK_RESULT *res, void *arg, uint32_t flags);
    void *tick_arg;
};

static CRYPTO_THREAD_RETVAL run_server_thread(void *arg)
{
    struct blocking_handshake *h = arg;
    int ret = 0;

    for (;;) {
        int stop, status;

        if (ossl_time_compare(ossl_time_now(), h->deadline) >= 0) {
            TEST_info("QUIC test server handshake timed out");
            break;
        }
        qtest_add_time(1);
        if (!tick_server(h->qtserv, h->listener, h->sconn))
            break;
        status = server_handshake_status(h->qtserv, h->sconn);
        if (status < 0)
            break;

        /* Finish this tick and accept before returning a paused connection. */
        ossl_crypto_mutex_lock(h->mutex);
        stop = h->stop;
        ossl_crypto_mutex_unlock(h->mutex);
        if (stop || status > 0) {
            ret = 1;
            break;
        }
        OSSL_sleep(1);
    }

    if (ret == 0) {
        ossl_crypto_mutex_lock(h->mutex);
        h->server_failed = 1;
        ossl_crypto_mutex_unlock(h->mutex);
    }
    OPENSSL_thread_stop();
    return ret;
}

/* Keep SSL_connect() blocking but check the server result between OS waits. */
static void tick_blocking_client(QUIC_TICK_RESULT *res, void *arg,
    uint32_t flags)
{
    struct blocking_handshake *h = arg;
    OSSL_TIME now = ossl_time_now();
    OSSL_TIME next_check = ossl_time_add(now,
        ossl_ms2time(BLOCKING_HANDSHAKE_POLL_MS));
    int failed;

    ossl_crypto_mutex_lock(h->mutex);
    failed = h->server_failed;
    ossl_crypto_mutex_unlock(h->mutex);
    /* The reactor already holds the client engine lock here. */
    if (failed || ossl_time_compare(now, h->deadline) >= 0) {
        h->client_aborted = 1;
        ossl_quic_channel_local_close(h->client, 0,
            failed ? "QUIC test server handshake failed"
                   : "QUIC test client handshake timed out");
    }

    h->tick_cb(res, h->tick_arg, flags);
    h->tick_deadline = res->tick_deadline;
    res->tick_deadline = ossl_time_min(res->tick_deadline,
        ossl_time_min(h->deadline, next_check));
}

static int create_quic_connection_blocking(QUIC_TSERVER *qtserv, SSL *listener,
    SSL *clientssl, SSL **sconn, int wanterr)
{
    struct blocking_handshake h = { 0 };
    QUIC_REACTOR *reactor;
    CRYPTO_THREAD *worker;
    CRYPTO_THREAD_RETVAL server_ok;
    int ret = 0, paused = 0, i;

    h.qtserv = qtserv;
    h.listener = listener;
    h.sconn = sconn;
    if (!TEST_ptr(h.client = ossl_quic_conn_get_channel(clientssl))
        || !TEST_ptr(h.mutex = ossl_crypto_mutex_new()))
        return 0;
    h.deadline = ossl_time_add(ossl_time_now(),
        ossl_ms2time(BLOCKING_HANDSHAKE_TIMEOUT_MS));
    reactor = ossl_quic_channel_get_reactor(h.client);
    worker = ossl_crypto_thread_native_start(run_server_thread, &h, 1);
    if (!TEST_ptr(worker)) {
        ossl_crypto_mutex_free(&h.mutex);
        return 0;
    }

    ossl_crypto_mutex_lock(reactor->mutex);
    h.tick_cb = reactor->tick_cb;
    h.tick_arg = reactor->tick_cb_arg;
    h.tick_deadline = reactor->tick_deadline;
    reactor->tick_cb = tick_blocking_client;
    reactor->tick_cb_arg = &h;
    ossl_crypto_mutex_unlock(reactor->mutex);

    for (i = 0; i < MAXLOOPS && ret == 0; ++i) {
        ret = connect_client(clientssl, wanterr, &paused);
        if (ret >= 0) {
            qtest_add_time(1);
            if (!SSL_handle_events(clientssl))
                ret = -1;
        }
    }
    if (ret == 0)
        TEST_info("No blocking handshake progress made");

    ossl_crypto_mutex_lock(reactor->mutex);
    if (h.client_aborted)
        ret = -1;
    reactor->tick_cb = h.tick_cb;
    reactor->tick_cb_arg = h.tick_arg;
    reactor->tick_deadline = h.tick_deadline;
    ossl_crypto_mutex_unlock(reactor->mutex);

    if (ret <= 0 || paused) {
        ossl_crypto_mutex_lock(h.mutex);
        h.stop = 1;
        ossl_crypto_mutex_unlock(h.mutex);
    }

    /* The worker still borrows the listener and |sconn| until joined. */
    if (!ossl_crypto_thread_native_join(worker, &server_ok))
        OPENSSL_die("Couldn't join QUIC test server thread", __FILE__, __LINE__);
    ossl_crypto_thread_native_clean(worker);
    ossl_crypto_mutex_free(&h.mutex);
    return ret > 0 && server_ok;
}
#endif

static int create_quic_connection(QUIC_TSERVER *qtserv, SSL *listener,
    SSL *clientssl, SSL **sconn, int wanterr)
{
    int retc = 0, rets = 0, paused = 0, i;

    if (!TEST_ptr(clientssl))
        return 0;
    if (SSL_get_blocking_mode(clientssl) > 0) {
#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
        return create_quic_connection_blocking(qtserv, listener, clientssl,
            sconn, wanterr);
#else
        TEST_error("No thread support in this build");
        return 0;
#endif
    }

    for (i = 0; i < MAXLOOPS; ++i) {
        if (retc == 0)
            retc = connect_client(clientssl, wanterr, &paused);
        qtest_add_time(1);
        if (!SSL_handle_events(clientssl)
            || !tick_server(qtserv, listener, sconn))
            return 0;
        /* An expected client error can end the handshake before the server. */
        if (paused)
            return rets >= 0;
        if (rets == 0)
            rets = server_handshake_status(qtserv, sconn);
        if (retc != 0 && rets != 0)
            return retc > 0 && rets > 0;
        if (!wait_for_timeout(clientssl, qtserv, listener))
            return 0;
    }
    TEST_info("No progress made");
    return 0;
}

int qtest_create_quic_connection_ex(QUIC_TSERVER *qtserv, SSL *clientssl,
    int wanterr)
{
    if (!TEST_ptr(qtserv))
        return 0;

    return create_quic_connection(qtserv, NULL, clientssl, NULL, wanterr);
}

int qtest_create_quic_connection(QUIC_TSERVER *qtserv, SSL *clientssl)
{
    return qtest_create_quic_connection_ex(qtserv, clientssl, SSL_ERROR_NONE);
}

int qtest_create_quic_connection_ssl_ex(SSL *listener, SSL *clientssl,
    SSL **sconn, int wanterr)
{
    if (!TEST_ptr(listener) || !TEST_ptr(sconn))
        return 0;

    return create_quic_connection(NULL, listener, clientssl, sconn, wanterr);
}

int qtest_create_quic_connection_ssl(SSL *listener, SSL *clientssl,
    SSL **sconn)
{
    return qtest_create_quic_connection_ssl_ex(listener, clientssl, sconn,
        SSL_ERROR_NONE);
}

#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
static QUIC_TSERVER *globtserv;
static SSL *globlistener;
static const thread_t thread_zero;
static TSAN_QUALIFIER int shutdowndone;

static void run_server_shutdown_thread(void)
{
    /*
     * This will operate in a busy loop because the server does not block,
     * but should be acceptable because it is local and we expect this to be
     * fast
     */
    SSL *sconn = NULL;

    do {
        (void)tick_server(globtserv, globlistener, &sconn);
    } while (!tsan_load(&shutdowndone));
}
#endif

/* Exactly one of |qtserv| or |listener| must be non-NULL */
static int shutdown_client(QUIC_TSERVER *qtserv, SSL *listener, SSL *clientssl)
{
    int tickserver = 1;
    int ret = 0;
#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
    /*
     * Pointless initialisation to avoid bogus compiler warnings about using
     * t uninitialised
     */
    thread_t t = thread_zero;
#endif

    if (SSL_get_blocking_mode(clientssl) > 0) {
#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
        /*
         * clientssl is blocking. We will need a thread to complete the
         * connection
         */
        globtserv = qtserv;
        globlistener = listener;
        shutdowndone = 0;
        if (!TEST_true(run_thread(&t, run_server_shutdown_thread)))
            return 0;

        tickserver = 0;
#else
        TEST_error("No thread support in this build");
        return 0;
#endif
    }

    /* Busy loop in non-blocking mode. It should be quick because its local */
    for (;;) {
        int rc = SSL_shutdown(clientssl);

        if (rc == 1) {
            ret = 1;
            break;
        }

        if (rc < 0)
            break;

        if (tickserver) {
            SSL *sconn = NULL;

            (void)tick_server(qtserv, listener, &sconn);
        }
    }

#if defined(OPENSSL_THREADS) && !defined(CRYPTO_TDEBUG)
    tsan_store(&shutdowndone, 1);
    if (!tickserver) {
        if (!TEST_true(wait_for_thread(t)))
            ret = 0;
    }
#endif

    return ret;
}

int qtest_shutdown(QUIC_TSERVER *qtserv, SSL *clientssl)
{
    if (!TEST_ptr(qtserv))
        return 0;

    return shutdown_client(qtserv, NULL, clientssl);
}

int qtest_shutdown_ssl(SSL *listener, SSL *clientssl)
{
    if (!TEST_ptr(listener))
        return 0;

    return shutdown_client(NULL, listener, clientssl);
}

int qtest_check_server_transport_err(QUIC_TSERVER *qtserv, uint64_t code)
{
    const QUIC_TERMINATE_CAUSE *cause;

    ossl_quic_tserver_tick(qtserv);

    /*
     * Check that the server has closed with the specified code from the client
     */
    if (!TEST_true(ossl_quic_tserver_is_term_any(qtserv)))
        return 0;

    cause = ossl_quic_tserver_get_terminate_cause(qtserv);
    if (!TEST_ptr(cause)
        || !TEST_true(cause->remote)
        || !TEST_false(cause->app)
        || !TEST_uint64_t_eq(cause->error_code, code))
        return 0;

    return 1;
}

int qtest_check_server_transport_err_ssl(SSL *sconn, uint64_t code)
{
    SSL_CONN_CLOSE_INFO info;

    if (!TEST_ptr(sconn))
        return 0;

    (void)SSL_handle_events(sconn);

    if (!TEST_int_eq(SSL_get_conn_close_info(sconn, &info, sizeof(info)), 1)
        || !TEST_false(info.flags & SSL_CONN_CLOSE_FLAG_LOCAL)
        || !TEST_true(info.flags & SSL_CONN_CLOSE_FLAG_TRANSPORT)
        || !TEST_uint64_t_eq(info.error_code, code))
        return 0;

    return 1;
}

int qtest_check_server_protocol_err(QUIC_TSERVER *qtserv)
{
    return qtest_check_server_transport_err(qtserv, OSSL_QUIC_ERR_PROTOCOL_VIOLATION);
}

int qtest_check_server_frame_encoding_err(QUIC_TSERVER *qtserv)
{
    return qtest_check_server_transport_err(qtserv, OSSL_QUIC_ERR_FRAME_ENCODING_ERROR);
}

void qtest_fault_free(QTEST_FAULT *fault)
{
    if (fault == NULL)
        return;

    packet_plain_finish(fault);
    handshake_finish(fault);

    OPENSSL_free(fault);
}

static int packet_plain_mutate(const QUIC_PKT_HDR *hdrin,
    const OSSL_QTX_IOVEC *iovecin, size_t numin,
    QUIC_PKT_HDR **hdrout,
    const OSSL_QTX_IOVEC **iovecout,
    size_t *numout,
    void *arg)
{
    QTEST_FAULT *fault = arg;
    size_t i, bufsz = 0;
    unsigned char *cur;
    int grow_allowance;

    /* Coalesce our data into a single buffer */

    /* First calculate required buffer size */
    for (i = 0; i < numin; i++)
        bufsz += iovecin[i].buf_len;

    fault->pplainio.buf_len = bufsz;

    /*
     * 1200 is QUIC payload length we use
     * bufsz is what we got from txp
     * 16 is the length of tag added by encryption
     * 14 long header (we assume token length is 0,
     * which is fine for server not so fine for client)
     */
    grow_allowance = 1200 - (int)bufsz - 16 - 14;
    grow_allowance -= hdrin->dst_conn_id.id_len;
    grow_allowance -= hdrin->src_conn_id.id_len;
    assert(grow_allowance >= 0);
    bufsz += grow_allowance;

    fault->pplainio.buf = cur = OPENSSL_malloc(bufsz);
    if (cur == NULL) {
        fault->pplainio.buf_len = 0;
        return 0;
    }

    fault->pplainbuf_alloc = bufsz;

    /* Copy in the data from the input buffers */
    for (i = 0; i < numin; i++) {
        memcpy(cur, iovecin[i].buf, iovecin[i].buf_len);
        cur += iovecin[i].buf_len;
    }

    fault->pplainhdr = *hdrin;

    /*
     * Cast below is safe because we allocated the buffer
     * mutation is best effort. we can inject frame if
     * there is enough space. If there is not enough space
     * we must give up.
     */
    if (fault->pplaincb != NULL)
        fault->pplaincb(fault, &fault->pplainhdr,
            (unsigned char *)fault->pplainio.buf,
            fault->pplainio.buf_len, fault->pplaincbarg);

    *hdrout = &fault->pplainhdr;
    *iovecout = &fault->pplainio;
    *numout = 1;

    return 1;
}

static void packet_plain_finish(void *arg)
{
    QTEST_FAULT *fault = arg;

    /* Cast below is safe because we allocated the buffer */
    OPENSSL_free((unsigned char *)fault->pplainio.buf);
    fault->pplainio.buf_len = 0;
    fault->pplainbuf_alloc = 0;
    fault->pplainio.buf = NULL;
}

int qtest_fault_set_packet_plain_listener(QTEST_FAULT *fault,
    qtest_fault_on_packet_plain_cb pplaincb,
    void *pplaincbarg)
{
    fault->pplaincb = pplaincb;
    fault->pplaincbarg = pplaincbarg;

    if (fault->qtserv != NULL)
        return ossl_quic_tserver_set_plain_packet_mutator(fault->qtserv,
            packet_plain_mutate,
            packet_plain_finish,
            fault);

    fault->want_pplain_mutator = 1;
    if (fault->ch == NULL)
        return 1;

    return ossl_quic_channel_set_mutator(fault->ch, packet_plain_mutate,
        packet_plain_finish, fault);
}

/* To be called from a packet_plain_listener callback */
int qtest_fault_resize_plain_packet(QTEST_FAULT *fault, size_t newlen)
{
    unsigned char *buf;
    size_t oldlen = fault->pplainio.buf_len;

    /*
     * Alloc'd size should always be non-zero, so if this fails we've been
     * incorrectly called
     */
    if (fault->pplainbuf_alloc == 0)
        return 0;

    if (newlen > fault->pplainbuf_alloc) {
        /* This exceeds our growth allowance. Fail */
        return 0;
    }

    /* Cast below is safe because we allocated the buffer */
    buf = (unsigned char *)fault->pplainio.buf;

    if (newlen > oldlen) {
        /* Extend packet with 0 bytes */
        memset(buf + oldlen, 0, newlen - oldlen);
    } /* else we're truncating or staying the same */

    fault->pplainio.buf_len = newlen;
    fault->pplainhdr.len = newlen;

    return 1;
}

/*
 * Prepend frame data into a packet. To be called from a packet_plain_listener
 * callback
 */
int qtest_fault_prepend_frame(QTEST_FAULT *fault, const unsigned char *frame,
    size_t frame_len)
{
    unsigned char *buf;
    size_t old_len;

    /*
     * Alloc'd size should always be non-zero, so if this fails we've been
     * incorrectly called
     */
    if (fault->pplainbuf_alloc == 0)
        return 0;

    /* Cast below is safe because we allocated the buffer */
    buf = (unsigned char *)fault->pplainio.buf;
    old_len = fault->pplainio.buf_len;

    /* Extend the size of the packet by the size of the new frame */
    if (!qtest_fault_resize_plain_packet(fault, old_len + frame_len)) {
        TEST_info("Cannot extend packet (%zu + %zu)", old_len, frame_len);
        return 0;
    }

    memmove(buf + frame_len, buf, old_len);
    memcpy(buf, frame, frame_len);

    return 1;
}

static int handshake_mutate(const unsigned char *msgin, size_t msginlen,
    unsigned char **msgout, size_t *msgoutlen,
    void *arg)
{
    QTEST_FAULT *fault = arg;
    unsigned char *buf;
    unsigned long payloadlen;
    unsigned int msgtype;
    PACKET pkt;

    buf = OPENSSL_malloc(msginlen + GROWTH_ALLOWANCE);
    if (buf == NULL)
        return 0;

    fault->handbuf = buf;
    fault->handbuflen = msginlen;
    fault->handbufalloc = msginlen + GROWTH_ALLOWANCE;
    memcpy(buf, msgin, msginlen);

    if (!PACKET_buf_init(&pkt, buf, msginlen)
        || !PACKET_get_1(&pkt, &msgtype)
        || !PACKET_get_net_3(&pkt, &payloadlen)
        || PACKET_remaining(&pkt) != payloadlen)
        return 0;

    /* Parse specific message types */
    switch (msgtype) {
    case SSL3_MT_ENCRYPTED_EXTENSIONS: {
        QTEST_ENCRYPTED_EXTENSIONS ee;

        if (fault->encextcb == NULL)
            break;

        /*
         * The EncryptedExtensions message is very simple. It just has an
         * extensions block in it and nothing else.
         */
        ee.extensions = (unsigned char *)PACKET_data(&pkt);
        ee.extensionslen = payloadlen;
        if (!fault->encextcb(fault, &ee, payloadlen, fault->encextcbarg))
            return 0;
    }

    default:
        /* No specific handlers for these message types yet */
        break;
    }

    if (fault->handshakecb != NULL
        && !fault->handshakecb(fault, buf, fault->handbuflen,
            fault->handshakecbarg))
        return 0;

    *msgout = buf;
    *msgoutlen = fault->handbuflen;

    return 1;
}

static void handshake_finish(void *arg)
{
    QTEST_FAULT *fault = arg;

    OPENSSL_free(fault->handbuf);
    fault->handbuf = NULL;
}

static int set_handshake_mutator(QTEST_FAULT *fault)
{
    if (fault->qtserv != NULL)
        return ossl_quic_tserver_set_handshake_mutator(fault->qtserv,
            handshake_mutate,
            handshake_finish,
            fault);

    fault->want_handshake_mutator = 1;
    if (fault->ch == NULL)
        return 1;

    return ossl_statem_set_mutator(ossl_quic_channel_get0_ssl(fault->ch),
        handshake_mutate, handshake_finish, fault);
}

static void fault_on_new_channel(SSL *conn, QUIC_CHANNEL *ch, void *arg)
{
    QTEST_FAULT *fault = arg;

    fault->ch = ch;

    if (fault->want_pplain_mutator
        && !TEST_true(ossl_quic_channel_set_mutator(ch, packet_plain_mutate,
            packet_plain_finish, fault)))
        return;

    if (fault->want_handshake_mutator
        && !TEST_true(ossl_statem_set_mutator(ossl_quic_channel_get0_ssl(ch),
            handshake_mutate, handshake_finish, fault)))
        return;

    if (fault->noiseargs.sbio != NULL) {
        ossl_quic_channel_set_msg_callback(ch, noise_msg_callback, conn);
        ossl_quic_channel_set_msg_callback_arg(ch, &fault->noiseargs);
    }
}

int qtest_fault_set_handshake_listener(QTEST_FAULT *fault,
    qtest_fault_on_handshake_cb handshakecb,
    void *handshakecbarg)
{
    fault->handshakecb = handshakecb;
    fault->handshakecbarg = handshakecbarg;

    return set_handshake_mutator(fault);
}

int qtest_fault_set_hand_enc_ext_listener(QTEST_FAULT *fault,
    qtest_fault_on_enc_ext_cb encextcb,
    void *encextcbarg)
{
    fault->encextcb = encextcb;
    fault->encextcbarg = encextcbarg;

    return set_handshake_mutator(fault);
}

/* To be called from a handshake_listener callback */
int qtest_fault_resize_handshake(QTEST_FAULT *fault, size_t newlen)
{
    unsigned char *buf;
    size_t oldlen = fault->handbuflen;

    /*
     * Alloc'd size should always be non-zero, so if this fails we've been
     * incorrectly called
     */
    if (fault->handbufalloc == 0)
        return 0;

    if (newlen > fault->handbufalloc) {
        /* This exceeds our growth allowance. Fail */
        return 0;
    }

    buf = (unsigned char *)fault->handbuf;

    if (newlen > oldlen) {
        /* Extend packet with 0 bytes */
        memset(buf + oldlen, 0, newlen - oldlen);
    } /* else we're truncating or staying the same */

    fault->handbuflen = newlen;
    return 1;
}

/* To be called from message specific listener callbacks */
int qtest_fault_resize_message(QTEST_FAULT *fault, size_t newlen)
{
    /* First resize the underlying message */
    if (!qtest_fault_resize_handshake(fault, newlen + SSL3_HM_HEADER_LENGTH))
        return 0;

    /* Fixup the handshake message header */
    fault->handbuf[1] = (unsigned char)((newlen >> 16) & 0xff);
    fault->handbuf[2] = (unsigned char)((newlen >> 8) & 0xff);
    fault->handbuf[3] = (unsigned char)((newlen) & 0xff);

    return 1;
}

int qtest_fault_delete_extension(QTEST_FAULT *fault,
    unsigned int exttype, unsigned char *ext,
    size_t *extlen,
    BUF_MEM *old_ext)
{
    PACKET pkt, sub, subext;
    WPACKET old_ext_wpkt;
    unsigned int type;
    const unsigned char *start, *end;
    size_t newlen, w;
    size_t msglen = fault->handbuflen;

    if (!PACKET_buf_init(&pkt, ext, *extlen))
        return 0;

    /* Extension block starts with 2 bytes for extension block length */
    if (!PACKET_as_length_prefixed_2(&pkt, &sub))
        return 0;

    do {
        start = PACKET_data(&sub);
        if (!PACKET_get_net_2(&sub, &type)
            || !PACKET_get_length_prefixed_2(&sub, &subext))
            return 0;
    } while (type != exttype);

    /* Found it */
    end = PACKET_data(&sub);

    if (old_ext != NULL) {
        if (!WPACKET_init(&old_ext_wpkt, old_ext))
            return 0;

        if (!WPACKET_memcpy(&old_ext_wpkt, PACKET_data(&subext),
                PACKET_remaining(&subext))
            || !WPACKET_get_total_written(&old_ext_wpkt, &w)) {
            WPACKET_cleanup(&old_ext_wpkt);
            return 0;
        }

        WPACKET_finish(&old_ext_wpkt);
        old_ext->length = w;
    }

    /*
     * If we're not the last extension we need to move the rest earlier. The
     * cast below is safe because we own the underlying buffer and we're no
     * longer making PACKET calls.
     */
    if (end < ext + *extlen)
        memmove((unsigned char *)start, end, end - start);

    /*
     * Calculate new extensions payload length =
     * Original length
     * - 2 extension block length bytes
     * - length of removed extension
     */
    newlen = *extlen - 2 - (end - start);

    /* Fixup the length bytes for the extension block */
    ext[0] = (unsigned char)((newlen >> 8) & 0xff);
    ext[1] = (unsigned char)((newlen) & 0xff);

    /*
     * Length of the whole extension block is the new payload length plus the
     * 2 bytes for the length
     */
    *extlen = newlen + 2;

    /* We can now resize the message */
    if ((size_t)(end - start) + SSL3_HM_HEADER_LENGTH > msglen)
        return 0; /* Should not happen */
    msglen -= (end - start) + SSL3_HM_HEADER_LENGTH;
    if (!qtest_fault_resize_message(fault, msglen))
        return 0;

    return 1;
}

#define BIO_TYPE_CIPHER_PACKET_FILTER (0x80 | BIO_TYPE_FILTER)

static BIO_METHOD *pcipherbiometh = NULL;

#define BIO_MSG_N(array, stride, n) (*(BIO_MSG *)((char *)(array) + (n) * (stride)))

static int pcipher_sendmmsg(BIO *b, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags,
    size_t *num_processed)
{
    BIO *next = BIO_next(b);
    int ret = 0;
    size_t i = 0, tmpnump;
    QUIC_PKT_HDR hdr;
    PACKET pkt;
    unsigned char *tmpdata;
    QTEST_DATA *bdata = NULL;

    if (next == NULL)
        return 0;

    /*
     * A QUIC write BIO that is a filter (such as this one) must never be handed
     * BIO_SENDMMSG_FLAG_GSO: ossl_qtx_flush_net() only sets that flag when its
     * write BIO is the built-in datagram BIO, since a filter cannot be assumed to
     * accept a nonzero flags argument. Fail loudly if that invariant regresses.
     */
    if (!TEST_true(flags == 0))
        return 0;

    bdata = BIO_get_data(b);
    if (bdata == NULL || bdata->fault == NULL
        || (bdata->fault->pciphercb == NULL && bdata->fault->datagramcb == NULL))
        return BIO_sendmmsg(next, msg, stride, num_msg, flags, num_processed);

    if (num_msg == 0) {
        *num_processed = 0;
        return 1;
    }

    for (i = 0; i < num_msg; ++i) {
        bdata->fault->msg = BIO_MSG_N(msg, stride, i);

        /* Take a copy of the data so that callbacks can modify it */
        tmpdata = OPENSSL_malloc(bdata->fault->msg.data_len + GROWTH_ALLOWANCE);
        if (tmpdata == NULL)
            return 0;
        memcpy(tmpdata, bdata->fault->msg.data, bdata->fault->msg.data_len);
        bdata->fault->msg.data = tmpdata;
        bdata->fault->msgalloc = bdata->fault->msg.data_len + GROWTH_ALLOWANCE;

        if (bdata->fault->pciphercb != NULL) {
            if (!PACKET_buf_init(&pkt, bdata->fault->msg.data, bdata->fault->msg.data_len))
                return 0;

            do {
                if (!ossl_quic_wire_decode_pkt_hdr(&pkt,
                        bdata->short_conn_id_len,
                        1, 0, &hdr, NULL, NULL))
                    goto out;

                /*
                 * hdr.data is const - but its our buffer so casting away the
                 * const is safe
                 */
                if (!bdata->fault->pciphercb(bdata->fault, &hdr,
                        (unsigned char *)hdr.data, hdr.len,
                        bdata->fault->pciphercbarg))
                    goto out;

                /*
                 * At the moment modifications to hdr by the callback
                 * are ignored. We might need to rewrite the QUIC header to
                 * enable tests to change this. We also don't yet have a
                 * mechanism for the callback to change the encrypted data
                 * length. It's not clear if that's needed or not.
                 */
            } while (PACKET_remaining(&pkt) > 0);
        }

        if (bdata->fault->datagramcb != NULL
            && !bdata->fault->datagramcb(bdata->fault, &bdata->fault->msg, stride,
                bdata->fault->datagramcbarg))
            goto out;

        if (!BIO_sendmmsg(next, &bdata->fault->msg, stride, 1, flags, &tmpnump)) {
            *num_processed = i;
            goto out;
        }

        OPENSSL_free(bdata->fault->msg.data);
        bdata->fault->msg.data = NULL;
        bdata->fault->msgalloc = 0;
    }

    *num_processed = i;
out:
    ret = i > 0;
    OPENSSL_free(bdata->fault->msg.data);
    bdata->fault->msg.data = NULL;
    return ret;
}

static long pcipher_ctrl(BIO *b, int cmd, long larg, void *parg)
{
    BIO *next = BIO_next(b);

    if (next == NULL)
        return -1;

    return BIO_ctrl(next, cmd, larg, parg);
}

static int pcipher_destroy(BIO *b)
{
    OPENSSL_free(BIO_get_data(b));
    return 1;
}

BIO_METHOD *qtest_get_bio_method(void)
{
    BIO_METHOD *tmp;

    if (pcipherbiometh != NULL)
        return pcipherbiometh;

    tmp = BIO_meth_new(BIO_TYPE_CIPHER_PACKET_FILTER, "Cipher Packet Filter");

    if (!TEST_ptr(tmp))
        return NULL;

    if (!TEST_true(BIO_meth_set_sendmmsg(tmp, pcipher_sendmmsg))
        || !TEST_true(BIO_meth_set_ctrl(tmp, pcipher_ctrl))
        || !TEST_true(BIO_meth_set_destroy(tmp, pcipher_destroy)))
        goto err;

    pcipherbiometh = tmp;
    tmp = NULL;
err:
    BIO_meth_free(tmp);
    return pcipherbiometh;
}

int qtest_fault_set_packet_cipher_listener(QTEST_FAULT *fault,
    qtest_fault_on_packet_cipher_cb pciphercb,
    void *pciphercbarg)
{
    fault->pciphercb = pciphercb;
    fault->pciphercbarg = pciphercbarg;

    return 1;
}

int qtest_fault_set_datagram_listener(QTEST_FAULT *fault,
    qtest_fault_on_datagram_cb datagramcb,
    void *datagramcbarg)
{
    fault->datagramcb = datagramcb;
    fault->datagramcbarg = datagramcbarg;

    return 1;
}

/* To be called from a datagram_listener callback */
int qtest_fault_resize_datagram(QTEST_FAULT *fault, size_t newlen)
{
    if (newlen > fault->msgalloc)
        return 0;

    if (newlen > fault->msg.data_len)
        memset((unsigned char *)fault->msg.data + fault->msg.data_len, 0,
            newlen - fault->msg.data_len);

    fault->msg.data_len = newlen;

    return 1;
}

int qtest_fault_set_bw_limit(QTEST_FAULT *fault,
    size_t ctos_bw, size_t stoc_bw,
    int noise_rate)
{
    BIO *sbio = fault->noiseargs.sbio;
    BIO *cbio = fault->noiseargs.cbio;

    if (!TEST_ptr(sbio) || !TEST_ptr(cbio))
        return 0;
    if (!TEST_int_eq(BIO_ctrl(sbio, BIO_CTRL_NOISE_RATE, noise_rate, NULL), 1))
        return 0;
    if (!TEST_int_eq(BIO_ctrl(cbio, BIO_CTRL_NOISE_RATE, noise_rate, NULL), 1))
        return 0;
    /* We set the bandwidth limit on the sending side */
    if (!TEST_int_eq(BIO_ctrl(cbio, BIO_CTRL_NOISE_SEND_BANDWIDTH,
                         (long)ctos_bw, NULL),
            1))
        return 0;
    if (!TEST_int_eq(BIO_ctrl(sbio, BIO_CTRL_NOISE_SEND_BANDWIDTH,
                         (long)stoc_bw, NULL),
            1))
        return 0;
    return 1;
}

int bio_msg_copy(BIO_MSG *dst, BIO_MSG *src)
{
    /*
     * Note it is assumed that the originally allocated data sizes for dst and
     * src are the same
     */
    memcpy(dst->data, src->data, src->data_len);
    dst->data_len = src->data_len;
    dst->flags = src->flags;
    if (dst->local != NULL) {
        if (src->local != NULL) {
            if (!TEST_true(BIO_ADDR_copy(dst->local, src->local)))
                return 0;
        } else {
            BIO_ADDR_clear(dst->local);
        }
    }
    if (!TEST_true(BIO_ADDR_copy(dst->peer, src->peer)))
        return 0;

    return 1;
}

static const unsigned char alpn[] = {
    8, 'o', 's', 's', 'l', 't', 'e', 's', 't'
};

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
    const unsigned char *in, unsigned int in_len, void *arg)
{
    int e;

    e = SSL_select_next_proto((unsigned char **)out, out_len, alpn, sizeof(alpn),
        in, in_len);
    return (e == OPENSSL_NPN_NEGOTIATED) ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_ALERT_FATAL;
}

int create_quic_ctx_pair(OSSL_LIB_CTX *libctx, SSL_CTX **c_sctx_p, SSL_CTX **s_sctx_p,
    const char *certfile, const char *keyfile)
{
    int ok = 0;
    SSL_CTX *c_sctx, *s_sctx;

    c_sctx = NULL;
    s_sctx = NULL;
    c_sctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_client_method());
    if (!TEST_ptr(c_sctx)) {
        TEST_info("%s SSL_CTX_new_ex(OSSL_QUIC_client_method()) failed", OPENSSL_FUNC);
        goto done;
    }

    s_sctx = SSL_CTX_new_ex(libctx, NULL, OSSL_QUIC_server_method());
    if (!TEST_ptr(s_sctx)) {
        TEST_info("%s SSL_CTX_new_ex(OSSL_QUIC_server_method()) failed", OPENSSL_FUNC);
        goto done;
    }

    ok = SSL_CTX_use_certificate_file(s_sctx, certfile, SSL_FILETYPE_PEM);
    if (ok != 1) {
        TEST_info("%s SSL_CTX_use_certificate_file(%s) failed", OPENSSL_FUNC, certfile);
        ok = 0;
        goto done;
    }

    ok = SSL_CTX_use_PrivateKey_file(s_sctx, keyfile, SSL_FILETYPE_PEM);
    if (ok != 1) {
        TEST_info("%s SSL_CTX_use_PrivateKey_file(%s) failed", OPENSSL_FUNC, keyfile);
        ok = 0;
        goto done;
    }
    SSL_CTX_set_alpn_select_cb(s_sctx, select_alpn, NULL);

    *c_sctx_p = c_sctx;
    c_sctx = NULL;
    *s_sctx_p = s_sctx;
    s_sctx = NULL;

done:
    SSL_CTX_free(c_sctx);
    SSL_CTX_free(s_sctx);

    return ok;
}

static int create_dgram_pair(BIO **c_bio_p, BIO **s_bio_p)
{
    BIO *c_bio, *s_bio;
    BIO_ADDR *localaddr = NULL;
    struct in_addr ina;
    int bio_flags = 0;
    int ok;
    size_t ring_buf_size = 1500;

    ina.s_addr = htonl(0x7f000001);
    bio_flags |= BIO_DGRAM_CAP_HANDLES_DST_ADDR
        | BIO_DGRAM_CAP_HANDLES_SRC_ADDR
        | BIO_DGRAM_CAP_PROVIDES_DST_ADDR
        | BIO_DGRAM_CAP_PROVIDES_SRC_ADDR;

    c_bio = NULL;
    s_bio = NULL;
#if defined(_AIX)
    /*
     * AIX has a struct sockaddr_un definition that greatly inflates the size of the
     * BIO_ADDR structure, two of which are used to form a pseudo udp header in bio
     * dgram pair BIO's.  We need to increase the size of the pair ring buffers here
     * to prevent test failures stemming from inability to transmit such large headers
     */
    ring_buf_size = 4096;
#endif
    ok = BIO_new_bio_dgram_pair(&c_bio, ring_buf_size, &s_bio, ring_buf_size);
    if (ok == 0) {
        TEST_info("%s BIO_new_bio_dgram_pair() error", OPENSSL_FUNC);
        goto done;
    }

    ok = BIO_dgram_set_caps(c_bio, bio_flags);
    if (ok == 0) {
        TEST_info("%s BIO_dgram_set_caps(c_bio, bio_flags) failed", OPENSSL_FUNC);
        goto done;
    }

    ok = BIO_dgram_set_caps(s_bio, bio_flags);
    if (ok == 0) {
        TEST_info("%s BIO_dgram_set_caps(s_bio, bio_flags) failed", OPENSSL_FUNC);
        goto done;
    }

    ok = BIO_dgram_set_mtu(c_bio, 1500);
    if (ok == 0) {
        TEST_info("%s BIO_dgram_set_mtu(c_bio) error", OPENSSL_FUNC);
        goto done;
    }

    ok = BIO_dgram_set_mtu(s_bio, 1500);
    if (ok == 0) {
        TEST_info("%s BIO_dgram_set_mtu(s_bio) error", OPENSSL_FUNC);
        goto done;
    }

    localaddr = BIO_ADDR_new();
    if (!TEST_ptr(localaddr)) {
        TEST_info("%s BIO_ADDR_new() error", OPENSSL_FUNC);
        goto done;
    }
    ok = BIO_ADDR_rawmake(localaddr, AF_INET, &ina, sizeof(ina), htons(4080));
    if (ok == 0) {
        TEST_info("%s BIO_ADDR_rawmake(4080) error", OPENSSL_FUNC);
        goto done;
    }
    ok = BIO_dgram_set0_local_addr(c_bio, localaddr);
    if (ok != 1) {
        TEST_info("%s BIO_dgram_set0_local_addr(c_bio)", OPENSSL_FUNC);
        ok = 0;
        goto done;
    }

    localaddr = BIO_ADDR_new();
    if (!TEST_ptr(localaddr)) {
        TEST_info("%s BIO_ADDR_new() error", OPENSSL_FUNC);
        goto done;
    }
    ok = BIO_ADDR_rawmake(localaddr, AF_INET, &ina, sizeof(ina), htons(8040));
    if (ok == 0) {
        TEST_info("%s BIO_ADDR_rawmake(8040) error", OPENSSL_FUNC);
        goto done;
    }
    ok = BIO_dgram_set0_local_addr(s_bio, localaddr);
    if (ok != 1) {
        TEST_info("%s BIO_dgram_set0_local_addr(c_bio)", OPENSSL_FUNC);
        ok = 0;
        goto done;
    }
    localaddr = NULL;

    ok = BIO_dgram_set_local_addr_enable(c_bio, 1);
    if (ok == 0) {
        TEST_info("%s BIO_dgram_set_local_addr_enable(c_bio)", OPENSSL_FUNC);
        goto done;
    }

    ok = BIO_dgram_set_local_addr_enable(s_bio, 1);
    if (ok == 0) {
        TEST_info("%s BIO_dgram_set_local_addr_enable(s_bio)", OPENSSL_FUNC);
        goto done;
    }

    *c_bio_p = c_bio;
    c_bio = NULL;
    *s_bio_p = s_bio;
    s_bio = NULL;

done:
    BIO_free(c_bio);
    BIO_free(s_bio);
    BIO_ADDR_free(localaddr);

    return ok;
}

static int init_client(SSL *c_ssl)
{
    BIO_ADDR *peer_addr = NULL;
    struct in_addr ina;
    int ok = 0;

    ina.s_addr = htonl(0x7f000001);

    ok = SSL_set_tlsext_host_name(c_ssl, "localhost");
    if (ok == 0) {
        TEST_info("%s SSL_set_tlsext_host_name()", OPENSSL_FUNC);
        goto done;
    }

    ok = SSL_set1_dnsname(c_ssl, "localhost");
    if (ok == 0) {
        TEST_info("%s SSL_set1_dnsname()", OPENSSL_FUNC);
        goto done;
    }

    ok = SSL_set_alpn_protos(c_ssl, alpn, sizeof(alpn));
    if (ok != 0) {
        TEST_info("%s SSL_set_alpn_protos() failed", OPENSSL_FUNC);
        ok = 0;
        goto done;
    }

    ok = SSL_set_blocking_mode(c_ssl, 0);
    if (ok == 0) {
        TEST_info("%s SSL_set_block_mode() failed", OPENSSL_FUNC);
        goto done;
    }

    peer_addr = BIO_ADDR_new();
    if (!TEST_ptr(peer_addr)) {
        TEST_info("%s BIO_ADDR_new() failed", OPENSSL_FUNC);
        goto done;
    }
    ok = BIO_ADDR_rawmake(peer_addr, AF_INET, &ina, sizeof(ina), htons(8040));
    if (ok == 0) {
        TEST_info("%s BIO_ADDR_rawmake() failed", OPENSSL_FUNC);
        goto done;
    }
    ok = SSL_set1_initial_peer_addr(c_ssl, peer_addr);
    if (ok == 0) {
        TEST_info("%s SSL_set1_initial_peer_addr() failed", OPENSSL_FUNC);
        goto done;
    }

done:
    BIO_ADDR_free(peer_addr);

    return ok;
}

int create_quic_conn_objects(SSL_CTX *c_sctx, SSL_CTX *s_sctx, SSL **c_ssl_p, SSL **s_ssl_p)
{
    BIO *c_bio = NULL, *s_bio = NULL;
    SSL *c_ssl = NULL, *s_ssl = NULL;
    int ok;

    ok = create_dgram_pair(&c_bio, &s_bio);
    if (ok == 0)
        goto done;

    c_ssl = SSL_new(c_sctx);
    if (!TEST_ptr(c_ssl)) {
        TEST_info("%s SSL_new(c_sctx) failed", OPENSSL_FUNC);
        ok = 0;
        goto done;
    }

    ok = init_client(c_ssl);
    if (ok == 0)
        goto done;

    s_ssl = SSL_new_listener(s_sctx, 0);
    if (!TEST_ptr(s_ssl)) {
        TEST_info("%s SSL_new_listener() failed", OPENSSL_FUNC);
        ok = 0;
        goto done;
    }

    SSL_set_bio(c_ssl, c_bio, c_bio);
    SSL_set_bio(s_ssl, s_bio, s_bio);
    c_bio = NULL;
    s_bio = NULL;

    ok = SSL_set_blocking_mode(s_ssl, 0);
    if (ok == 0) {
        TEST_info("%s SSL_set_blocking_mode() failed", OPENSSL_FUNC);
        ok = 0;
        goto done;
    }

    *c_ssl_p = c_ssl;
    c_ssl = NULL;
    *s_ssl_p = s_ssl;
    s_ssl = NULL;

done:
    BIO_free(c_bio);
    BIO_free(s_bio);
    SSL_free(c_ssl);
    SSL_free(s_ssl);

    return ok;
}

SSL *create_quic_client(SSL_CTX *c_sctx, BIO *c_bio)
{
    SSL *c_ssl;

    if (!TEST_ptr(c_bio))
        return NULL;

    c_ssl = SSL_new(c_sctx);
    if (!TEST_ptr(c_ssl)) {
        TEST_info("%s SSL_new(c_sctx) failed", OPENSSL_FUNC);
        return NULL;
    }

    if (BIO_up_ref(c_bio) == 0) {
        TEST_info("%s BIO_up_ref() failed)", OPENSSL_FUNC);
        goto error;
    }
    SSL_set_bio(c_ssl, c_bio, c_bio);

    if (init_client(c_ssl) == 0)
        goto error;

    if (SSL_set_blocking_mode(c_ssl, 0) == 0) {
        TEST_info("%s SSL_set_blocking_mode() failed", OPENSSL_FUNC);
        goto error;
    }

    return c_ssl;

error:
    SSL_free(c_ssl);

    return NULL;
}
