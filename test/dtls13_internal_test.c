/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "../ssl/record/methods/recmethod_local.h"
#include "../ssl/ssl_local.h"
#include "../ssl/statem/statem_local.h"
#include "internal/nelem.h"
#include "internal/ssl_unwrap.h"
#include "helpers/ssltestlib.h"
#include "testutil.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <stdlib.h>
#include <string.h>

static char *cert = NULL;
static char *privkey = NULL;

static int test_pqueue_size(int idx)
{
    const uint64_t priorities[] = { 3, 1, 2, 4 };
    const size_t order[] = { 1, 2, 0, 3 };
    pqueue embedded = { 0 }, other = { 0 };
    pqueue *queue = idx == 0 ? pqueue_new() : &embedded;
    pitem *items[OSSL_NELEM(priorities)] = { NULL };
    pitem *duplicate = NULL;
    size_t i;
    int ret = 0;

    /* An empty queue: size 0 and popping from it yields nothing. */
    if (!TEST_ptr(queue)
        || !TEST_size_t_eq(pqueue_size(queue), 0)
        || !TEST_ptr_null(pqueue_pop(queue))
        || !TEST_size_t_eq(pqueue_size(queue), 0))
        goto end;

    /*
     * Inserting items succeeds, returns the item back, and grows the size
     * by exactly one each time (regardless of the priority's value).
     */
    for (i = 0; i < OSSL_NELEM(priorities); i++) {
        if (!TEST_ptr(items[i] = pitem_new_u64(priorities[i], NULL))
            || !TEST_ptr_eq(pqueue_insert(queue, items[i]), items[i])
            || !TEST_size_t_eq(pqueue_size(queue), i + 1))
            goto end;
    }

    /*
     * A second item with an already-present priority is rejected:
     * pqueue_insert() returns NULL and the size is unchanged.
     */
    if (!TEST_ptr(duplicate = pitem_new_u64(2, NULL))
        || !TEST_ptr_null(pqueue_insert(queue, duplicate))
        || !TEST_size_t_eq(pqueue_size(queue), OSSL_NELEM(priorities)))
        goto end;

    /*
     * Peek then pop, in ascending priority order. peek() must not remove
     * anything (size drops only after pop()), and popping must shrink the
     * size by exactly one.
     */
    for (i = 0; i < OSSL_NELEM(order); i++) {
        if (!TEST_ptr_eq(pqueue_peek(queue), items[order[i]])
            || !TEST_size_t_eq(pqueue_size(queue), OSSL_NELEM(order) - i)
            || !TEST_ptr_eq(pqueue_pop(queue), items[order[i]])
            || !TEST_size_t_eq(pqueue_size(queue), OSSL_NELEM(order) - i - 1))
            goto end;

        /* Move a popped item into an empty queue, then reuse that queue. */
        if (!TEST_ptr_eq(pqueue_insert(&other, items[order[i]]), items[order[i]])
            || !TEST_size_t_eq(pqueue_size(&other), 1)
            || !TEST_size_t_eq(pqueue_size(queue), OSSL_NELEM(order) - i - 1)
            || !TEST_ptr_eq(pqueue_pop(&other), items[order[i]])
            || !TEST_size_t_eq(pqueue_size(&other), 0))
            goto end;
    }

    /* Popping an already-empty queue is still a harmless NULL/no-op. */
    for (i = 0; i < 2; i++) {
        if (!TEST_ptr_null(pqueue_pop(queue))
            || !TEST_size_t_eq(pqueue_size(queue), 0))
            goto end;
    }

    /* The now-empty queue is still usable: insert and pop once more. */
    if (!TEST_ptr_eq(pqueue_insert(queue, items[0]), items[0])
        || !TEST_size_t_eq(pqueue_size(queue), 1)
        || !TEST_ptr_eq(pqueue_pop(queue), items[0])
        || !TEST_size_t_eq(pqueue_size(queue), 0))
        goto end;

    ret = 1;
end:
    for (i = 0; i < OSSL_NELEM(items); i++)
        pitem_free(items[i]);
    pitem_free(duplicate);
    if (idx == 0)
        pqueue_free(queue);
    return ret;
}

static const char *cipher_names[] = {
    "aes-128-ecb",
    "aes-256-ecb",
#if !defined(OPENSSL_NO_CHACHA)
    "chacha20",
#endif
};

static int test_dtls_crypt_sequence_number(int idx)
{
    /*
     * Test all possiblie Encryption Algorithms for dtls_crypt_sequence_number function
     * aes-128-ecb, "aes-256-ecb" and "chacha20"
     */
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned char key[32] = { 0 };
    unsigned char iv[16] = { 0 };
    unsigned char initial_seq[2] = { 0, 0 };
    unsigned char zero_seq[2] = { 0, 0 };
    unsigned char rec_data[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };

    cipher = EVP_CIPHER_fetch(NULL, cipher_names[idx], NULL);
    if (!TEST_ptr(cipher))
        goto err;

    ctx = EVP_CIPHER_CTX_new();
    if (!TEST_ptr(ctx))
        goto err;

    if (!TEST_true(EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, 1)))
        goto err;

    if (!TEST_int_eq(dtls_crypt_sequence_number(ctx, initial_seq, sizeof(initial_seq), rec_data), 1))
        goto err;

    /* Verify Sequence Number is no longer zero */
    if (!TEST_mem_ne(initial_seq, sizeof(initial_seq), zero_seq, sizeof(zero_seq)))
        goto err;

    if (!TEST_int_eq(dtls_crypt_sequence_number(ctx, initial_seq, sizeof(initial_seq), rec_data), 1))
        goto err;

    /* Verify Sequence Number is back to zero */
    if (!TEST_mem_eq(initial_seq, sizeof(initial_seq), zero_seq, sizeof(zero_seq)))
        goto err;

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return 1;
err:
    if (ctx != NULL)
        EVP_CIPHER_CTX_free(ctx);
    if (cipher != NULL)
        EVP_CIPHER_free(cipher);
    return 0;
}

/* rfc9147 section 4.2.2 sequence number reconstruction vectors. */
typedef struct seq_num_test_st {
    /* Zero also represents the initial empty replay window. */
    uint64_t max_seq_num;
    uint64_t truncated;
    size_t seqlen;
    uint64_t seq_num;
} SEQ_NUM_TEST;

static const SEQ_NUM_TEST seq_num_tests[] = {
    /* Empty window and first-period lower-bound cases. */
    { 0, 0, 1, 0 },
    { 0, 1, 1, 1 },
    { 0, 0x7f, 1, 0x7f },
    { 0, 0x80, 1, 0x80 },
    { 0, 0x81, 1, 0x81 },
    { 0, 0xff, 1, 0xff },
    { 0, 0, 2, 0 },
    { 0, 1, 2, 1 },
    { 0, 0x7fff, 2, 0x7fff },
    { 0, 0x8000, 2, 0x8000 },
    { 0, 0x8001, 2, 0x8001 },
    { 0, 0x8002, 2, 0x8002 },
    { 0, 40000, 2, 40000 },
    { 0, 0xffff, 2, 0xffff },

    /* Ordinary forward progression */
    { 5, 6, 2, 6 },
    { 5, 6, 1, 6 },
    { 200, 201, 2, 201 },
    { 0x1234, 0x1235, 2, 0x1235 },

    /* 8- and 16-bit wraps */
    { 0xfe, 0xff, 1, 0xff },
    { 0xff, 0x00, 1, 0x100 },
    { 0x100, 0x01, 1, 0x101 },
    { 0x1fe, 0xff, 1, 0x1ff },
    { 0x1ff, 0x00, 1, 0x200 },
    { 0xfffe, 0xffff, 2, 0xffff },
    { 0xffff, 0x0000, 2, 0x10000 },
    { 0x10000, 0x0001, 2, 0x10001 },
    { 0x1fffe, 0xffff, 2, 0x1ffff },
    { 0x1ffff, 0x0000, 2, 0x20000 },
    { 0x20000, 0x0001, 2, 0x20001 },

    /* Reordered records */
    { 0x100, 0xff, 2, 0xff },
    { 0x100, 0xfe, 2, 0xfe },
    { 0x10010, 0x000f, 2, 0x1000f },
    { 300, 40, 1, 296 },

    /* Half-period ties select the forward candidate in either phase. */
    { 199, 72, 1, 328 }, /* candidate 72, 128 behind: pick 328 */
    { 299, 172, 1, 428 }, /* candidate 428, 128 ahead: keep it */
    { 0x180ff, 0x0100, 2, 0x20100 }, /* candidate 0x10100: pick 0x20100 */
    { 0x100ff, 0x8100, 2, 0x18100 }, /* candidate 0x18100: keep it */

    /* Top-of-uint64_t fallback and overflow boundaries */
    { UINT64_MAX, 0, 2, UINT64_MAX & ~UINT64_C(0xffff) },
    { UINT64_MAX, 0xffff, 2, UINT64_MAX },
    { UINT64_MAX, 0xffc0, 2, (UINT64_MAX & ~UINT64_C(0xffff)) | 0xffc0 },
    { UINT64_MAX, 5, 1, (UINT64_MAX & ~UINT64_C(0xff)) | 5 },
    { UINT64_MAX - 1, 0, 2, UINT64_MAX & ~UINT64_C(0xffff) },
    { UINT64_MAX - 0x10000, 0, 2, UINT64_MAX - 0xffff },
    { UINT64_MAX - 0x10000, 1, 2, UINT64_MAX - 0xffff + 1 },
    { UINT64_MAX - 0x10000, 0x8000, 2,
        (UINT64_MAX - 0xffff) | 0x8000 },
};

static int test_seq_num_reconstruction(int idx)
{
    const SEQ_NUM_TEST *t = &seq_num_tests[idx];
    uint64_t seq_num = 0;

    seq_num = dtls13_reconstruct_seq_num(t->max_seq_num, t->truncated,
        t->seqlen);

    if (!TEST_uint64_t_eq(seq_num, t->seq_num))
        return 0;

    /* The reconstructed value must retain the wire bits used in the AAD. */
    return TEST_uint64_t_eq(seq_num & DTLS13_UNI_HDR_SEQ_MASK(t->seqlen),
        t->truncated);
}

#ifndef OPENSSL_NO_DTLS1_3
/*
 * Epoch-0 application data received before ClientHello must be discarded,
 * allowing an ordinary direct DTLS connection to complete its handshake and
 * deliver only protected application data.
 */
static int test_dtls13_epoch0_app_data(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    const unsigned char injected[] = {
        SSL3_RT_APPLICATION_DATA,
        0xfe, 0xfd, /* legacy record version: DTLS 1.2 */
        0, 0, /* epoch 0: no authentication */
        0, 0, 0, 0, 0, 63, /* leave ClientHello sequence 0 in the replay window */
        0, 4, /* payload length */
        'E', 'V', 'I', 'L'
    };
    const unsigned char msg[] = { 'G', 'O', 'O', 'D' };
    const unsigned char reply[] = { 'S', 'A', 'F', 'E' };
    unsigned char buf[64];
    int ret, err, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;

    /*
     * Write a raw datagram through the standard mempacket BIO. With no
     * packet-injection or record-drop controls enabled, it preserves the
     * wire sequence numbers of both this record and the real handshake.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_wbio(client), injected,
                         sizeof(injected)),
            sizeof(injected)))
        goto end;

    /*
     * No ClientHello has been sent. Require a legitimate
     * retry before starting the client. If buffering the plaintext returns
     * without setting BIO retry flags, SSL_get_error() reports SYSCALL here:
     * that is an early API-error finding, not post-handshake data delivery.
     */
    ret = SSL_accept(server);
    err = SSL_get_error(server, ret);
    if (!TEST_int_eq(err, SSL_ERROR_WANT_READ)
        || !TEST_int_lt(ret, 0)) {
        TEST_info("Pre-ClientHello SSL_accept failed; "
                  "post-handshake delivery was not tested");
        goto end;
    }
    if (!TEST_int_eq(SSL_get_state(server), TLS_ST_BEFORE)
        || !TEST_false(SSL_is_init_finished(server)))
        goto end;

    /* Leave all application reads to the post-handshake delivery checks. */
    if (!TEST_true(create_bare_ssl_connection(server, client,
            SSL_ERROR_NONE, 0, 0))
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(SSL_version(server), DTLS1_3_VERSION)
        || !TEST_int_eq(SSL_version(client), DTLS1_3_VERSION))
        goto end;

    /* Verify protected traffic in the other direction before the oracle. */
    if (!TEST_int_eq(SSL_write(server, reply, sizeof(reply)), sizeof(reply))
        || !TEST_int_eq(SSL_read(client, buf, sizeof(buf)), sizeof(reply))
        || !TEST_mem_eq(buf, sizeof(reply), reply, sizeof(reply)))
        goto end;

    /* Equal payload lengths make EVIL fail the content check against GOOD. */
    if (!TEST_int_eq(SSL_write(client, msg, sizeof(msg)), sizeof(msg))
        || !TEST_int_eq(SSL_read(server, buf, sizeof(buf)), sizeof(msg))
        || !TEST_mem_eq(buf, sizeof(msg), msg, sizeof(msg)))
        goto end;

    /* Also reject injected data queued behind the protected record. */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Application data protected with handshake keys must also be discarded while
 * epoch 2 is active, before Finished installs the application read keys. Use
 * the client's saved Finished writer so the injected record really authenticates.
 */
static int test_dtls13_active_epoch2_app_data(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    dtls_sent_msg *msg;
    struct dtls1_retransmit_state *saved;
    pitem *item;
    OSSL_RECORD_TEMPLATE tmpl = { 0 };
    const unsigned char injected[] = { 'E', 'V', 'I', 'L' };
    const unsigned char good[] = { 'G', 'O', 'O', 'D' };
    unsigned char finished[4096], buf[64];
    int finishedlen, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1)
        || !TEST_ptr(item = pqueue_peek(&cc->d1->sent_messages)))
        goto end;
    msg = item->data;
    saved = &msg->saved_retransmit_state;
    if (!TEST_int_eq(msg->msg_info.msg_type, SSL3_MT_FINISHED)
        || !TEST_uint64_t_eq(saved->wrl->epoch, 2))
        goto end;

    /* Withhold Finished so the injected data is read under active epoch 2. */
    finishedlen = BIO_read(SSL_get_rbio(server), finished, sizeof(finished));
    if (!TEST_int_gt(finishedlen, 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;
    tmpl.type = SSL3_RT_APPLICATION_DATA;
    tmpl.version = DTLS1_2_VERSION;
    tmpl.buf = injected;
    tmpl.buflen = sizeof(injected);
    if (!TEST_true(saved->wrlmethod->set1_bio(saved->wrl, cc->wbio))
        || !TEST_int_eq(saved->wrlmethod->write_records(saved->wrl, &tmpl, 1),
            OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_uint64_t_eq(tmpl.epoch, 2)
        || !TEST_int_gt(BIO_flush(cc->wbio), 0))
        goto end;

    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_EARLY_DATA)
        || !TEST_uint64_t_eq(sc->rlayer.rrl->epoch, 2)
        /* The replay window advances only after successful deprotection. */
        || !TEST_uint64_t_eq(sc->rlayer.rrl->bitmap.max_seq_num,
            tmpl.sequence_number)
        || !TEST_size_t_eq(pqueue_size(sc->rlayer.d->buffered_app_data), 0))
        goto end;

    if (!TEST_int_eq(BIO_write(SSL_get_rbio(server), finished, finishedlen),
            finishedlen)
        || !TEST_true(create_bare_ssl_connection(server, client,
            SSL_ERROR_NONE, 0, 0))
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(SSL_write(client, good, sizeof(good)), sizeof(good))
        || !TEST_int_eq(SSL_read(server, buf, sizeof(buf)), sizeof(good))
        || !TEST_mem_eq(buf, sizeof(good), good, sizeof(good)))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/* Empty and single-entry ACK vectors, with and without trailing data. */
static int test_dtls13_ack_length(int idx)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    BIO *wbio;
    unsigned char ack[2 + 16 + 1] = { 0 };
    size_t len = idx < 2 ? 2 : 18;
    int trailing = idx % 2;
    PACKET pkt;
    int testresult = 0;

    ack[1] = (unsigned char)(len - 2);
    ack[len] = 0xff;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_method()))
        || !TEST_ptr(ssl = SSL_new(ctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl))
        || !TEST_true(PACKET_buf_init(&pkt, ack, len + trailing))
        || !TEST_ptr(wbio = BIO_new(BIO_s_mem())))
        goto end;

    SSL_set0_wbio(ssl, wbio);

    if (!TEST_int_eq(dtls_process_ack(sc, &pkt),
            trailing ? MSG_PROCESS_ERROR : MSG_PROCESS_FINISHED_READING))
        goto end;

    if (trailing
        && !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_LENGTH_TOO_LONG))
        goto end;

    testresult = 1;
end:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    ERR_clear_error();
    return testresult;
}

/*
 * Test that dtls1_increment_epoch() enforces the RFC 9147 Section 8 limit
 * on the write (sending) epoch for DTLS 1.3: "sending implementations MUST
 * NOT allow the epoch to exceed 2^48-1". This is stricter than the 2^64-1
 * wrap-around ceiling in Section 6.1, and applies only to the write side
 * and only for DTLS 1.3 -- DTLS 1.2 keeps its existing UINT16_MAX limit.
 *
 * There's no way to actually drive 2^48 real KeyUpdates in a test, so this
 * drives one real DTLS 1.3 handshake to get a genuinely-typed connection
 * (SSL_CONNECTION_IS_DTLS13() depends on the negotiated method, not
 * anything that can be poked directly), then writes w_conn_epoch directly
 * to one below the limit before calling the real increment function at and
 * past the boundary.
 */
static int test_dtls13_increment_epoch_max(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_CONNECTION *sc = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_int_eq(SSL_version(serverssl), DTLS1_3_VERSION))
        goto end;

    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(serverssl)))
        goto end;

    if (!TEST_true(SSL_CONNECTION_IS_DTLS13(sc)))
        goto end;

    /* One below the Section 8 limit: incrementing must still succeed. */
    sc->rlayer.d->w_conn_epoch = DTLS1_3_MAX_EPOCH - 1;
    if (!TEST_true(dtls1_increment_epoch(sc, SSL3_CC_WRITE)))
        goto end;
    if (!TEST_uint64_t_eq(sc->rlayer.d->w_conn_epoch, DTLS1_3_MAX_EPOCH))
        goto end;

    /* Already at the limit: incrementing further must be rejected. */
    if (!TEST_false(dtls1_increment_epoch(sc, SSL3_CC_WRITE)))
        goto end;
    if (!TEST_uint64_t_eq(sc->rlayer.d->w_conn_epoch, DTLS1_3_MAX_EPOCH))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/* Exercise ACK coverage for the client's final flight and the server's tickets. */
static int test_dtls13_ack_coverage(int server)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL, *sender, *peer;
    SSL_CONNECTION *sc, *psc;
    dtls_sent_msg *msg = NULL;
    DTLS1_RECORD_NUMBER *recnum;
    pitem *item;
    piterator iter;
    unsigned char ack[18], buf, discard[2048];
    WPACKET pkt;
    uint64_t epoch, seqnum;
    size_t acklen, written;
    OSSL_TIME timeout;
    int i, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* An empty client Certificate and Finished give us two messages to ACK. */
    if (!server)
        SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_CTX_set_num_tickets(sctx, server ? 2 : 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    ret = SSL_connect(clientssl);
    if (!TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_accept(serverssl);
    if (!TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_connect(clientssl);
    if (!TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto end;
    if (!TEST_int_eq(SSL_accept(serverssl), 1))
        goto end;
    /* SSL_write() must not finish the peer's handshake and ACK our test flight. */
    if (!server
        && (!TEST_int_gt(BIO_read(SSL_get_rbio(clientssl), discard, sizeof(discard)), 0)
            || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(clientssl)), 0)))
        goto end;

    sender = server ? serverssl : clientssl;
    peer = server ? clientssl : serverssl;
    sc = SSL_CONNECTION_FROM_SSL(sender);
    psc = SSL_CONNECTION_FROM_SSL(peer);
    if (!TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /*
     * When the sender is the client, mTLS is turned on above, so the
     * peer (the server) sent its own CertificateRequest as part of the
     * initial handshake, not PHA. Once the client's response -- the
     * next flight -- arrives, that CertificateRequest and the rest of
     * the server's flight must be fully retired, not preserved by the
     * PHA-specific handling.
     */
    if (!server
        && (!TEST_size_t_eq(pqueue_size(&psc->d1->sent_messages), 0)
            || !TEST_true(ossl_time_is_zero(psc->d1->next_timeout))))
        goto end;

    /* ACK the last message first, keeping the earlier message outstanding. */
    iter = pqueue_iterator(&sc->d1->sent_messages);
    while ((item = pqueue_next(&iter)) != NULL)
        msg = item->data;
    if (!TEST_ptr(msg)
        || !TEST_ptr(recnum = ossl_list_record_number_head(&msg->rec_nums)))
        goto end;
    epoch = recnum->epoch;
    seqnum = recnum->seqnum;

    /* Avoid timer expiry while inspecting ACK processing. */
    timeout = sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));

    for (i = 0; i < 5; i++) {
        int complete = i == 4;
        int appdata = server || complete;

        /* Empty, nonmatching, partial, duplicate, then the remaining record. */
        if (complete) {
            dtls_sent_msg *unacked = pqueue_peek(&sc->d1->sent_messages)->data;
            uint64_t oldseq;

            if (!TEST_ptr(recnum = ossl_list_record_number_head(&unacked->rec_nums)))
                goto end;
            oldseq = recnum->seqnum;
            sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
            if (!TEST_int_gt(DTLSv1_handle_timeout(sender), 0)
                || !TEST_true(ossl_list_record_number_is_empty(&msg->rec_nums))
                /*
                 * The retransmit no longer wipes rec_nums -- it accumulates
                 * -- so the new, higher-numbered record is now at the tail,
                 * not the head (the original entry is still there too).
                 */
                || !TEST_ptr(recnum = ossl_list_record_number_tail(&unacked->rec_nums))
                || !TEST_uint64_t_gt(recnum->seqnum, oldseq)
                /* Both the original and the retransmitted record number are present. */
                || !TEST_size_t_eq(ossl_list_record_number_num(&unacked->rec_nums), 2))
                goto end;
            sc->d1->next_timeout = timeout;
            /* Only the unacknowledged message should have been retransmitted. */
            msg = pqueue_peek(&sc->d1->sent_messages)->data;
            if (!TEST_ptr(recnum = ossl_list_record_number_head(&msg->rec_nums)))
                goto end;
            epoch = recnum->epoch;
            seqnum = recnum->seqnum;
        }
        if (!TEST_true(WPACKET_init_static_len(&pkt, ack, sizeof(ack), 2)))
            goto end;
        if ((i != 0
                && (!TEST_true(WPACKET_put_bytes_u64(&pkt, epoch))
                    || !TEST_true(WPACKET_put_bytes_u64(&pkt,
                        i == 1 ? seqnum + 1000 : seqnum))))
            || !TEST_true(WPACKET_finish(&pkt))
            || !TEST_true(WPACKET_get_total_written(&pkt, &acklen))) {
            WPACKET_cleanup(&pkt);
            goto end;
        }
        WPACKET_cleanup(&pkt);
        if (!TEST_int_eq(dtls1_write_bytes(psc, SSL3_RT_ACK,
                             ack, acklen, &written),
                1)
            || !TEST_size_t_eq(written, acklen)
            || !TEST_int_eq(SSL_write(peer, "x", 1), 1)
            || !TEST_int_gt(BIO_flush(psc->wbio), 0))
            goto end;

        /* Application data is buffered until the client's final ACK arrives. */
        ret = SSL_read(sender, &buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(sender, ret),
                appdata ? SSL_ERROR_NONE : SSL_ERROR_WANT_READ)
            || (appdata && !TEST_uchar_eq(buf, 'x'))
            || !TEST_int_eq(SSL_get_state(sender), appdata ? TLS_ST_OK : TLS_ST_CW_FINISHED)
            || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), complete ? 0 : 2)
            || !TEST_int_eq(ossl_time_compare(sc->d1->next_timeout,
                                complete ? ossl_time_zero() : timeout),
                0)
            || (!appdata && !TEST_size_t_eq(pqueue_size(sc->rlayer.d->buffered_app_data), i + 1))
            || (!complete && !TEST_int_eq(ossl_list_record_number_is_empty(&msg->rec_nums), i >= 2)))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int ticket_count;

static int count_ticket(SSL *ssl, SSL_SESSION *session)
{
    ticket_count++;
    return 0;
}

/*
 * Replace lost ticket ACKs after another loss or WANT_WRITE, with whole or
 * fragmented retransmissions, and with or without an outstanding local flight.
 */
static int test_dtls13_ticket_ack_retransmit(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    BIO *retry = NULL;
    piterator iter;
    pitem *item;
    unsigned char buf[2048];
    unsigned int readseq, writeseq;
    OSSL_TIME client_timeout = ossl_time_zero();
    int i, ret, dropped, testresult = 0;
    int pending_key_update = idx / 4;
    int fragmented = (idx / 2) % 2;
    int retry_write = idx % 2;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    readseq = cc->d1->handshake_read_seq;
    writeseq = cc->d1->next_handshake_write_seq;
    if (!TEST_int_eq(ticket_count, 2)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2))
        goto end;

    if (pending_key_update) {
        if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
            goto end;
        ret = SSL_do_handshake(client);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
            goto end;
        client_timeout = cc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));
        writeseq = cc->d1->next_handshake_write_seq;
    }

    if (fragmented) {
        /* Refragment the tickets on retransmission, after processing them whole. */
        SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
        if (!TEST_long_gt(SSL_set_mtu(server, 256), 0))
            goto end;
    }
    if (retry_write) {
        if (!TEST_ptr(retry = BIO_new(bio_s_maybe_retry()))
            || !TEST_true(BIO_up_ref(SSL_get_wbio(client))))
            goto end;
        SSL_set0_wbio(client, BIO_push(retry, SSL_get_wbio(client)));
        retry = NULL;
    }

    for (i = 0; i < 2; i++) {
        /*
         * Lose the initial ACKs, then also lose the first replacement ACKs.
         * In the pending-flight cases, discard the KeyUpdate too: the server
         * must not process it or send an ACK for the client's local flight.
         */
        dropped = 0;
        while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
            dropped++;
        if (!TEST_int_gt(dropped, 0))
            goto end;
        sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
        if (!TEST_int_gt(DTLSv1_handle_timeout(server), 0))
            goto end;
        iter = pqueue_iterator(&sc->d1->sent_messages);
        while ((item = pqueue_next(&iter)) != NULL) {
            dtls_sent_msg *msg = item->data;
            size_t records = ossl_list_record_number_num(&msg->rec_nums);

            /*
             * No ACK ever actually lands in this test (every one gets
             * dropped), so record numbers accumulate across every round
             * instead of being reset by each retransmit: 1 from the
             * original send plus one more per retransmit so far.
             */
            if (fragmented ? !TEST_size_t_gt(records, 1)
                           : !TEST_size_t_eq(records, (size_t)(i + 2)))
                goto end;
        }

        if (retry_write) {
            if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(client),
                                  MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 0, NULL),
                    1))
                goto end;
            ret = SSL_read(client, buf, 1);
            if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_WRITE))
                goto end;
            ret = SSL_read(client, buf, 1);
            if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_WRITE)
                || !TEST_long_eq(BIO_ctrl(SSL_get_wbio(client),
                                     MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 100, NULL),
                    1))
                goto end;
        }
        ret = SSL_read(client, buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(SSL_get_state(client), pending_key_update ? TLS_ST_CW_KEY_UPDATE : TLS_ST_OK)
            || !TEST_int_eq(ticket_count, 2)
            || !TEST_uint_eq(cc->d1->handshake_read_seq, readseq)
            || !TEST_uint_eq(cc->d1->next_handshake_write_seq, writeseq)
            || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0)
            || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
            || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout))
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), pending_key_update ? 1 : 0)
            || !TEST_int_eq(ossl_time_compare(cc->d1->next_timeout, client_timeout), 0))
            goto end;
    }

    /* The deliberately lost KeyUpdate must still be waiting for its own ACK. */
    if (pending_key_update) {
        testresult = 1;
        goto end;
    }

    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout))
        || !TEST_int_eq(DTLSv1_handle_timeout(server), 0)
        || !TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    BIO_free(retry);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_dtls13_pha_ack_retransmit(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf, discard[2048];
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;
    ret = SSL_read(client, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 2))
        goto end;

    /* Drop the ACK for the PHA response and let the client retransmit. */
    if (!TEST_int_gt(BIO_read(SSL_get_rbio(client), discard, sizeof(discard)), 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_int_gt(DTLSv1_handle_timeout(client), 0))
        goto end;
    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    ret = SSL_read(client, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(cc->d1->next_timeout))
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;
    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_dtls13_ack_list_bound(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    /*
     * Declare two body bytes but supply only one, keeping reassembly incomplete.
     */
    unsigned char frag[] = {
        SSL3_MT_KEY_UPDATE, /* msg_type */
        0, 0, 2, /* msg_body_len */
        0, 0, /* msg_seq */
        0, 0, 0, /* fragment_offset */
        0, 0, 1, /* fragment_length */
        0 /* fragment data */
    };
    unsigned char buf;
    const size_t max_records = (SSL3_RT_MAX_PLAIN_LENGTH - DTLS13_ACK_HEADER_LEN)
        / DTLS13_RECORD_NUMBER_LEN;
    size_t i, written;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    if (!TEST_size_t_eq(ossl_list_record_number_num(&sc->d1->ack_rec_num), 0))
        goto end;

    /*
     * Repeat the first byte of a two-byte message in fresh records, leaving
     * reassembly incomplete. Consume each record before sending the next.
     */
    frag[4] = (unsigned char)(cc->d1->next_handshake_write_seq >> 8);
    frag[5] = (unsigned char)cc->d1->next_handshake_write_seq;
    for (i = 0; i < 2 * max_records; i++) {
        if (!TEST_int_eq(dtls1_write_bytes(cc, SSL3_RT_HANDSHAKE, frag,
                             sizeof(frag), &written),
                1)
            || !TEST_size_t_eq(written, sizeof(frag))
            || !TEST_int_gt(BIO_flush(SSL_get_wbio(client)), 0))
            goto end;
        ret = SSL_read(server, &buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0)
            || !TEST_size_t_eq(ossl_list_record_number_num(&sc->d1->ack_rec_num),
                i < max_records ? i + 1 : max_records))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
static int large_ticket_cb(SSL *ssl, void *arg)
{
    static const unsigned char appdata[8192] = { 0 };

    return SSL_SESSION_set1_ticket_appdata(SSL_get_session(ssl), appdata,
        sizeof(appdata));
}

/* Split ACKs at the MTU or fragment limit, including a retry between records. */
static int test_dtls13_ack_records(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    BIO *retry = NULL;
    pitem *item;
    dtls_sent_msg *msg;
    unsigned char buf;
    size_t limit;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(SSL_CTX_set_session_ticket_cb(sctx, large_ticket_cb, NULL, NULL))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
    SSL_set_options(client, SSL_OP_NO_QUERY_MTU);
    if (!TEST_long_gt(SSL_set_mtu(server, 256), 0)
        || !TEST_long_gt(SSL_set_mtu(client, idx == 1 ? 1500 : 256), 0)
        || !TEST_true(SSL_set_max_send_fragment(client, 512))
        || !TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_ptr(item = pqueue_peek(&sc->d1->sent_messages)))
        goto end;

    /* The ticket must require more ACK entries than fit in one record. */
    msg = item->data;
    limit = idx == 1 ? 512 : DTLS_get_data_mtu(client);
    if (!TEST_size_t_gt(DTLS13_ACK_HEADER_LEN
                + DTLS13_RECORD_NUMBER_LEN * ossl_list_record_number_num(&msg->rec_nums),
            limit))
        goto end;
    sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));

    if (idx == 2) {
        if (!TEST_ptr(retry = BIO_new(bio_s_maybe_retry()))
            || !TEST_true(BIO_up_ref(SSL_get_wbio(client))))
            goto end;
        SSL_set0_wbio(client, BIO_push(retry, SSL_get_wbio(client)));
        retry = NULL;
        if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(client),
                              MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 1, NULL),
                1))
            goto end;
        ret = SSL_read(client, &buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_WRITE)
            || !TEST_size_t_gt(cc->init_off, 0)
            || !TEST_long_eq(BIO_ctrl(SSL_get_wbio(client),
                                 MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 100, NULL),
                1))
            goto end;
    }

    if (!TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's'))
        goto end;
    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout))
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    BIO_free(retry);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A late ACK for the *original* copy of a retransmitted message must still
 * retire it. RFC 9147 section 7.2: "Implementations MUST treat a record as
 * having been acknowledged if it appears in any ACK." dtls1_retransmit_message()
 * clears a message's rec_nums right before resending it, so today an ACK
 * that matches the original record (R0) has nothing left to match once a
 * retransmission (R1) has happened -- the message never retires and its
 * retransmit timer never stops, even though the peer genuinely has it.
 *
 * Uses KeyUpdate: the smallest, single-record message, matching the issue's
 * most severe reported case (a hang, not just wasted retransmissions).
 *
 * idx 0: a single retransmission before the held ACK is delivered -- the
 *        core bug (issue's primary scenario).
 * idx 1: three retransmissions before the held ACK is delivered -- the
 *        pathological case (e.g. a custom DTLS_set_timer_cb() whose
 *        interval is shorter than the real round trip, so *every* ACK is
 *        always "late" relative to the next retransmit). Proves the fix
 *        accumulates history across the *entire* retransmission run, not
 *        just one generation back -- a fix that only kept the previous
 *        round's numbers would pass idx 0 but fail here.
 */
static int test_dtls13_keyupdate_ack_history(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    dtls_sent_msg *msg;
    unsigned char buf[2048];
    int ret, testresult = 0;
    int retransmits = idx == 0 ? 1 : 3;
    int i;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    /*
     * Let the handshake ticket ACKs through first, so the server has no
     * outstanding flight of its own -- isolates this test from #32854/#32878.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(ticket_count, 2)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0))
        goto end;

    /* Client sends a KeyUpdate: this is R0. */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
        goto end;

    msg = pqueue_peek(&cc->d1->sent_messages)->data;
    if (!TEST_size_t_eq(ossl_list_record_number_num(&msg->rec_nums), 1))
        goto end;

    /*
     * Server receives R0 and queues its ACK for it -- but deliberately don't
     * deliver that ACK to the client yet. It just sits in the client's rbio
     * (a mempacket queue) until something reads it; nothing reads it out
     * from under us just by calling other functions below.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /*
     * Force the client to retransmit R0 as R1..R(retransmits): today, each
     * retransmit wipes whatever record numbers were there before it.
     */
    for (i = 0; i < retransmits; i++) {
        cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
        if (!TEST_true(SSL_handle_events(client)))
            goto end;
    }

    /*
     * Record numbers accumulate across every round instead of being wiped
     * by each retransmit: the original R0 plus one more per retransmit.
     */
    if (!TEST_size_t_eq(ossl_list_record_number_num(&msg->rec_nums),
            (size_t)(retransmits + 1)))
        goto end;

    /* *Now* deliver the ACK that was actually for R0, held since before the retransmit(s). */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Assertions that fail today: R0's ack matched nothing (its record
     * number was wiped by the retransmit), so the message never retires.
     */
    if (!TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(cc->d1->next_timeout))
        || !TEST_false(dtls_any_sent_messages_are_missing_acknowledge(cc)))
        goto end;

    /* Prove it's not just harmlessly stuck: the KeyUpdate completed and app data flows. */
    if (!TEST_int_eq(SSL_get_state(client), TLS_ST_OK)
        || !TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The same late-ACK-after-retransmit history bug, but for the client's
 * Finished -- the issue's other reported "severe" case (a hang), alongside
 * KeyUpdate. Finished is sent during the handshake rather than
 * post-handshake, but dtls1_retransmit_message()/dtls_process_ack() don't
 * distinguish between the two: both just operate on a generic dtls_sent_msg,
 * so this proves the fix isn't specific to post-handshake messages.
 *
 * idx 0: a single retransmission before the held ACK is delivered.
 * idx 1: three retransmissions before the held ACK is delivered.
 */
static int test_dtls13_finished_ack_history(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *cc;
    dtls_sent_msg *msg;
    unsigned char buf[2048];
    int ret, testresult = 0;
    int retransmits = idx == 0 ? 1 : 3;
    int i;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;
    cc = SSL_CONNECTION_FROM_SSL(client);

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;
    /* Sends the client's Finished: this is R0. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Server processes Finished, completes, and queues its ACK -- but
     * deliberately don't deliver that ACK to the client yet.
     */
    if (!TEST_int_eq(SSL_accept(server), 1)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    msg = pqueue_peek(&cc->d1->sent_messages)->data;
    if (!TEST_size_t_eq(ossl_list_record_number_num(&msg->rec_nums), 1))
        goto end;

    /* Force the client to retransmit R0 as R1..R(retransmits). */
    for (i = 0; i < retransmits; i++) {
        cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
        if (!TEST_true(SSL_handle_events(client)))
            goto end;
    }

    /* Record numbers accumulate across every round instead of being wiped. */
    if (!TEST_size_t_eq(ossl_list_record_number_num(&msg->rec_nums),
            (size_t)(retransmits + 1)))
        goto end;

    /* *Now* deliver the ACK that was actually for R0, held since before the retransmit(s). */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Assertions that fail today: R0's ack matched nothing (its record
     * number was wiped by the retransmit), so the message never retires.
     */
    if (!TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(cc->d1->next_timeout))
        || !TEST_false(dtls_any_sent_messages_are_missing_acknowledge(cc))
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK))
        goto end;

    /* Prove it's not just harmlessly stuck: app data flows both ways. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A message that fragments into K>1 records in a single transmission round
 * must not retire on a single matching ACK. RFC 9147 section 7.2 is a
 * per-record rule, but completeness is per-message: the peer needs *every*
 * fragment, from any combination of rounds, not just any one of them.
 *
 * Also proves coverage aggregates *across* rounds: deliver a different
 * fragment from two separate, individually-incomplete retransmission
 * rounds, and confirm the message retires once their union covers the
 * whole message. "Per-round accumulate" (also rejected) would never notice
 * this and would retransmit forever.
 *
 * idx == 0: the client already has the whole (originally unfragmented)
 * ticket before either round below runs -- this exercises only the
 * *sender's* ACK/coverage bookkeeping.
 *
 * idx == 1: companion case. The MTU is lowered *before* the ticket is ever
 * sent, so round 1 *is* the original transmission, already fragmented; the
 * client is deliberately left holding only one of its fragments, so it
 * cannot reassemble the message until round 2 supplies the rest. This
 * exercises the *receive*-side reassembly across rounds instead, asserting
 * ticket_count moves from 0 to 1 exactly once, on round 2, not before.
 */
static int test_dtls13_ticket_ack_history_fragmented(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    BIO *bio;
    dtls_sent_msg *msg;
    unsigned char buf[2048];
    unsigned char frag[8][1024];
    int fraglen[8];
    int nfrags, ret, dropped, i, j, testresult = 0;
    size_t round1_frag0_len, round2_frag0_len;
    DTLS1_RECORD_NUMBER *r;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 1)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL)))
        goto end;

    if (idx == 1) {
        /*
         * Lower the MTU before the connection is even established, so the
         * ticket's very first transmission is already fragmented, and use
         * the bare handshake primitive instead of create_ssl_connection():
         * the latter forces two SSL_read_ex() calls on the client purely to
         * deliver NewSessionTicket messages, which would reassemble and
         * deliver this ticket before we get a chance to intercept it.
         */
        SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
        if (!TEST_long_gt(SSL_set_mtu(server, 257), 0)
            || !TEST_true(create_bare_ssl_connection_ex(server, client,
                SSL_ERROR_NONE, 1, 0, NULL, NULL)))
            goto end;
    } else if (!TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE))) {
        goto end;
    }
    sc = SSL_CONNECTION_FROM_SSL(server);
    bio = SSL_get_rbio(client);

    if (!TEST_int_eq(ticket_count, idx == 0 ? 1 : 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    if (idx == 0) {
        /*
         * Drop the ticket's original ACK. The ticket flows server -> client
         * (that direction is `bio`, used below for the fragments); the
         * client's ACK for it flows the other way, client -> server, i.e.
         * the server's rbio.
         */
        dropped = 0;
        while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
            dropped++;
        if (!TEST_int_gt(dropped, 0))
            goto end;

        /* Lower the MTU so a retransmission fragments the ticket. */
        SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
        if (!TEST_long_gt(SSL_set_mtu(server, 257), 0))
            goto end;

        /* Round 1: force a retransmit. The ticket now fragments into K records. */
        sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
        if (!TEST_true(SSL_handle_events(server)))
            goto end;
    }

    /*
     * Capture every fragment of round 1, delivering none of them yet.
     * idx == 0: round 1 is the retransmit just forced above.
     * idx == 1: round 1 is the original transmission itself, already
     * fragmented because the MTU was lowered before it was ever sent.
     */
    nfrags = 0;
    while ((ret = BIO_read(bio, frag[nfrags], sizeof(frag[0]))) > 0) {
        fraglen[nfrags] = ret;
        nfrags++;
        if (!TEST_int_lt(nfrags, (int)OSSL_NELEM(frag)))
            goto end;
    }
    if (!TEST_int_gt(nfrags, 1))
        goto end;

    /*
     * idx == 0: record numbers accumulate across rounds instead of being
     * wiped -- the original (non-fragmented) send plus every fragment of
     * round 1.
     * idx == 1: there is no separate, earlier non-fragmented send -- round 1
     * *is* the original send, so it's just round 1's own fragments.
     */
    msg = pqueue_peek(&sc->d1->sent_messages)->data;
    if (!TEST_size_t_eq(ossl_list_record_number_num(&msg->rec_nums),
            (size_t)(idx == 0 ? nfrags + 1 : nfrags)))
        goto end;

    /*
     * Record round 1's fragment 0 length now, before round 2 changes the MTU
     * and appends its own entries: round 1's fragment 0 is the first entry
     * inserted for round 1, i.e. the head (idx == 1) or the entry right
     * after the original whole-message entry (idx == 0).
     */
    r = ossl_list_record_number_head(&msg->rec_nums);
    if (idx == 0)
        r = ossl_list_record_number_next(r);
    if (!TEST_ptr(r))
        goto end;
    round1_frag0_len = r->frag_len;

    /* Deliver only fragment 0 of round 1 back to the client. */
    if (!TEST_int_eq(mempacket_test_inject(bio, (const char *)frag[0], fraglen[0],
                         -1, INJECT_PACKET_IGNORE_REC_SEQ),
            fraglen[0]))
        goto end;

    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The client generated an ACK for fragment 0, but it's just sitting in
     * the server's rbio until the server actually reads it -- dtls_process_ack()
     * runs on the server side, since the server is the one waiting on this
     * ticket's acknowledgment.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * A single fragment's ACK must not retire the ticket, and (idx == 1)
     * one fragment out of K is not enough for the client to reassemble and
     * deliver it either.
     */
    if (!TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_int_eq(ticket_count, idx == 0 ? 1 : 0))
        goto end;

    /*
     * Round 2: lower the MTU further and force another retransmit, so this
     * round splits the ticket at *different* offsets than round 1 did.
     * Round 1's larger MTU (257) makes its fragment 0 longer than round 2's
     * (256), so the two rounds' covered ranges overlap by a byte instead of
     * landing on identical boundaries -- proving coverage is tracked by
     * actual byte range, not by an index into an assumed-stable fragment
     * layout (the "per-round accumulate" design rejected in section 3 of
     * the design notes would have no way to notice this either).
     */
    if (!TEST_long_gt(SSL_set_mtu(server, 256), 0))
        goto end;
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server)))
        goto end;

    /* Capture round 2's fragments, delivering everything *except* fragment 0. */
    nfrags = 0;
    while ((ret = BIO_read(bio, frag[nfrags], sizeof(frag[0]))) > 0) {
        fraglen[nfrags] = ret;
        nfrags++;
        if (!TEST_int_lt(nfrags, (int)OSSL_NELEM(frag)))
            goto end;
    }
    if (!TEST_int_gt(nfrags, 1))
        goto end;

    /*
     * Confirm the MTU change actually moved the fragment boundary: round 2's
     * fragment 0 (the entry nfrags - 1 positions back from the tail, since
     * round 2 just appended nfrags fresh entries there) must be shorter than
     * round 1's, so the two rounds' covered ranges overlap rather than
     * landing on the same split point or leaving a gap between them.
     */
    r = ossl_list_record_number_tail(&msg->rec_nums);
    for (j = 0; j < nfrags - 1; j++)
        r = ossl_list_record_number_prev(r);
    if (!TEST_ptr(r))
        goto end;
    round2_frag0_len = r->frag_len;
    if (!TEST_size_t_gt(round1_frag0_len, round2_frag0_len))
        goto end;

    for (i = 1; i < nfrags; i++) {
        if (!TEST_int_eq(mempacket_test_inject(bio, (const char *)frag[i],
                             fraglen[i], -1, INJECT_PACKET_IGNORE_REC_SEQ),
                fraglen[i]))
            goto end;
    }

    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Let the server actually process the ACK(s) for round 2's fragments. */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Round 1's fragment 0 plus round 2's remaining fragments between them
     * cover the whole ticket, even though neither round was ever
     * individually complete, on both sides of the connection: the sender's
     * bookkeeping retires the message (idx == 0 and idx == 1 alike), and
     * (idx == 1) the client reassembles and delivers it for the first time
     * here -- not on round 1's partial delivery above, and only once.
     */
    if (!TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout))
        || !TEST_int_eq(ticket_count, 1))
        goto end;

    /* Prove it's not just harmlessly stuck. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Drive the server's unacknowledged NewSessionTicket through an interrupted
 * fragmented retransmission followed by a full restart:
 *
 *   round 1: retransmit at a lowered MTU; the write of the second fragment
 *            fails with a retryable error leaving s->init_off nonzero;
 *   round 2: retransmit again with writes enabled. Before the init_off reset
 *            in dtls1_retransmit_message(), this restarted fragmentation
 *            from round 1's stale offset against the freshly-reloaded full
 *            message, recording byte ranges past msg_body_len -- ranges
 *            dtls_process_ack() then used directly as bitmask indices.
 */
static int interrupted_ticket_retransmit_setup(SSL_CTX **sctx_out, SSL_CTX **cctx_out,
    SSL **server_out, SSL **client_out,
    SSL_CONNECTION **sc_out,
    dtls_sent_msg **msg_out)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    BIO *retry = NULL;
    unsigned char buf[2048];
    int dropped;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 1)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    if (!TEST_int_eq(ticket_count, 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;
    *msg_out = pqueue_peek(&sc->d1->sent_messages)->data;
    if (!TEST_ptr(*msg_out)
        /*
         * Needs at least two ~223-byte fragments at the MTU set below, so a
         * mid-round write can be failed after one fragment has gone out.
         */
        || !TEST_size_t_gt((*msg_out)->msg_info.msg_body_len, 223))
        goto end;

    /* Drop the ticket's original ACK so it stays retransmittable. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* Lower the MTU so a retransmission fragments the ticket. */
    SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
    if (!TEST_long_gt(SSL_set_mtu(server, 257), 0))
        goto end;

    /* Fail the write following the next successful one. */
    if (!TEST_ptr(retry = BIO_new(bio_s_maybe_retry()))
        || !TEST_true(BIO_up_ref(SSL_get_wbio(server))))
        goto end;
    SSL_set0_wbio(server, BIO_push(retry, SSL_get_wbio(server)));
    retry = NULL;
    if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(server),
                          MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 1, NULL),
            1))
        goto end;

    /*
     * Round 1: the first fragment's record write succeeds; the second
     * fragment's write fails, aborting the retransmission mid-message.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_false(SSL_handle_events(server))
        || !TEST_size_t_gt(sc->init_off, 0))
        goto end;

    /* Round 2: retransmit again, this time letting every write through. */
    if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(server),
                          MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 10000, NULL),
            1))
        goto end;
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server)))
        goto end;

    /* The client already has the ticket; discard round 2's retransmission. */
    while (BIO_read(SSL_get_rbio(client), buf, sizeof(buf)) > 0)
        ;

    *sctx_out = sctx;
    *cctx_out = cctx;
    *server_out = server;
    *client_out = client;
    *sc_out = sc;
    return 1;

end:
    BIO_free(retry);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return 0;
}

/*
 * Every byte range recorded across the ticket's retransmissions must fit
 * within msg_body_len: dtls_process_ack() uses these ranges directly as
 * indices into a bitmask of only ceil(msg_body_len / 8) bytes.
 */
static int test_dtls13_interrupted_retransmit_range(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc = NULL;
    dtls_sent_msg *msg = NULL;
    DTLS1_RECORD_NUMBER *recnum;
    size_t body_len;
    int testresult = 0;

    if (!interrupted_ticket_retransmit_setup(&sctx, &cctx, &server, &client,
            &sc, &msg))
        goto end;

    /* The retransmissions must actually have fragmented the ticket. */
    if (!TEST_size_t_ge(ossl_list_record_number_num(&msg->rec_nums), 3))
        goto end;

    body_len = msg->msg_info.msg_body_len;
    for (recnum = ossl_list_record_number_head(&msg->rec_nums);
        recnum != NULL; recnum = ossl_list_record_number_next(recnum)) {
        if (!TEST_size_t_le(recnum->frag_off, body_len)
            || !TEST_size_t_le(recnum->frag_len, body_len - recnum->frag_off))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * ACK the record number with the largest recorded byte range, through the
 * client's real write path, and process the ACK on the server. Before the
 * range check backstop in dtls_process_ack(), a corrupt recorded range here
 * would index past msg->covered's trailing bitmask allocation.
 */
static int test_dtls13_ack_bitmap_oob(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc = NULL, *cc;
    dtls_sent_msg *msg = NULL;
    DTLS1_RECORD_NUMBER *recnum, *pick = NULL;
    unsigned char ack[18], buf[2048];
    WPACKET pkt;
    size_t acklen, written, worst = 0;
    int ret, testresult = 0;

    if (!interrupted_ticket_retransmit_setup(&sctx, &cctx, &server, &client,
            &sc, &msg))
        goto end;
    cc = SSL_CONNECTION_FROM_SSL(client);

    if (!TEST_size_t_ge(ossl_list_record_number_num(&msg->rec_nums), 3))
        goto end;

    for (recnum = ossl_list_record_number_head(&msg->rec_nums);
        recnum != NULL; recnum = ossl_list_record_number_next(recnum))
        if (recnum->frag_off + recnum->frag_len > worst) {
            worst = recnum->frag_off + recnum->frag_len;
            pick = recnum;
        }
    if (!TEST_ptr(pick))
        goto end;

    /* Keep the retransmit timer out of the way while the ACK is processed. */
    sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));

    /* One RecordNumber entry: epoch and sequence_number, u16 length-prefixed. */
    if (!TEST_true(WPACKET_init_static_len(&pkt, ack, sizeof(ack), 2))
        || !TEST_true(WPACKET_put_bytes_u64(&pkt, pick->epoch))
        || !TEST_true(WPACKET_put_bytes_u64(&pkt, pick->seqnum))
        || !TEST_true(WPACKET_finish(&pkt))
        || !TEST_true(WPACKET_get_total_written(&pkt, &acklen))) {
        WPACKET_cleanup(&pkt);
        goto end;
    }
    WPACKET_cleanup(&pkt);

    if (!TEST_int_eq(dtls1_write_bytes(cc, SSL3_RT_ACK, ack, acklen, &written), 1)
        || !TEST_size_t_eq(written, acklen)
        || !TEST_int_gt(BIO_flush(SSL_get_wbio(client)), 0))
        goto end;

    /* dtls_process_ack() marks the coverage bitmap for the picked record. */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The connection must survive processing the ACK. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Recover from a lost ACK for the client's Finished: the server must still
 * accept a retransmission of Finished at its original (now superseded) read
 * epoch and replace the lost ACK, rather than silently discarding it.
 */
static int test_dtls13_finished_ack_loss_recovers(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *cc;
    unsigned char buf, discard[2048];
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;
    cc = SSL_CONNECTION_FROM_SSL(client);

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;
    /* Sends the client's Finished. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    /* Server processes Finished, completes, and queues its ACK. */
    if (!TEST_int_eq(SSL_accept(server), 1)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
        goto end;

    /* Drop the server's ACK for the client's Finished. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(client), discard, sizeof(discard)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /* Force the client to retransmit Finished at its original epoch. */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
        ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client)))
        goto end;

    /*
     * The server has already moved to the next read epoch, so this
     * retransmission only authenticates via the server's retained previous
     * read epoch: a fresh ACK must appear here.
     */
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /* The client picks up the replacement ACK and completes. */
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(cc->d1->next_timeout)))
        goto end;

    /* Application data flows both ways. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Recover from a lost ACK for a KeyUpdate: the receiver must still accept a
 * retransmission of the KeyUpdate at its original (now superseded) read
 * epoch and replace the lost ACK, rather than silently discarding it and
 * leaving the initiator retransmitting forever. idx == 0 is the server
 * initiating (the issue's reported case); idx == 1 is the client initiating
 * (noted in the issue as sharing the same problem but untested there).
 */
static int test_dtls13_keyupdate_ack_loss_recovers(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL, *sender, *receiver;
    SSL_CONNECTION *sc, *cc, *sender_c;
    unsigned char buf, discard[2048];
    int ret, dropped, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    /*
     * Let the handshake ticket ACKs through, so neither side has a pending
     * flight of its own and anything observed below is unambiguously this
     * bug, not #32878's separate flight-cancellation problem.
     */
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(ticket_count, 2)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    sender = idx ? client : server;
    receiver = idx ? server : client;
    sender_c = idx ? cc : sc;

    if (!TEST_true(SSL_key_update(sender, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(sender);
    if (!TEST_int_eq(SSL_get_error(sender, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sender_c->d1->sent_messages), 1))
        goto end;

    /* Receiver processes the KeyUpdate, bumps its read epoch, and ACKs it. */
    ret = SSL_read(receiver, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(receiver, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Drop that ACK. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(sender), discard, sizeof(discard)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(pqueue_size(&sender_c->d1->sent_messages), 1))
        goto end;

    /* Force the sender to retransmit the KeyUpdate at its original epoch. */
    sender_c->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
        ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(sender)))
        goto end;

    /*
     * The receiver has already moved to the next read epoch, so this
     * retransmission only authenticates via the receiver's retained
     * previous read epoch: a fresh ACK must appear here.
     */
    ret = SSL_read(receiver, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(receiver, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(sender)), 0))
        goto end;

    /* The sender picks up the replacement ACK and completes. */
    ret = SSL_read(sender, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(sender, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(sender), TLS_ST_OK)
        || !TEST_size_t_eq(pqueue_size(&sender_c->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(sender_c->d1->next_timeout)))
        goto end;

    /* Application data flows both ways. */
    if (!TEST_int_eq(SSL_write(sender, "x", 1), 1)
        || !TEST_int_eq(SSL_read(receiver, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'x')
        || !TEST_int_eq(SSL_write(receiver, "y", 1), 1)
        || !TEST_int_eq(SSL_read(sender, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'y'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * SSL_free_buffers() must also release the retained previous-epoch read
 * layer's buffer, not just the active layer's. dtls_get_more_records()
 * never uses the retained layer's own read buffer after retention -- it
 * reuses the active layer's packet buffer to authenticate a
 * previous-epoch record -- so leaving it allocated after SSL_free_buffers()
 * reports success is a pure leak until the whole layer chain is torn down.
 */
static int test_dtls13_prev_epoch_rl_buffer_freed(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    OSSL_RECORD_LAYER *rrl;
    unsigned char buf;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    rrl = sc->rlayer.rrl;

    /* The server's epoch-2 read layer must have been retained. */
    if (!TEST_ptr(rrl->prev_epoch_rl))
        goto end;

    /* Exchange and consume application data both ways. */
    if (!TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c')
        || !TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's'))
        goto end;

    if (!TEST_true(SSL_free_buffers(server)))
        goto end;

    if (!TEST_ptr_null(rrl->rbuf.buf))
        goto end;

    /*
     * Without releasing the retained previous-epoch layer's buffer in
     * dtls_set_prev_epoch_rl(), this would stay allocated even though
     * SSL_free_buffers() reported success above.
     */
    if (!TEST_ptr_null(rrl->prev_epoch_rl->rbuf.buf))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Epoch 2 is always the fixed DTLS 1.3 handshake epoch: no compliant peer
 * ever sends application data there. A record that only authenticates
 * because of that epoch's retained keys must never be delivered as
 * application data -- but a retained *application* epoch (3+, from
 * KeyUpdate recovery) must be left alone, since it can legitimately carry
 * reordered application traffic.
 */
static int test_dtls_prev_epoch_allows_type(void)
{
    OSSL_RECORD_LAYER rl;
    int testresult = 0;

    memset(&rl, 0, sizeof(rl));

    rl.epoch = 2;
    if (!TEST_false(dtls_prev_epoch_allows_type(&rl, SSL3_RT_APPLICATION_DATA))
        || !TEST_true(dtls_prev_epoch_allows_type(&rl, SSL3_RT_HANDSHAKE)))
        goto end;

    rl.epoch = 3;
    if (!TEST_true(dtls_prev_epoch_allows_type(&rl, SSL3_RT_APPLICATION_DATA)))
        goto end;

    testresult = 1;
end:
    return testresult;
}

/*
 * dtls_record_from_retained_epoch() is what statem_dtls.c's dispatch and
 * discard/buffer decisions OR into their existing conditions to recognize a
 * record that only authenticated via the retained previous read epoch, so
 * it never gets treated as content that genuinely arrived at the currently
 * active epoch.
 */
static int test_dtls_record_from_retained_epoch(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, dtlsv1_3_server_method(),
            dtlsv1_3_client_method(), 0, 0, &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    sc->rlayer.d->r_conn_epoch = 3;

    /* Record actually arrived at the currently active epoch. */
    sc->s3.tmp.record_epoch = 3;
    if (!TEST_false(dtls_record_from_retained_epoch(sc)))
        goto end;

    /* Record only authenticated via the retained previous epoch. */
    sc->s3.tmp.record_epoch = 2;
    if (!TEST_true(dtls_record_from_retained_epoch(sc)))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * dtls1_process_out_of_seq_message() must never let a record that only
 * authenticated via a retained previous epoch get buffered for future
 * reassembly -- which would eventually process it as new content -- and
 * must only ACK it when it genuinely corresponds to something already
 * fully processed (seq strictly before the next expected one).
 *
 * idx 0: already fully processed (seq < expected). The legitimate
 *        retransmission-recovery case from the earlier review round: ACK,
 *        don't buffer.
 * idx 1: "expected next" seq (seq == expected). Proves this function is
 *        safe on the exact input dtls_get_reassembled_message() must now
 *        route here instead of treating as fresh (see
 *        test_dtls_record_from_retained_epoch() above for that routing
 *        condition) -- must not be buffered or ACKed.
 * idx 2: looks like a future message (seq > expected). Must not be
 *        buffered for later processing as new content, and must not be
 *        ACKed either.
 */
static int test_dtls13_out_of_seq_retained_epoch(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    struct hm_header_st msg_hdr;
    int testresult = 0;
    int expect_ack;

    if (!TEST_true(create_ssl_ctx_pair(NULL, dtlsv1_3_server_method(),
            dtlsv1_3_client_method(), 0, 0, &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    sc->rlayer.d->r_conn_epoch = 3;
    sc->s3.tmp.record_epoch = 2;
    sc->d1->handshake_read_seq = 5;

    memset(&msg_hdr, 0, sizeof(msg_hdr));
    msg_hdr.type = SSL3_MT_KEY_UPDATE;

    switch (idx) {
    case 0:
        msg_hdr.seq = 4;
        expect_ack = 1;
        break;
    case 1:
        msg_hdr.seq = 5;
        expect_ack = 0;
        break;
    case 2:
        msg_hdr.seq = 6;
        expect_ack = 0;
        break;
    default:
        goto end;
    }

    if (!TEST_int_eq(dtls1_process_out_of_seq_message(sc, &msg_hdr),
            DTLS1_HM_FRAGMENT_RETRY))
        goto end;

    /* Never buffered for future reassembly/processing as new content. */
    if (!TEST_size_t_eq(pqueue_size(&sc->d1->rcvd_messages), 0))
        goto end;

    if (expect_ack) {
        if (!TEST_ptr(ossl_list_record_number_head(&sc->d1->ack_rec_num)))
            goto end;
    } else if (!TEST_ptr_null(ossl_list_record_number_head(&sc->d1->ack_rec_num))) {
        goto end;
    }

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Encrypt a handshake message under a retained (stale) epoch's own real
 * cipher context and inject it straight into the receiver's rbio, exactly
 * as tls13_cipher() builds a unified-header DTLS 1.3 record. No separate key
 * material or network write is needed: the retained read layer already
 * holds the real traffic keys for that epoch, so running its own cipher
 * context in the encrypt direction for one record produces ciphertext the
 * same layer's decrypt path will accept.
 *
 * Ported from Mounir Idrassi's inject_previous() in his
 * repro_prev_epoch_delivery.c reproducer for this issue.
 */
static int inject_at_retained_epoch(SSL *receiver, unsigned char inner_type,
    const unsigned char *body, size_t body_len)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL(receiver);
    OSSL_RECORD_LAYER *prev = sc->rlayer.rrl->prev_epoch_rl;
    unsigned char plain[64], cipher[64], header[5], nonce[EVP_MAX_IV_LENGTH];
    unsigned char seq[SEQ_NUM_SIZE], *pseq = seq;
    uint64_t sequence, truncated;
    size_t ivlen, offset, i, pktlen;
    int outl = 0, finl = 0;

    if (prev == NULL || prev->enc_ctx == NULL || prev->iv == NULL
        || prev->taglen == 0 || body_len + 1 > sizeof(plain)
        || body_len + 1 + prev->taglen + 5 > sizeof(cipher))
        return 0;

    sequence = prev->bitmap.max_seq_num + 1;
    truncated = sequence & 0xffff;
    memcpy(plain, body, body_len);
    plain[body_len] = inner_type;

    l2n8(sequence, pseq);
    ivlen = (size_t)EVP_CIPHER_CTX_get_iv_length(prev->enc_ctx);
    if (ivlen < SEQ_NUM_SIZE || ivlen > sizeof(nonce))
        return 0;
    offset = ivlen - SEQ_NUM_SIZE;
    memcpy(nonce, prev->iv, offset);
    for (i = 0; i < SEQ_NUM_SIZE; i++)
        nonce[offset + i] = prev->iv[offset + i] ^ seq[i];

    header[0] = (unsigned char)(DTLS13_UNI_HDR_FIX_BITS | DTLS13_UNI_HDR_SEQ_BIT
        | DTLS13_UNI_HDR_LEN_BIT | (prev->epoch & DTLS13_UNI_HDR_EPOCH_BITS_MASK));
    header[1] = (unsigned char)(truncated >> 8);
    header[2] = (unsigned char)truncated;
    header[3] = (unsigned char)((body_len + 1 + prev->taglen) >> 8);
    header[4] = (unsigned char)(body_len + 1 + prev->taglen);

    if (EVP_CipherInit_ex(prev->enc_ctx, NULL, NULL, NULL, nonce, 1) <= 0
        || EVP_CipherUpdate(prev->enc_ctx, NULL, &outl, header, sizeof(header)) <= 0
        || EVP_CipherUpdate(prev->enc_ctx, cipher + 5, &outl, plain,
               (int)(body_len + 1))
            <= 0
        || EVP_CipherFinal_ex(prev->enc_ctx, cipher + 5 + outl, &finl) <= 0
        || (size_t)outl + (size_t)finl != body_len + 1
        || EVP_CIPHER_CTX_ctrl(prev->enc_ctx, EVP_CTRL_AEAD_GET_TAG,
               (int)prev->taglen, cipher + 5 + body_len + 1)
            <= 0)
        return 0;

    memcpy(cipher, header, sizeof(header));
    pktlen = 5 + body_len + 1 + prev->taglen;

    /*
     * Mask the 16-bit sequence number exactly as a transmitted record does.
     * dtls_crypt_sequence_number() is reversible, so the receiver recovers
     * the value selected above.
     */
    if (prev->sn_enc_ctx != NULL
        && !dtls_crypt_sequence_number(prev->sn_enc_ctx, cipher + 1, 2,
            cipher + 5))
        return 0;

    return mempacket_test_inject(SSL_get_rbio(receiver), (const char *)cipher,
               (int)pktlen, -1, INJECT_PACKET_IGNORE_REC_SEQ)
        == (int)pktlen;
}

/*
 * A record that authenticates only via the retained epoch-2
 * read layer, but whose handshake sequence number matches exactly
 * what the server is still waiting for, must not be treated as fresh
 * content: dtls_get_reassembled_message() must still route it to
 * dtls1_process_out_of_seq_message() via dtls_record_from_retained_epoch(),
 * even though the plain "seq != expected" check alone would not catch it.
 *
 * Unlike test_dtls13_out_of_seq_retained_epoch() above, which calls
 * dtls1_process_out_of_seq_message() directly, this goes through the real
 * receive path, so it actually exercises the routing decision
 * in dtls_get_reassembled_message() instead of assuming it already
 * happened.
 */
static int test_dtls13_retained_epoch_seq_match(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    OSSL_RECORD_LAYER *active, *prev;
    unsigned char message[DTLS1_HM_HEADER_LENGTH + 1];
    unsigned char buf;
    unsigned short expected;
    uint64_t epoch_before;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    active = sc->rlayer.rrl;
    prev = active->prev_epoch_rl;

    /* The server's epoch-2 (Finished-recovery) read layer must be retained. */
    if (!TEST_ptr(prev) || !TEST_uint64_t_eq(prev->epoch, 2))
        goto end;

    epoch_before = active->epoch;
    expected = sc->d1->handshake_read_seq;

    /* A KeyUpdate claiming exactly the sequence number the server still
     * expects next. */
    memset(message, 0, sizeof(message));
    message[0] = SSL3_MT_KEY_UPDATE;
    message[3] = 1;
    message[4] = (unsigned char)(expected >> 8);
    message[5] = (unsigned char)expected;
    message[11] = 1;
    message[DTLS1_HM_HEADER_LENGTH] = SSL_KEY_UPDATE_NOT_REQUESTED;

    if (!TEST_true(inject_at_retained_epoch(server, SSL3_RT_HANDSHAKE,
            message, sizeof(message))))
        goto end;

    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Must not have been processed as fresh content: a genuine KeyUpdate
     * would install a new read epoch, and the server must not have
     * re-entered handshake processing. Check the connection's *current*
     * read layer (sc->rlayer.rrl), not "active" -- that pointer was saved
     * before the read, and a real epoch bump replaces sc->rlayer.rrl with
     * a new OSSL_RECORD_LAYER while retaining the old one as its
     * prev_epoch_rl, so active->epoch would still read as unchanged
     * either way.
     */
    if (!TEST_uint64_t_eq(sc->rlayer.rrl->epoch, epoch_before)
        || !TEST_false(SSL_in_init(server))
        || !TEST_int_eq(sc->d1->handshake_read_seq, expected))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Epoch 2 is always the fixed DTLS 1.3 handshake epoch: no compliant peer
 * ever sends application data there. A record that only authenticates via
 * those retained keys must never be delivered as application data, unlike a
 * retained *application* epoch (3+), which can legitimately carry reordered
 * application traffic -- see test_dtls_prev_epoch_allows_type() above for
 * that distinction in isolation.
 */
static int test_dtls13_retained_epoch_app_data_rejected(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    OSSL_RECORD_LAYER *prev;
    unsigned char body[1] = { 'P' };
    unsigned char buf = 0;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    prev = sc->rlayer.rrl->prev_epoch_rl;

    /* The server's epoch-2 (Finished-recovery) read layer must be retained. */
    if (!TEST_ptr(prev) || !TEST_uint64_t_eq(prev->epoch, 2))
        goto end;

    if (!TEST_true(inject_at_retained_epoch(server, SSL3_RT_APPLICATION_DATA,
            body, sizeof(body))))
        goto end;

    /*
     * The record authenticates, but dtls_prev_epoch_allows_type() must
     * discard it once decoded rather than deliver it -- it must never reach
     * here as readable application data.
     */
    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_uchar_eq(buf, 0))
        goto end;

    /* Prove it's not just harmlessly stuck. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * An ACK record that only authenticated via the retained epoch-2 read layer
 * must not be processed beyond the Finished-recovery window: once the
 * handshake is over, records protected with the retained handshake keys
 * must not modify the post-handshake retransmission state (d1->sent_messages)
 * or cancel its retransmission timer.
 *
 * The same connection rejects application data authenticated with those
 * same retained keys (see test_dtls13_retained_epoch_app_data_rejected()
 * above), but the ACK branch of dtls_get_reassembled_message() returns
 * before the retained-epoch restriction is applied, dtls1_read_bytes()
 * records the authenticating epoch for handshake records only, and
 * dtls_process_ack() removes matching entries from the retransmission queue,
 * so the ACK path must itself enforce the handshake/application protection
 * boundary rather than relying on which epoch authenticated the record.
 */
static int test_dtls13_retained_epoch_ack_authority(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    OSSL_RECORD_LAYER *prev;
    piterator iter;
    pitem *item;
    dtls_sent_msg *msg;
    DTLS1_RECORD_NUMBER *recnum;
    unsigned char body[2 + 16], discard[2048], buf = 0;
    uint64_t epoch = 0, seqnum = 0, active_epoch, bitmap_before;
    size_t off;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        /*
         * Pin an AEAD whose per-record plaintext length needs no extra
         * declaration, so inject_at_retained_epoch()'s assumptions hold
         * regardless of suite priority changes (AES-CCM would need more).
         */
        || !TEST_true(SSL_CTX_set_ciphersuites(sctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    prev = sc->rlayer.rrl->prev_epoch_rl;

    /* The server's epoch-2 (Finished-recovery) read layer must be retained. */
    if (!TEST_ptr(prev) || !TEST_uint64_t_eq(prev->epoch, 2))
        goto end;

    /* Let any pending flight ACKs through so the baseline is settled. */
    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /* Arm a post-handshake flight: a server KeyUpdate awaiting its ACK. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /* The client processes it and ACKs; drop that ACK. */
    ret = SSL_read(client, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), discard, sizeof(discard)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /*
     * Forge an ACK record at the retained epoch claiming the outstanding
     * record. The claimed (epoch, sequence) pair is copied from the
     * server's own retransmission queue; it belongs to the currently active
     * read epoch, while the record itself only authenticates via epoch 2.
     */
    iter = pqueue_iterator(&sc->d1->sent_messages);
    item = pqueue_next(&iter);
    if (!TEST_ptr(item))
        goto end;
    msg = (dtls_sent_msg *)item->data;
    recnum = ossl_list_record_number_head(&msg->rec_nums);
    if (!TEST_ptr(recnum))
        goto end;
    epoch = recnum->epoch;
    seqnum = recnum->seqnum;
    active_epoch = sc->rlayer.rrl->epoch;
    if (!TEST_uint64_t_eq(epoch, active_epoch))
        goto end;

    body[0] = 0;
    body[1] = 16;
    for (off = 0; off < 8; off++) {
        body[2 + off] = (unsigned char)(epoch >> (8 * (7 - off)));
        body[10 + off] = (unsigned char)(seqnum >> (8 * (7 - off)));
    }
    bitmap_before = prev->bitmap.max_seq_num;
    if (!TEST_true(inject_at_retained_epoch(server, SSL3_RT_ACK, body,
            sizeof(body))))
        goto end;

    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The record only authenticated via the retained handshake epoch, so it
     * must not complete the outstanding application-epoch flight nor stop
     * its retransmission timer. It did pass the retained layer's own replay
     * window (only updated after successful decryption) and must not have
     * moved the active read epoch.
     */
    if (!TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout))
        || !TEST_uint64_t_eq(prev->bitmap.max_seq_num, bitmap_before + 1)
        || !TEST_uint64_t_eq(sc->rlayer.rrl->epoch, active_epoch))
        goto end;

    /*
     * The legitimate recovery must still work afterwards: force the
     * retransmission timer, let the client re-ACK the retransmitted
     * KeyUpdate, and let the server complete on the replacement ACK.
     * (The genuine ACK was deliberately dropped above, so the server is
     * still waiting for it and a bare SSL_write() would first drive the
     * unfinished handshake and fail with SSL_ERROR_WANT_READ.)
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
        ossl_seconds2time(1));
    if (!TEST_int_gt(DTLSv1_handle_timeout(server), 0)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    ret = SSL_read(client, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    ret = SSL_read(server, &buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /* With the flight settled, bidirectional application data flows. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static const unsigned char dummy_cookie[] = "cookie";

static int generate_cookie_cb(SSL *ssl, unsigned char *cookie,
    unsigned int *cookie_len)
{
    memcpy(cookie, dummy_cookie, sizeof(dummy_cookie));
    *cookie_len = sizeof(dummy_cookie);
    return 1;
}

static int verify_cookie_cb(SSL *ssl, const unsigned char *cookie,
    unsigned int cookie_len)
{
    return TEST_mem_eq(cookie, cookie_len, dummy_cookie, sizeof(dummy_cookie));
}

/*
 * Drain the available datagrams with SSL_connect(), requiring WANT_READ and
 * an empty error queue after every call. Return 0 on an unexpected result or
 * if the bounded loop cannot drain the read BIO, and 1 otherwise.
 */
static int connect_while_readable(SSL *ssl, BIO *rbio)
{
    int i, ret;

    for (i = 0; i < 32; i++) {
        ERR_clear_error();
        ret = SSL_connect(ssl);
        if (!TEST_int_eq(SSL_get_error(ssl, ret), SSL_ERROR_WANT_READ)
            || !TEST_ulong_eq(ERR_peek_error(), 0))
            return 0;
        if (BIO_ctrl_pending(rbio) == 0)
            return 1;
    }
    return TEST_size_t_eq(BIO_ctrl_pending(rbio), 0);
}

/*
 * After a HelloRetryRequest the client's record layer already expects DTLS
 * 1.3 but is still in epoch 0. If the datagrams with the ServerHello are lost,
 * or arrive after ones holding only epoch 2 records, the client has to buffer
 * those records until the ServerHello turns up. That is an ordinary wait for
 * more data and must be reported as SSL_ERROR_WANT_READ, not as
 * SSL_ERROR_SYSCALL, which applications must treat as fatal.
 *
 * The server requires a cookie, so it answers the first ClientHello with a
 * HelloRetryRequest. Its small MTU spreads the ServerHello flight over several
 * datagrams. The ServerHello datagrams are either delivered after the
 * encrypted ones (idx == 0), or discarded permanently so that recovery
 * requires a retransmitted flight (idx == 1).
 */
static int test_dtls13_hrr_lost_server_hello(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    BIO *bio;
    unsigned char dg[16][1500], buf[2048];
    int dglen[16];
    int ndg = 0, first_enc, i, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;

    SSL_CTX_set_options(sctx, SSL_OP_COOKIE_EXCHANGE);
    SSL_CTX_set_cookie_generate_cb(sctx, generate_cookie_cb);
    SSL_CTX_set_cookie_verify_cb(sctx, verify_cookie_cb);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;

    sc = SSL_CONNECTION_FROM_SSL(server);
    bio = SSL_get_rbio(client);

    SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
    if (!TEST_long_gt(SSL_set_mtu(server, 400), 0))
        goto end;

    /* ClientHello, then HelloRetryRequest, then the second ClientHello. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The server answers with its ServerHello flight. */
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->hello_retry_request, SSL_HRR_COMPLETE))
        goto end;

    /* Capture the flight, delivering none of it yet. */
    while ((ret = BIO_read(bio, dg[ndg], sizeof(dg[0]))) > 0) {
        dglen[ndg++] = ret;
        if (!TEST_int_lt(ndg, (int)OSSL_NELEM(dg)))
            goto end;
    }
    if (!TEST_int_ge(ndg, 2))
        goto end;

    /*
     * The ServerHello is sent in the clear, in epoch 0 (a legacy record header
     * starting 0x16), and can itself span several datagrams. Everything after
     * it holds only encrypted epoch 2 records.
     */
    for (first_enc = 0; first_enc < ndg && dg[first_enc][0] == 0x16; first_enc++)
        continue;
    if (!TEST_int_gt(first_enc, 0) || !TEST_int_lt(first_enc, ndg))
        goto end;

    for (i = first_enc; i < ndg; i++)
        if (!TEST_int_eq(dg[i][0] & 0xe0, 0x20))
            goto end;

    /* Deliver only the encrypted datagrams from the original flight. */
    for (i = first_enc; i < ndg; i++)
        if (!TEST_int_eq(mempacket_test_inject(bio, (const char *)dg[i],
                             dglen[i], -1, INJECT_PACKET_IGNORE_REC_SEQ),
                dglen[i]))
            goto end;

    /*
     * The client can only buffer them: it has to wait for more data. Each
     * call handles one datagram, so keep calling while some are waiting, as an
     * application does while its socket is readable.
     */
    if (!connect_while_readable(client, bio))
        goto end;

    if (idx == 0) {
        /* Deliver the original ServerHello datagrams late. */
        for (i = 0; i < first_enc; i++)
            if (!TEST_int_eq(mempacket_test_inject(bio, (const char *)dg[i],
                                 dglen[i], -1, INJECT_PACKET_IGNORE_REC_SEQ),
                    dglen[i]))
                goto end;

    } else {
        /*
         * The original ServerHello datagrams remain lost. Expire the server's
         * timer and deliver its entire retransmitted flight, including any
         * duplicates of the encrypted handshake messages buffered above.
         */
        if (!TEST_size_t_gt(pqueue_size(&sc->d1->sent_messages), 0)
            || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
            goto end;

        sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
            ossl_seconds2time(1));
        if (!TEST_int_gt(DTLSv1_handle_timeout(server), 0)
            || !TEST_size_t_gt(BIO_ctrl_pending(bio), 0)
            || !TEST_ulong_eq(ERR_peek_error(), 0))
            goto end;
    }
    if (!connect_while_readable(client, bio)
        || !TEST_int_eq(SSL_accept(server), 1))
        goto end;

    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK))
        goto end;

    /* Application data flows both ways. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Count how many of SSL_CONNECTION's buffered handshake messages have been fully
 * acknowledged, and how many record numbers the rest still have outstanding.
 */
static void count_flight_acks(SSL_CONNECTION *sc, size_t *nmsgs, size_t *nacked,
    size_t *unacked_recs)
{
    piterator iter = pqueue_iterator(&sc->d1->sent_messages);
    pitem *item;

    *nmsgs = *nacked = *unacked_recs = 0;
    while ((item = pqueue_next(&iter)) != NULL) {
        dtls_sent_msg *msg = item->data;

        (*nmsgs)++;
        if (ossl_list_record_number_is_empty(&msg->rec_nums))
            (*nacked)++;
        else
            *unacked_recs += ossl_list_record_number_num(&msg->rec_nums);
    }
}

/*
 * Count the records in a datagram sent in epoch 0 and in epoch 2. The sequence
 * number of a protected DTLS 1.3 record is encrypted on the wire, but records
 * are numbered consecutively from 0 within each epoch, so a receiver that has
 * seen every record up to one knows its number by counting.
 */
static int count_dgram_records(const unsigned char *dg, size_t len,
    size_t *epoch0, size_t *epoch2)
{
    size_t hdrlen, reclen;

    *epoch0 = *epoch2 = 0;
    while (len > 0) {
        if ((dg[0] & DTLS13_UNI_HDR_FIX_BITS_MASK) == DTLS13_UNI_HDR_FIX_BITS) {
            /* Unified header, 001CSLEE: the epoch is in the low two bits. */
            if ((dg[0] & DTLS13_UNI_HDR_CID_BIT) != 0
                || (dg[0] & DTLS13_UNI_HDR_EPOCH_BITS_MASK) != 2)
                return 0;
            hdrlen = 1 + ((dg[0] & DTLS13_UNI_HDR_SEQ_BIT) != 0 ? 2 : 1);
            if ((dg[0] & DTLS13_UNI_HDR_LEN_BIT) != 0) {
                if (len < hdrlen + 2)
                    return 0;
                reclen = ((size_t)dg[hdrlen] << 8) | dg[hdrlen + 1];
                hdrlen += 2;
            } else {
                /* No length: the record runs to the end of the datagram. */
                reclen = len - hdrlen;
            }
            (*epoch2)++;
        } else {
            /* Plaintext record: 13 byte header, epoch in bytes 3 and 4. */
            if (len < DTLS1_RT_HEADER_LENGTH || dg[3] != 0 || dg[4] != 0)
                return 0;
            hdrlen = DTLS1_RT_HEADER_LENGTH;
            reclen = ((size_t)dg[11] << 8) | dg[12];
            (*epoch0)++;
        }
        if (len < hdrlen + reclen)
            return 0;
        dg += hdrlen + reclen;
        len -= hdrlen + reclen;
    }
    return 1;
}

/*
 * Send an ACK from |cc| for every epoch 0 record numbered below |n0| and
 * every epoch 2 record from |first2| up to, but not including, |n2|.
 */
static int send_client_ack(SSL_CONNECTION *cc, size_t n0, size_t first2,
    size_t n2)
{
    unsigned char ack[2 + 16 * 64];
    WPACKET pkt;
    size_t acklen, written, j;

    if (!TEST_true(WPACKET_init_static_len(&pkt, ack, sizeof(ack), 2)))
        goto err;
    for (j = 0; j < n0; j++)
        if (!TEST_true(WPACKET_put_bytes_u64(&pkt, 0))
            || !TEST_true(WPACKET_put_bytes_u64(&pkt, j)))
            goto err;
    for (j = first2; j < n2; j++)
        if (!TEST_true(WPACKET_put_bytes_u64(&pkt, 2))
            || !TEST_true(WPACKET_put_bytes_u64(&pkt, j)))
            goto err;
    if (!TEST_true(WPACKET_finish(&pkt))
        || !TEST_true(WPACKET_get_total_written(&pkt, &acklen)))
        goto err;
    WPACKET_cleanup(&pkt);

    /*
     * Mid-handshake the client writes through its buffering BIO, which
     * SSL_get_wbio() looks past, so flush cc->wbio itself.
     */
    return TEST_int_eq(dtls1_write_bytes(cc, SSL3_RT_ACK, ack, acklen, &written), 1)
        && TEST_size_t_eq(written, acklen)
        && TEST_int_gt(BIO_flush(cc->wbio), 0);
err:
    WPACKET_cleanup(&pkt);
    return 0;
}

/*
 * rfc9147 section 7.1: a client that receives only part of the server's
 * flight may ACK what it did receive, and section 7.2 says the server should
 * then retransmit only what was not acknowledged. The server is in
 * TLS_ST_EARLY_DATA, waiting for the client's Finished, when that ACK
 * arrives (its write transition moves on from TLS_ST_SW_FINISHED to
 * TLS_ST_EARLY_DATA); it must accept it and carry on with the handshake.
 *
 * The server's flight is split over several datagrams by a small MTU and the
 * ones in the middle are dropped. The client ACKs the ServerHello and the
 * Finished it did receive, through its real write path, in the handshake
 * epoch.
 */
static int test_dtls13_server_flight_partial_ack(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    dtls_sent_msg *first, *last = NULL;
    pitem *item;
    piterator iter;
    BIO *bio;
    unsigned char dg[16][1500], buf[2048];
    int dglen[16];
    size_t nmsgs, nacked, unacked_recs, unacked_recs_after;
    size_t n0 = 0, n2 = 0, d0, d2;
    int ndg = 0, first_enc, i, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    bio = SSL_get_rbio(client);

    /* Make the server's first flight span several datagrams. */
    SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
    if (!TEST_long_gt(SSL_set_mtu(server, 400), 0))
        goto end;

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_EARLY_DATA))
        goto end;

    /* Capture the flight, delivering none of it yet. */
    while ((ret = BIO_read(bio, dg[ndg], sizeof(dg[0]))) > 0) {
        dglen[ndg++] = ret;
        if (!TEST_int_lt(ndg, (int)OSSL_NELEM(dg)))
            goto end;
    }
    if (!TEST_int_ge(ndg, 3))
        goto end;

    /* The flight must still be buffered for retransmission. */
    count_flight_acks(sc, &nmsgs, &nacked, &unacked_recs);
    if (!TEST_size_t_ge(nmsgs, 3) || !TEST_size_t_eq(nacked, 0))
        goto end;
    first = pqueue_peek(&sc->d1->sent_messages)->data;
    iter = pqueue_iterator(&sc->d1->sent_messages);
    while ((item = pqueue_next(&iter)) != NULL)
        last = item->data;
    if (!TEST_ptr(first) || !TEST_ptr(last)
        || !TEST_int_eq(first->msg_info.msg_type, SSL3_MT_SERVER_HELLO)
        || !TEST_int_eq(last->msg_info.msg_type, SSL3_MT_FINISHED))
        goto end;

    /*
     * Work out the record numbers the client would ACK from the datagrams
     * alone, without asking the server what it sent. The ServerHello records
     * are the plaintext ones, epoch 0 from sequence number 0. The Finished is
     * the last record in epoch 2, which is also numbered from 0. Every record
     * counts, including those that will be lost below.
     */
    for (i = 0; i < ndg; i++) {
        if (!TEST_true(count_dgram_records(dg[i], dglen[i], &d0, &d2)))
            goto end;
        n0 += d0;
        n2 += d2;
    }
    if (!TEST_size_t_gt(n0, 0) || !TEST_size_t_gt(n2, 0))
        goto end;

    /*
     * The ServerHello is sent in the clear and can itself span several
     * datagrams (a post-quantum key share is over a kilobyte); everything
     * after it is encrypted, in the handshake epoch. The client only moves to
     * the handshake epoch once it has the whole ServerHello and an epoch 2
     * record, so deliver every plaintext datagram, the first encrypted one,
     * and the last one (which carries the Finished). Lose the encrypted ones
     * in between.
     */
    for (first_enc = 0; first_enc < ndg && dg[first_enc][0] == 0x16; first_enc++)
        continue;
    if (!TEST_int_gt(first_enc, 0)
        || !TEST_int_le(first_enc + 2, ndg - 1))
        goto end;
    for (i = 0; i < ndg; i++) {
        if (i > first_enc && i < ndg - 1)
            continue;
        if (!TEST_int_eq(mempacket_test_inject(bio, (const char *)dg[i],
                             dglen[i], -1, INJECT_PACKET_IGNORE_REC_SEQ),
                dglen[i]))
            goto end;
    }

    /* The client has the handshake keys now but cannot finish. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * ACK the ServerHello and the Finished, and nothing else: every epoch 0
     * record, which is all of the ServerHello, and the last epoch 2 record,
     * which is the Finished. The numbers come from the datagrams, not from
     * the server; the server retiring exactly those two messages below shows
     * that it recorded the same ones.
     */
    if (!TEST_true(send_client_ack(cc, n0, n2 - 1, n2)))
        goto end;

    /* Keep the retransmit timer out of the way while the ACK is processed. */
    sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));

    /* The ACK is not fatal: the server keeps waiting for the client's flight. */
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_EARLY_DATA))
        goto end;

    /* Only the two acknowledged messages are retired. */
    count_flight_acks(sc, &nmsgs, &nacked, &unacked_recs);
    if (!TEST_size_t_eq(nacked, 2) || !TEST_size_t_gt(unacked_recs, 0))
        goto end;

    /*
     * The retransmit timer fires: the unacknowledged messages go out again,
     * the acknowledged ones do not.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server)))
        goto end;
    count_flight_acks(sc, &nmsgs, &nacked, &unacked_recs_after);
    if (!TEST_size_t_eq(nacked, 2)
        || !TEST_size_t_gt(unacked_recs_after, unacked_recs)
        || !TEST_size_t_gt(BIO_ctrl_pending(bio), 0))
        goto end;

    /* The client now has the whole flight and the handshake completes. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_accept(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK))
        goto end;

    /* Application data flows both ways. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/* Stand in for a certificate that takes a while to produce. */
static int cert_cb_wait_once(SSL *ssl, void *arg)
{
    int *calls = arg;

    return (*calls)++ == 0 ? -1 : 1;
}

/*
 * rfc9147 section 7.1: a client may ACK a complete flight when it cannot
 * respond to it immediately, for example because producing its client
 * certificate takes a while. That ACK arrives while the server is waiting for
 * the client's Certificate, and it must not be taken to finish the handshake.
 *
 * The client is held at its certificate callback after reading the whole
 * flight, ACKs every record, and only then goes on to send its Certificate
 * and Finished.
 */
static int test_dtls13_server_flight_full_ack(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    BIO *bio;
    unsigned char dg[16][1500], buf[2048];
    int dglen[16];
    size_t nmsgs, nacked, unacked_recs;
    size_t n0 = 0, n2 = 0, d0, d2;
    int calls = 0, ndg = 0, i, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    /* The server asks for a certificate; the client has none to send. */
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_cb(cctx, cert_cb_wait_once, &calls);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    bio = SSL_get_rbio(client);

    SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
    if (!TEST_long_gt(SSL_set_mtu(server, 400), 0))
        goto end;

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_EARLY_DATA))
        goto end;

    /* Capture the flight and deliver all of it. */
    while ((ret = BIO_read(bio, dg[ndg], sizeof(dg[0]))) > 0) {
        dglen[ndg++] = ret;
        if (!TEST_int_lt(ndg, (int)OSSL_NELEM(dg)))
            goto end;
    }
    if (!TEST_int_gt(ndg, 0))
        goto end;
    for (i = 0; i < ndg; i++) {
        if (!TEST_true(count_dgram_records(dg[i], dglen[i], &d0, &d2))
            || !TEST_int_eq(mempacket_test_inject(bio, (const char *)dg[i],
                                dglen[i], -1, INJECT_PACKET_IGNORE_REC_SEQ),
                dglen[i]))
            goto end;
        n0 += d0;
        n2 += d2;
    }

    /* The client has read the whole flight and is waiting for its certificate. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_X509_LOOKUP)
        || !TEST_int_eq(calls, 1))
        goto end;

    /* ACK every record of the flight, in epochs 0 and 2, before replying. */
    if (!TEST_true(send_client_ack(cc, n0, 0, n2)))
        goto end;

    /* Keep the retransmit timer out of the way while the ACK is processed. */
    sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));

    /*
     * Everything has been acknowledged, but that is not the client's flight:
     * the server must carry on waiting for the Certificate and the Finished
     * and not move on to complete the handshake.
     */
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_EARLY_DATA))
        goto end;
    count_flight_acks(sc, &nmsgs, &nacked, &unacked_recs);
    if (!TEST_size_t_eq(nmsgs, 0)
        || !TEST_size_t_eq(unacked_recs, 0)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout))
        || !TEST_false(SSL_is_init_finished(server)))
        goto end;

    /* The client's certificate is ready: it replies and the handshake completes. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(calls, 2)
        || !TEST_int_eq(SSL_accept(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK))
        goto end;

    /* Application data flows both ways. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
/*
 * Withhold the server flight and inject an epoch-0 ACK using record numbers
 * derived from wire record counts. Check that it cannot acknowledge encrypted
 * records or stop the retransmission timer, while valid epoch-0 entries are
 * still processed.
 *
 * idx 0: empty ACK; nothing is acknowledged.
 * idx 1: ACK only ServerHello; the encrypted flight remains outstanding.
 * idx 2: also claim the epoch-2 records; those claims must not retire them.
 * The legal epoch-2 full-flight control is test_dtls13_server_flight_full_ack.
 */
static int test_dtls13_plaintext_ack_epoch(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char dg[2048], ack[2048] = { 0 };
    size_t n0 = 0, n2 = 0, d0, d2, nmsgs, nacked, nrecs;
    size_t before_msgs, before_recs, acklen, j;
    size_t remaining2 = 0;
    piterator iter;
    pitem *item;
    WPACKET pkt;
    OSSL_TIME timeout;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client,
            NULL, NULL)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
    if (!TEST_long_gt(SSL_set_mtu(server, 400), 0))
        goto end;

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_EARLY_DATA)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_READ), 0))
        goto end;

    /* Discard the flight, counting records independently of server state. */
    while ((ret = BIO_read(SSL_get_rbio(client), dg, sizeof(dg))) > 0) {
        if (!TEST_true(count_dgram_records(dg, ret, &d0, &d2)))
            goto end;
        n0 += d0;
        n2 += d2;
    }

    count_flight_acks(sc, &before_msgs, &nacked, &before_recs);
    if (!TEST_size_t_gt(n0, 0) || !TEST_size_t_gt(n2, 0)
        || !TEST_size_t_eq(nacked, 0)
        || !TEST_size_t_ge(before_recs, n0)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    if (!TEST_true(WPACKET_init_static_len(&pkt, ack + DTLS1_RT_HEADER_LENGTH,
            sizeof(ack) - DTLS1_RT_HEADER_LENGTH, 2)))
        goto end;

    for (j = 0; idx != 0 && j < n0; j++)
        if (!TEST_true(WPACKET_put_bytes_u64(&pkt, 0))
            || !TEST_true(WPACKET_put_bytes_u64(&pkt, j)))
            goto packet_err;

    for (j = 0; idx == 2 && j < n2; j++)
        if (!TEST_true(WPACKET_put_bytes_u64(&pkt, 2))
            || !TEST_true(WPACKET_put_bytes_u64(&pkt, j)))
            goto packet_err;

    if (!TEST_true(WPACKET_finish(&pkt))
        || !TEST_true(WPACKET_get_total_written(&pkt, &acklen)))
        goto packet_err;
    WPACKET_cleanup(&pkt);

    ack[0] = SSL3_RT_ACK;
    ack[1] = (unsigned char)(DTLS1_2_VERSION >> 8);
    ack[2] = (unsigned char)DTLS1_2_VERSION;
    /* Use a fresh epoch-0 sequence even if ClientHello was fragmented. */
    ack[9] = 0xff;
    ack[10] = 0xff;
    ack[11] = (unsigned char)(acklen >> 8);
    ack[12] = (unsigned char)acklen;
    acklen += DTLS1_RT_HEADER_LENGTH;
    if (!TEST_int_eq(mempacket_test_inject(SSL_get_rbio(server),
                         (const char *)ack, (int)acklen, -1,
                         INJECT_PACKET_IGNORE_REC_SEQ),
            (int)acklen))
        goto end;

    /* Only ACK processing, not a timer event, may change the sent flight. */
    timeout = sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_EARLY_DATA)
        || !TEST_false(SSL_is_init_finished(server))
        || !TEST_int_eq(ossl_time_compare(sc->d1->next_timeout, timeout), 0))
        goto end;

    count_flight_acks(sc, &nmsgs, &nacked, &nrecs);
    /* No encrypted record may be retired, even by a mixed-epoch ACK. */
    iter = pqueue_iterator(&sc->d1->sent_messages);
    while ((item = pqueue_next(&iter)) != NULL) {
        dtls_sent_msg *msg = item->data;
        DTLS1_RECORD_NUMBER *rec;

        for (rec = ossl_list_record_number_head(&msg->rec_nums);
            rec != NULL; rec = ossl_list_record_number_next(rec)) {
            if (rec->epoch == 2)
                remaining2++;
        }
    }

    if (!TEST_size_t_eq(nmsgs, before_msgs)
        || !TEST_size_t_eq(remaining2, n2))
        goto end;
    /* Valid epoch-0 entries still apply, even in the mixed-epoch ACK. */
    if (!TEST_size_t_eq(nacked, idx == 0 ? 0 : 1)
        || !TEST_size_t_eq(nrecs, idx == 0 ? before_recs : before_recs - n0))
        goto end;

    testresult = 1;
    goto end;
packet_err:
    WPACKET_cleanup(&pkt);
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A server that cannot immediately respond to ClientHello may send an epoch-0
 * ACK (RFC 9147 section 7.1). Reordering can deliver that ACK after ServerHello
 * but before the first protected record. It must not abort the handshake.
 *
 * idx 0/1: empty/ClientHello ACK before the encrypted flight.
 * idx 2/3: the same ACKs after the encrypted flight, closing the epoch-0 window.
 * Adapted from Mounir Idrassi's public-API delayed-server-ACK reproducer.
 */
static int test_dtls13_delayed_server_ack(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    BIO *bio;
    unsigned char dg[32][2048], ack[DTLS1_RT_HEADER_LENGTH + 2 + 16] = { 0 };
    unsigned char buf;
    int dglen[32];
    int ndg = 0, i, j, ret, calls = 0, first_enc = -1, testresult = 0;
    int with_entry = idx % 2, control = idx >= 2;
    int acklen = DTLS1_RT_HEADER_LENGTH + 2 + (with_entry ? 16 : 0);
    size_t off, reclen, enc_off = 0, n0, n2;
    uint64_t seq = 0;
    OSSL_HANDSHAKE_STATE state;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;

    SSL_CTX_set_cert_cb(sctx, cert_cb_wait_once, &calls);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL)))
        goto end;

    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    SSL_set_options(server, SSL_OP_NO_QUERY_MTU);
    if (!TEST_long_gt(SSL_set_mtu(server, 1200), 0))
        goto end;

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Capture ClientHello so the one-entry ACK names an actual wire record. */
    bio = SSL_get_rbio(server);
    while (BIO_ctrl_pending(bio) > 0) {
        if (!TEST_int_lt(ndg, (int)OSSL_NELEM(dg))
            || !TEST_size_t_le(BIO_ctrl_pending(bio), sizeof(dg[0]))
            || !TEST_int_gt(dglen[ndg] = BIO_read(bio, dg[ndg], sizeof(dg[0])), 0)
            || !TEST_true(count_dgram_records(dg[ndg], dglen[ndg], &n0, &n2))
            || !TEST_size_t_eq(n2, 0))
            goto end;

        ndg++;
    }
    if (!TEST_int_gt(ndg, 0)
        || !TEST_int_gt(dglen[0], DTLS1_RT_HEADER_LENGTH)
        || !TEST_uchar_eq(dg[0][0], SSL3_RT_HANDSHAKE)
        || !TEST_uchar_eq(dg[0][DTLS1_RT_HEADER_LENGTH], SSL3_MT_CLIENT_HELLO))
        goto end;

    if (with_entry) {
        /* The epoch is zero; right-align the 48-bit sequence in its u64. */
        for (j = 0; j < 6; j++)
            ack[DTLS1_RT_HEADER_LENGTH + 2 + 8 + 2 + j] = dg[0][5 + j];
    }

    for (i = 0; i < ndg; i++)
        if (!TEST_int_eq(mempacket_test_inject(bio, (const char *)dg[i],
                             dglen[i], -1, INJECT_PACKET_IGNORE_REC_SEQ),
                dglen[i]))
            goto end;

    /* Pause where a peer could generate its ACK, then produce the flight. */
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_X509_LOOKUP)
        || !TEST_int_eq(calls, 1))
        goto end;

    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(calls, 2))
        goto end;

    /* Keep retransmission from supplying records deliberately withheld below. */
    sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));
    cc->d1->next_timeout = sc->d1->next_timeout;

    bio = SSL_get_rbio(client);
    ndg = 0;
    while (BIO_ctrl_pending(bio) > 0) {
        if (!TEST_int_lt(ndg, (int)OSSL_NELEM(dg))
            || !TEST_size_t_le(BIO_ctrl_pending(bio), sizeof(dg[0]))
            || !TEST_int_gt(dglen[ndg] = BIO_read(bio, dg[ndg], sizeof(dg[0])), 0)
            || !TEST_true(count_dgram_records(dg[ndg], dglen[ndg], &n0, &n2)))
            goto end;

        ndg++;
    }

    /*
     * Deliver just the plaintext prefix, splitting a mixed datagram at the
     * first protected record without changing any record bytes. This also
     * handles a ServerHello fragmented across several records or datagrams.
     */
    for (i = 0; i < ndg; i++) {
        for (off = 0; off < (size_t)dglen[i]; off += reclen) {
            const unsigned char *r = dg[i] + off;
            size_t remaining = (size_t)dglen[i] - off;

            if (DTLS13_UNI_HDR_FIX_BITS_IS_SET(r[0])) {
                first_enc = i;
                enc_off = off;
                break;
            }
            if (!TEST_size_t_ge(remaining, DTLS1_RT_HEADER_LENGTH)
                || !TEST_uchar_eq(r[0], SSL3_RT_HANDSHAKE))
                goto end;

            reclen = DTLS1_RT_HEADER_LENGTH + ((size_t)r[11] << 8) + r[12];
            if (!TEST_size_t_le(reclen, remaining))
                goto end;

            seq = 0;
            for (j = 5; j <= 10; j++)
                seq = (seq << 8) | r[j];
        }
        if (off > 0
            && !TEST_int_eq(mempacket_test_inject(bio, (const char *)dg[i],
                                (int)off, -1, INJECT_PACKET_IGNORE_REC_SEQ),
                (int)off))
            goto end;

        if (first_enc >= 0)
            break;
    }
    if (!TEST_int_ge(first_enc, 0))
        goto end;

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_CR_SRVR_HELLO)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_READ), 0))
        goto end;

    /* Use a fresh server record number, not a replay of ServerHello. */
    if (!TEST_uint64_t_lt(seq, (UINT64_C(1) << 48) - 1))
        goto end;

    seq++;
    ack[0] = SSL3_RT_ACK;
    ack[1] = (unsigned char)(DTLS1_2_VERSION >> 8);
    ack[2] = (unsigned char)DTLS1_2_VERSION;
    for (j = 10; j >= 5; j--, seq >>= 8)
        ack[j] = (unsigned char)seq;
    ack[12] = (unsigned char)(acklen - DTLS1_RT_HEADER_LENGTH);
    ack[14] = with_entry ? 16 : 0;

    /* Run both delivery orders with exactly the same ACK and flight bytes. */
    for (j = 0; j < 2; j++) {
        if (j == control) {
            state = SSL_get_state(client);
            if (!TEST_int_eq(mempacket_test_inject(bio, (const char *)ack,
                                 acklen, -1, INJECT_PACKET_IGNORE_REC_SEQ),
                    acklen))
                goto end;

            ret = SSL_connect(client);
            if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
                || !TEST_int_eq(SSL_get_state(client), state)
                || !TEST_size_t_eq(BIO_ctrl_pending(bio), 0))
                goto end;

        } else {
            for (i = first_enc; i < ndg; i++) {
                off = i == first_enc ? enc_off : 0;
                ret = dglen[i] - (int)off;
                if (!TEST_int_eq(mempacket_test_inject(bio,
                                     (const char *)dg[i] + off, ret, -1,
                                     INJECT_PACKET_IGNORE_REC_SEQ),
                        ret))
                    goto end;
            }
            ret = SSL_connect(client);
            if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
                || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_READ), 3))
                goto end;
        }
    }

    if (!TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE))
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/* Bypass fixture chain validation only for this client-authentication test. */
static int reordered_ack_verify_cb(int ok, X509_STORE_CTX *ctx)
{
    return 1;
}

#if !defined(OPENSSL_NO_ZLIB) || !defined(OPENSSL_NO_BROTLI) || !defined(OPENSSL_NO_ZSTD)
#define DTLS13_HAVE_CERT_COMP
#endif

#ifdef DTLS13_HAVE_CERT_COMP
static void comp_cert_seen_cb(const SSL *s, int where, int ret)
{
    int *seen = SSL_get_app_data(s);

    /* TLS_ST_SR_COMP_CERT */
    if (seen != NULL && strcmp(SSL_state_string(s), "TRCCC") == 0)
        *seen = 1;
}
#endif

/*
 * Delay a genuine epoch-2 ACK until part of the client's final flight arrives.
 * idx 0: empty Certificate, TLS_ST_SR_CERT.
 * idx 1: nonempty Certificate and CertificateVerify, TLS_ST_SR_CERT_VRFY.
 * idx 2: nonempty Certificate, TLS_ST_SR_CERT.
 * idx 3: compressed Certificate. The client ACK sent before it must not have
 *        its epoch 2 write keys reinstalled, which would reuse record number
 *        (2, 0) for the Certificate. The ACK is not delayed in this variant.
 */
static int test_dtls13_reordered_ack(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char dg[32][2048], ack[2048], buf;
    int dglen[32];
    int ndg = 0, acklen, ret, calls = 0, i, ack_delivered = 0;
    int testresult = 0, comp_seen = 0;
    size_t n0 = 0, n2 = 0, d0, d2, off, hdrlen, reclen;
    OSSL_HANDSHAKE_STATE target = idx == 1 ? TLS_ST_SR_CERT_VRFY : TLS_ST_SR_CERT;

#ifndef DTLS13_HAVE_CERT_COMP
    if (idx == 3) {
        TEST_info("No certificate compression algorithm configured");
        return 1;
    }
#endif

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;

    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, reordered_ack_verify_cb);
    SSL_CTX_set_cert_cb(cctx, cert_cb_wait_once, &calls);
    /* Exercise ordinary Certificate states unless compression is under test. */
    if (idx != 3)
        SSL_CTX_set_options(cctx, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION);

    if (idx != 0
        && (!TEST_true(SSL_CTX_use_certificate_file(cctx, cert, SSL_FILETYPE_PEM))
            || !TEST_true(SSL_CTX_use_PrivateKey_file(cctx, privkey,
                SSL_FILETYPE_PEM))))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
#ifdef DTLS13_HAVE_CERT_COMP
    if (idx == 3) {
        if (!TEST_true(SSL_set_app_data(server, &comp_seen)))
            goto end;
        SSL_set_info_callback(server, comp_cert_seen_cb);
    }
#endif

    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Count and deliver the whole server flight, using the default groups. */
    while ((ret = BIO_read(SSL_get_rbio(client), dg[ndg], sizeof(dg[0]))) > 0) {
        dglen[ndg++] = ret;
        if (!TEST_int_lt(ndg, (int)OSSL_NELEM(dg)))
            goto end;
    }

    for (i = 0; i < ndg; i++) {
        if (!TEST_true(count_dgram_records(dg[i], dglen[i], &d0, &d2))
            || !TEST_int_eq(mempacket_test_inject(SSL_get_rbio(client),
                                (const char *)dg[i], dglen[i], -1,
                                INJECT_PACKET_IGNORE_REC_SEQ),
                dglen[i]))
            goto end;
        n0 += d0;
        n2 += d2;
    }

    if (!TEST_size_t_gt(n0, 0) || !TEST_size_t_gt(n2, 0))
        goto end;

    /* Pause for the certificate and hold the ACK produced by the record layer. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_X509_LOOKUP)
        || !TEST_int_eq(calls, 1)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), 2)
        || !TEST_true(send_client_ack(cc, n0, 0, n2)))
        goto end;

    acklen = BIO_read(SSL_get_rbio(server), ack, sizeof(ack));
    if (!TEST_int_gt(acklen, 0)
        || !TEST_true(count_dgram_records(ack, acklen, &d0, &d2))
        || !TEST_size_t_eq(d0, 0)
        || !TEST_size_t_eq(d2, 1)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /* Resume the client and capture its entire final flight. */
    ret = SSL_connect(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(calls, 2)
        || !TEST_false(SSL_is_init_finished(client)))
        goto end;

    ndg = 0;
    while ((ret = BIO_read(SSL_get_rbio(server), dg[ndg], sizeof(dg[0]))) > 0) {
        dglen[ndg++] = ret;
        if (!TEST_int_lt(ndg, (int)OSSL_NELEM(dg)))
            goto end;
    }
    if (!TEST_int_gt(ndg, 0))
        goto end;

    if (idx == 3) {
        pitem *item;
        dtls_sent_msg *msg;
        DTLS1_RECORD_NUMBER *rec;

        /*
         * The ACK above took the first epoch 2 record number. The compressed
         * Certificate, the first message of the flight, must follow it rather
         * than restart at (2, 0) by installing the same write keys again.
         */
        if (!TEST_true(comp_seen == 0)
            || !TEST_ptr(item = pqueue_peek(&cc->d1->sent_messages))
            || !TEST_ptr(msg = item->data)
            || !TEST_ptr(rec = ossl_list_record_number_head(&msg->rec_nums))
            || !TEST_uint64_t_eq(rec->epoch, 2)
            || !TEST_uint64_t_gt(rec->seqnum, 0))
            goto end;

        /* Deliver the whole flight; the held ACK is not part of this variant. */
        for (i = 0; i < ndg; i++)
            if (!TEST_int_eq(mempacket_test_inject(SSL_get_rbio(server),
                                 (const char *)dg[i], dglen[i], -1,
                                 INJECT_PACKET_IGNORE_REC_SEQ),
                    dglen[i]))
                goto end;
        ndg = 0;
        ret = SSL_accept(server);
        /* Prove the compressed path ran, then that the flight was accepted. */
        if (!TEST_true(comp_seen)
            || !TEST_int_eq(ret, 1))
            goto end;
        ack_delivered = 1;
    }

    /* Keep retransmission from interfering with record-by-record delivery. */
    sc->d1->next_timeout = ossl_time_add(ossl_time_now(), ossl_seconds2time(3600));
    for (i = 0; i < ndg; i++) {
        for (off = 0; off < (size_t)dglen[i]; off += hdrlen + reclen) {
            const unsigned char *r = dg[i] + off;
            size_t remaining = (size_t)dglen[i] - off;
            int final_record;

            /* The loop guarantees r[0] exists; reject unsupported headers. */
            if (!TEST_int_eq(r[0] & DTLS13_UNI_HDR_FIX_BITS_MASK,
                    DTLS13_UNI_HDR_FIX_BITS)
                || !TEST_int_eq(r[0] & DTLS13_UNI_HDR_CID_BIT, 0)
                || !TEST_int_eq(r[0] & DTLS13_UNI_HDR_EPOCH_BITS_MASK, 2))
                goto end;

            hdrlen = 1 + ((r[0] & DTLS13_UNI_HDR_SEQ_BIT) != 0 ? 2 : 1);
            if (!TEST_size_t_ge(remaining, hdrlen))
                goto end;
            if ((r[0] & DTLS13_UNI_HDR_LEN_BIT) != 0) {
                if (!TEST_size_t_ge(remaining, hdrlen + 2))
                    goto end;
                reclen = ((size_t)r[hdrlen] << 8) | r[hdrlen + 1];
                hdrlen += 2;
            } else {
                reclen = remaining - hdrlen;
            }

            if (!TEST_size_t_le(reclen, remaining - hdrlen)
                || !TEST_false(SSL_is_init_finished(server)))
                goto end;

            final_record = i == ndg - 1 && hdrlen + reclen == remaining;
            if (!TEST_int_eq(mempacket_test_inject(SSL_get_rbio(server),
                                 (const char *)r, (int)(hdrlen + reclen), -1,
                                 INJECT_PACKET_IGNORE_REC_SEQ),
                    (int)(hdrlen + reclen)))
                goto end;

            ret = SSL_accept(server);
            if (final_record) {
                if (!TEST_true(ack_delivered) || !TEST_int_eq(ret, 1))
                    goto end;
            } else if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
                || !TEST_false(SSL_is_init_finished(server))) {
                goto end;
            }

            if (!ack_delivered && SSL_get_state(server) == target) {
                if (!TEST_int_eq(SSL_get0_peer_certificate(server) != NULL, idx != 0)
                    || !TEST_size_t_gt(pqueue_size(&sc->d1->sent_messages), 0)
                    || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout))
                    || !TEST_int_eq(mempacket_test_inject(SSL_get_rbio(server),
                                        (const char *)ack, acklen, -1,
                                        INJECT_PACKET_IGNORE_REC_SEQ),
                        acklen))
                    goto end;

                ret = SSL_accept(server);
                if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
                    || !TEST_int_eq(SSL_get_state(server), target)
                    || !TEST_false(SSL_is_init_finished(server))
                    || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
                    || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
                    goto end;

                ack_delivered = 1;
            }
        }
    }

    if (!TEST_true(ack_delivered)
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0)
        || !TEST_false(SSL_is_init_finished(client)))
        goto end;

    /* Consume the final ACK and complete the client's handshake. */
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0)
        || !TEST_true(ossl_time_is_zero(cc->d1->next_timeout)))
        goto end;

    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * RFC9147 Section 5.8.4: the different categories of post-handshake message have
 * independent reliability state machines. A message of one category therefore
 * acknowledges nothing of another, and processing it must neither discard our
 * own outstanding flight nor cancel that flight's retransmit timer.
 *
 * idx 0: the server's NewSessionTickets must survive an inbound KeyUpdate.
 * idx 1: the client's KeyUpdate must survive an inbound NewSessionTicket.
 */
static int test_dtls13_keyupdate_preserves_flight(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    dtls_sent_msg *msg;
    piterator iter;
    pitem *item;
    unsigned char buf[2048];
    OSSL_TIME timeout;
    int ret, dropped, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;

    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    /* The client processed both tickets, but their ACKs are still unread. */
    if (!TEST_int_eq(ticket_count, 2)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    if (idx == 0) {
        /* Lose the ticket ACKs, leaving both tickets outstanding. */
        dropped = 0;
        while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
            dropped++;
        if (!TEST_int_gt(dropped, 0)
            || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2))
            goto end;

        /* Pin the timer so the comparisons cannot race against real time. */
        timeout = sc->d1->next_timeout = ossl_time_add(ossl_time_now(),
            ossl_seconds2time(3600));

        /* An unrelated KeyUpdate, which acknowledges none of the tickets. */
        if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
            goto end;
        ret = SSL_do_handshake(client);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
            goto end;

        ret = SSL_read(server, buf, 1);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(SSL_get_state(server), TLS_ST_OK)
            /* Both tickets and their retransmit timer must have survived. */
            || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
            || !TEST_int_eq(ossl_time_compare(sc->d1->next_timeout, timeout), 0)
            || !TEST_true(dtls_any_sent_messages_are_missing_acknowledge(sc)))
            goto end;
        iter = pqueue_iterator(&sc->d1->sent_messages);
        while ((item = pqueue_next(&iter)) != NULL) {
            msg = item->data;

            if (!TEST_uchar_eq(msg->msg_info.msg_type, SSL3_MT_NEWSESSION_TICKET)
                || !TEST_false(ossl_list_record_number_is_empty(&msg->rec_nums)))
                goto end;
        }

        /* The KeyUpdate itself must still have been acknowledged. */
        ret = SSL_read(client, buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK)
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0))
            goto end;

        /* The preserved tickets must still be retransmittable, and be ACKed. */
        sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
            ossl_seconds2time(1));
        if (!TEST_true(SSL_handle_events(server)))
            goto end;
        ret = SSL_read(client, buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            /* A retransmitted ticket must not reach the application twice. */
            || !TEST_int_eq(ticket_count, 2)
            || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
            goto end;

        /* With the replacement ACKs delivered the flight is finally retired. */
        ret = SSL_read(server, buf, 1);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
            || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout))
            || !TEST_true(SSL_handle_events(server)))
            goto end;

        /* Application data must still flow in both directions. */
        if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
            || !TEST_int_eq(SSL_read(client, buf, 1), 1)
            || !TEST_uchar_eq(buf[0], 's')
            || !TEST_int_eq(SSL_write(client, "c", 1), 1)
            || !TEST_int_eq(SSL_read(server, buf, 1), 1)
            || !TEST_uchar_eq(buf[0], 'c'))
            goto end;
    } else {
        /*
         * Let the ticket ACKs through so that the server's flight retires.
         * Only the client is then left holding an outstanding flight.
         */
        ret = SSL_read(server, buf, 1);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
            || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
            goto end;

        /* The client sends a KeyUpdate and waits for its ACK. */
        if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
            goto end;
        ret = SSL_do_handshake(client);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
            goto end;
        ret = SSL_read(server, buf, 1);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
            goto end;

        /* Lose the ACK, leaving the KeyUpdate outstanding on the client. */
        dropped = 0;
        while (BIO_read(SSL_get_rbio(client), buf, sizeof(buf)) > 0)
            dropped++;
        if (!TEST_int_gt(dropped, 0)
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
            goto end;
        timeout = cc->d1->next_timeout = ossl_time_add(ossl_time_now(),
            ossl_seconds2time(3600));

        /*
         * The ticket has to be a fresh one. A retransmission is dropped on
         * handshake_read_seq before tls_process_new_session_ticket() runs, so
         * it would never reach the code under test.
         */
        if (!TEST_true(SSL_new_session_ticket(server))
            || !TEST_int_eq(SSL_do_handshake(server), 1))
            goto end;

        ret = SSL_read(client, buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            /* Proves a genuinely new ticket was processed, not a duplicate. */
            || !TEST_int_eq(ticket_count, 3)
            /* The KeyUpdate and its retransmit timer must have survived. */
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1)
            || !TEST_int_eq(ossl_time_compare(cc->d1->next_timeout, timeout), 0)
            || !TEST_true(dtls_any_sent_messages_are_missing_acknowledge(cc))
            || !TEST_ptr(item = pqueue_peek(&cc->d1->sent_messages)))
            goto end;
        msg = item->data;
        if (!TEST_uchar_eq(msg->msg_info.msg_type, SSL3_MT_KEY_UPDATE))
            goto end;

        /*
         * Preserving the queued KeyUpdate and its timer is not enough on its
         * own. RFC 9147 section 8 requires the KeyUpdate to be acknowledged
         * before its new keys are used for anything else, and section 5.8.4
         * requires it to be acknowledged before another KeyUpdate is sent --
         * both restrictions must survive the unrelated ticket too.
         */
        if (!TEST_int_eq(SSL_get_state(client), TLS_ST_CW_KEY_UPDATE))
            goto end;

        /*
         * The ticket's ACK isn't held back like new content would be, so
         * it already reached the server. That's harmless: the server's
         * own flight was already retired above, so the ACK matches
         * nothing there.
         */
        if (!TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
            goto end;

        /*
         * The server's own read epoch already advanced when it processed
         * the client's KeyUpdate above, so this ACK -- sent at the client's
         * still-unbumped write epoch -- now only authenticates via the
         * server's retained previous read epoch.
         */
        ret = SSL_read(server, buf, 1);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0))
            goto end;

        /* A second KeyUpdate must be refused while the first is unacked. */
        if (!TEST_false(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
            goto end;

        /*
         * Application data must not leak out under the new epoch's keys
         * either: an attempt to write should not succeed while the
         * KeyUpdate is unacknowledged, and nothing new should reach the
         * wire.
         */
        ret = SSL_write(client, "x", 1);
        if (!TEST_int_le(ret, 0)
            || !TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * read_state_machine() reaches dtls1_stop_timer() from its post-process path
 * too, not just from MSG_PROCESS_FINISHED_READING: a post-handshake
 * CertificateRequest completes via tls_prepare_client_certificate(), which
 * returns WORK_FINISHED_STOP while hand_state is TLS_ST_CR_CERT_REQ. A client
 * holding an unacknowledged KeyUpdate must not lose it when that request
 * arrives.
 */
static int test_dtls13_cert_req_preserves_flight(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    dtls_sent_msg *msg;
    piterator iter;
    pitem *item;
    unsigned char buf[2048];
    int ret, dropped, found, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        /* No tickets, so the only outstanding flight is the one we create. */
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    if (!TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0))
        goto end;

    /*
     * The client sends a KeyUpdate and waits for its ACK. Lose the
     * KeyUpdate itself, not just its ACK, so the server's own read epoch
     * never advances
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
        goto end;
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
        goto end;

    /* Now request post-handshake authentication. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * The client does not answer with its empty Certificate and Finished
     * yet: RFC 9147 section 8 means the still-unacknowledged KeyUpdate's new
     * keys must not be used for anything else, so that response is held
     * back rather than built and sent unacknowledged. Only the KeyUpdate is
     * still outstanding.
     */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1)
        || !TEST_false(ossl_time_is_zero(cc->d1->next_timeout)))
        goto end;
    found = 0;
    iter = pqueue_iterator(&cc->d1->sent_messages);
    while ((item = pqueue_next(&iter)) != NULL) {
        msg = item->data;

        if (msg->msg_info.msg_type == SSL3_MT_KEY_UPDATE
            && !ossl_list_record_number_is_empty(&msg->rec_nums))
            found++;
    }
    if (!TEST_int_eq(found, 1))
        goto end;

    /*
     * Not discarding the KeyUpdate is not enough on its own: RFC 9147
     * section 8 requires it to be acknowledged before its new keys are
     * used for anything else -- the PHA response is no exception, which is
     * exactly why it was held back rather than sent -- and section 5.8.4
     * requires it to be acknowledged before another KeyUpdate is sent.
     */
    if (!TEST_int_eq(SSL_get_state(client), TLS_ST_CW_KEY_UPDATE))
        goto end;

    /* Nothing has been transmitted for the deferred PHA response either. */
    if (!TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    if (!TEST_false(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;

    /*
     * Application data must not leak out under the new epoch's keys
     * either: an attempt to write should not succeed while the KeyUpdate
     * is unacknowledged, and nothing new should reach the wire.
     */
    ret = SSL_write(client, "x", 1);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /*
     * Recover the lost KeyUpdate by retransmission. The server never saw
     * the original, so its read epoch is still where it started and this
     * authenticates normally, producing a genuine, fresh ACK.
     */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client)))
        goto end;
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Once that ACK is processed, the KeyUpdate is fully acknowledged, and
     * the held-back PHA response resumes: it is finally built and sent.
     */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 2)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_CW_FINISHED)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /* Confirm it is a genuine, processable PHA response, not just bytes. */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A post-handshake authentication response (Certificate + Finished) and a
 * KeyUpdate sent at the same epoch, before either is acknowledged, are
 * written under the identical set of keys. An unrelated NewSessionTicket
 * exchange must not discard a still-unacknowledged flight, so both of these
 * can end up queued together, unacknowledged, at the same time.
 *
 * idx 0: both are eventually acknowledged in a single exchange -- cleaning
 * them up together must not release whatever they share more than once.
 * idx 1: only the PHA response is acknowledged while the KeyUpdate remains
 * outstanding, and a second, unrelated ticket triggers cleanup of the now-
 * acknowledged response while the KeyUpdate stays queued -- the KeyUpdate
 * must still retransmit correctly afterward.
 */
static int test_dtls13_pha_keyupdate_shared_wrl(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *cc;
    dtls_sent_msg *msg;
    piterator iter;
    pitem *item;
    const void *wrl_finished = NULL, *wrl_keyupdate = NULL;
    unsigned char buf[2048];
    int ret, dropped, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    cc = SSL_CONNECTION_FROM_SSL(client);

    /* Trigger PHA: server requests, client responds with Certificate+Finished. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 2))
        goto end;

    /* Server processes the response and ACKs it; drop that ACK. */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;
    dropped = 0;
    while (BIO_read(SSL_get_rbio(client), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /*
     * A fresh ticket, processed while the PHA response is still unacked,
     * must not discard it.
     */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_OK)
        || !TEST_int_eq(ticket_count, 1)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 2))
        goto end;

    /*
     * Retransmit the still-unacked PHA response now, while the server has
     * not yet seen any KeyUpdate and so can still authenticate it at its
     * current epoch. This replacement ACK is not itself the point under
     * test -- it just needs to still be unread when the epoch moves on.
     */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client)))
        goto end;
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /*
     * Now the application requests a KeyUpdate. It is sent under the
     * current epoch's keys; those write keys are not superseded until this
     * KeyUpdate is itself acknowledged, so the epoch does not change yet.
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 3))
        goto end;

    /*
     * Confirm the premise: Finished and KeyUpdate share the same saved
     * write record layer. The KeyUpdate's own new write keys are not
     * installed until it is acknowledged, so at this point both messages
     * are still sitting under that one, current write layer.
     */
    iter = pqueue_iterator(&cc->d1->sent_messages);
    while ((item = pqueue_next(&iter)) != NULL) {
        msg = item->data;
        if (msg->msg_info.msg_type == SSL3_MT_FINISHED)
            wrl_finished = msg->saved_retransmit_state.wrl;
        else if (msg->msg_info.msg_type == SSL3_MT_KEY_UPDATE)
            wrl_keyupdate = msg->saved_retransmit_state.wrl;
    }
    if (!TEST_ptr(wrl_finished) || !TEST_ptr_eq(wrl_finished, wrl_keyupdate))
        goto end;

    /*
     * Read the replacement ACK for Certificate+Finished, pending since
     * before the KeyUpdate was sent. KeyUpdate is still outstanding, so
     * this alone must not clear anything out yet.
     */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 3))
        goto end;

    if (idx == 0) {
        /*
         * Let the server also process and ACK the KeyUpdate. Once the
         * client reads that ACK, every sent message is fully acknowledged
         * at the same time, so Certificate, Finished and KeyUpdate are all
         * cleaned up together in one pass.
         */
        ret = SSL_read(server, buf, 1);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
            goto end;
        ret = SSL_read(client, buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0))
            goto end;

        /* If that didn't already crash, keep using the connection. */
        if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
            || !TEST_int_eq(SSL_read(client, buf, 1), 1)
            || !TEST_uchar_eq(buf[0], 's')
            || !TEST_int_eq(SSL_write(client, "c", 1), 1)
            || !TEST_int_eq(SSL_read(server, buf, 1), 1)
            || !TEST_uchar_eq(buf[0], 'c'))
            goto end;
    } else {
        /*
         * Do not let the server see the KeyUpdate yet. A second, distinct
         * ticket, processed while the KeyUpdate is still outstanding,
         * causes Certificate and Finished -- now fully acked -- to be
         * cleaned up while the KeyUpdate stays queued. The client must
         * still correctly report that it is waiting on the KeyUpdate's own
         * ACK, rather than treating the connection as idle just because the
         * ticket's ACK was sent.
         */
        if (!TEST_true(SSL_new_session_ticket(server))
            || !TEST_int_eq(SSL_do_handshake(server), 1))
            goto end;
        ret = SSL_read(client, buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(SSL_get_state(client), TLS_ST_CW_KEY_UPDATE)
            || !TEST_int_eq(ticket_count, 2)
            || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1))
            goto end;

        /*
         * Force a retransmit of the KeyUpdate, resending it under the
         * original epoch's keys, then confirm the connection still works
         * correctly by continuing to use it afterward.
         */
        cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
        if (!TEST_true(SSL_handle_events(client)))
            goto end;
        ret = SSL_read(server, buf, 1);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * If the server sends a CertificateRequest followed by a ticket that gets
 * lost, the client's next flight -- Certificate and Finished -- implicitly
 * acks only the request. Processing that flight must retire the request,
 * but must not also discard the unrelated, still unacknowledged ticket or
 * stop its retransmission.
 */
static int test_dtls13_cert_req_finished_preserves_ticket(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    dtls_sent_msg *msg;
    piterator iter;
    pitem *item;
    unsigned char buf[2048];
    int ret, dropped, found, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    /* Request PHA first; the client answers it before the ticket exists. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /* The client answers the CertificateRequest with Certificate+Finished. */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Now send a ticket -- sequenced after the CertificateRequest -- and
     * lose it before the client ever sees it.
     */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2))
        goto end;
    dropped = 0;
    while (BIO_read(SSL_get_rbio(client), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /*
     * The server processes the client's response. This must retire the
     * CertificateRequest, but must not touch the still-unacknowledged,
     * unrelated ticket.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;
    found = 0;
    iter = pqueue_iterator(&sc->d1->sent_messages);
    while ((item = pqueue_next(&iter)) != NULL) {
        msg = item->data;

        if (msg->msg_info.msg_type == SSL3_MT_NEWSESSION_TICKET)
            found++;
    }
    if (!TEST_int_eq(found, 1))
        goto end;

    /*
     * Confirm the surviving entry is a genuinely live retransmit, not just
     * an uncollected leftover: force it and let the client process it.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server)))
        goto end;
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(ticket_count, 1))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * rfc9147 section 7.1 lets the client ACK a CertificateRequest explicitly
 * if it cannot produce its response right away, rather than only ever
 * completing it implicitly by eventually answering with Certificate and
 * Finished. If that explicit ACK happens before Finished arrives,
 * dtls1_retire_sent_certificate_request_messages() finds nothing left to
 * retire when Finished is later processed -- that must not stop a
 * different, still-unacknowledged ticket from being preserved.
 */
static int test_dtls13_cert_req_explicit_ack_preserves_ticket(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    dtls_sent_msg *msg;
    DTLS1_RECORD_NUMBER *recnum;
    piterator iter;
    pitem *item;
    unsigned char buf[2048], ack[18];
    WPACKET pkt;
    uint64_t epoch, seqnum;
    size_t acklen, written;
    int ret, dropped, found, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    /* Request PHA; this sends just the CertificateRequest. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * The client ACKs the CertificateRequest explicitly instead of
     * answering it yet, modelling the rfc9147 7.1 case. Construct that
     * ACK directly against the CertificateRequest's own record number,
     * the same way test_dtls13_ack_coverage() constructs synthetic ACKs.
     */
    iter = pqueue_iterator(&sc->d1->sent_messages);
    if (!TEST_ptr(item = pqueue_next(&iter)))
        goto end;
    msg = item->data;
    if (!TEST_ptr(recnum = ossl_list_record_number_head(&msg->rec_nums)))
        goto end;
    epoch = recnum->epoch;
    seqnum = recnum->seqnum;
    if (!TEST_true(WPACKET_init_static_len(&pkt, ack, sizeof(ack), 2))
        || !TEST_true(WPACKET_put_bytes_u64(&pkt, epoch))
        || !TEST_true(WPACKET_put_bytes_u64(&pkt, seqnum))
        || !TEST_true(WPACKET_finish(&pkt))
        || !TEST_true(WPACKET_get_total_written(&pkt, &acklen))) {
        WPACKET_cleanup(&pkt);
        goto end;
    }
    WPACKET_cleanup(&pkt);
    if (!TEST_int_eq(dtls1_write_bytes(cc, SSL3_RT_ACK, ack, acklen, &written), 1)
        || !TEST_size_t_eq(written, acklen)
        || !TEST_int_gt(BIO_flush(cc->wbio), 0))
        goto end;

    /*
     * The server processes that explicit ACK. The CertificateRequest is
     * now gone via ordinary ACK processing, not via the Finished-triggered
     * retire exercised below.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0))
        goto end;

    /*
     * The client, which never saw the explicit ACK above (it was
     * constructed directly against the server's view of what it sent),
     * still answers the CertificateRequest itself with Certificate and
     * Finished. This must happen before the ticket below is sent and
     * dropped: the CertificateRequest datagram is otherwise still
     * sitting unread in the client's rbio, and draining the rbio for the
     * ticket would discard it too, along with this response.
     */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Now send a ticket -- sequenced after the CertificateRequest -- and
     * lose it before the client ever sees it. The client's response above
     * is already sitting unprocessed in the server's rbio at this point.
     */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;
    dropped = 0;
    while (BIO_read(SSL_get_rbio(client), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /*
     * The server processes the client's response, reaching
     * TLS_ST_SR_FINISHED.
     * dtls1_retire_sent_certificate_request_messages() finds nothing to
     * retire here -- the CertificateRequest is already gone, from the
     * explicit ACK above -- which must not stop the still-unacknowledged,
     * unrelated ticket from being preserved.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;
    found = 0;
    iter = pqueue_iterator(&sc->d1->sent_messages);
    while ((item = pqueue_next(&iter)) != NULL) {
        msg = item->data;

        if (msg->msg_info.msg_type == SSL3_MT_NEWSESSION_TICKET)
            found++;
    }
    if (!TEST_int_eq(found, 1))
        goto end;

    /*
     * Confirm the surviving entry is a genuinely live retransmit, not just
     * an uncollected leftover: force it and let the client process it.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server)))
        goto end;
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(ticket_count, 1))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The same protections apply symmetrically when the server is the one with
 * an outstanding KeyUpdate: its new write keys are not installed until its
 * own KeyUpdate is acknowledged (see the deferred-install logic in
 * dtls_process_ack() and the TLS_ST_SW_KEY_UPDATE/TLS_ST_CW_KEY_UPDATE
 * post-work cases), so it must still refuse to start a second KeyUpdate of
 * its own in that window.
 *
 * It must NOT, however, hold back acknowledging whatever the peer sends it
 * meanwhile: since its own new keys are not installed yet, that
 * acknowledgment goes out under its current, still-valid keys, which RFC
 * 9147 section 8 never restricted.
 *
 * Here the server's own KeyUpdate is unacknowledged when the client
 * independently sends its own, unrelated KeyUpdate.
 */
static int test_dtls13_server_keyupdate_preserves_ack(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048];
    uint64_t s_wepoch, c_wepoch;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    s_wepoch = dtls1_get_epoch(sc, SSL3_CC_WRITE);
    c_wepoch = dtls1_get_epoch(cc, SSL3_CC_WRITE);

    /*
     * The server sends a KeyUpdate and waits for its ACK. Its write epoch
     * must not advance yet -- the new keys are held back until the ACK
     * arrives.
     */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), s_wepoch))
        goto end;

    /*
     * The client independently sends its own, unrelated KeyUpdate to the
     * server, without ever reading the server's KeyUpdate. This is not a
     * response to anything the server sent -- it just needs to arrive
     * while the server's own KeyUpdate is outstanding. Same deal: the
     * client's write epoch must not advance until its own KeyUpdate is
     * acknowledged.
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 1)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), c_wepoch))
        goto end;

    /*
     * The server processes the client's KeyUpdate and immediately
     * acknowledges it under its current, still-valid keys rather than
     * holding it back. In the same call, it also receives the client's
     * acknowledgment of the server's own KeyUpdate -- sent by the client
     * back in the previous step, at the client's own still-current epoch,
     * and only decryptable here because the server retains its previous
     * read epoch's keys (which lets an old-epoch ACK that arrives after the
     * read epoch has already moved on still authenticate, rather than being
     * silently dropped). That completes the server's own KeyUpdate too:
     * both sides are now fully resolved, with no deadlock, in just this
     * one call.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), s_wepoch + 1))
        goto end;

    /*
     * The client processes the server's KeyUpdate, acknowledging it
     * immediately for the same reason, and in the same call also
     * processes the server's acknowledgment of the client's own
     * KeyUpdate (sent by the server just above). That completes the
     * client's KeyUpdate too: its new write keys are installed and its
     * retransmit entry is retired.
     */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->sent_messages), 0)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), c_wepoch + 1))
        goto end;

    /* Confirm both newly installed write keys actually work. */
    if (!TEST_int_eq(SSL_write(client, "c", 1), 1))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(ret, 1) || !TEST_mem_eq(buf, 1, "c", 1))
        goto end;
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(ret, 1) || !TEST_mem_eq(buf, 1, "s", 1))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The server's own KeyUpdate can also become outstanding while a
 * post-handshake authentication exchange it started is still in progress.
 * Completing that exchange must not acknowledge the client's response, or
 * issue a new ticket, under the KeyUpdate's new, unconfirmed keys -- both
 * must wait until the KeyUpdate is itself acknowledged.
 *
 * This does not need to separately cover the server proactively issuing a
 * new CertificateRequest or ticket of its own while its KeyUpdate is
 * outstanding: SSL_verify_client_post_handshake() and
 * SSL_new_session_ticket() both already refuse to start a new one while
 * the connection is still mid-handshake-activity for any reason, which an
 * unacknowledged KeyUpdate always is. That path never becomes reachable,
 * so there is nothing to hold back there.
 */
static int test_dtls13_server_keyupdate_preserves_pha(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char buf[2048];
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    /* Request PHA first, and let the client answer it. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Now send the server's own KeyUpdate. Processing it also reads the
     * client's already-waiting response in the same call, so completing
     * PHA and sending the KeyUpdate happen together here. The KeyUpdate
     * itself is expected on the wire to the client -- what must NOT also
     * go out is the completed PHA exchange's own acknowledgment, since
     * the server's KeyUpdate is still unacknowledged at this point. The
     * server's retransmit queue holding exactly the KeyUpdate (not also
     * an ACK) confirms that.
     */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /* The client reads the server's KeyUpdate and acknowledges it. */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Lose that acknowledgment, leaving the KeyUpdate outstanding. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * Recover the KeyUpdate by retransmission. The client already
     * processed the original, so this is recognized and acknowledged as a
     * retransmission rather than reprocessed.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server)))
        goto end;
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Once that acknowledgment is processed, the KeyUpdate is fully
     * acknowledged, and the held-back acknowledgment of the PHA response
     * resumes: it is finally sent.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /* Confirm it is genuine, processable data, not just bytes. */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The server's own KeyUpdate being deferred-resumed after a post-handshake
 * authentication exchange must resume by actually sending the held-back
 * ACK, not by reprocessing TLS_ST_SR_FINISHED from scratch. The latter sees
 * post_handshake_auth already advanced past SSL_PHA_REQUESTED on this
 * second pass, takes the ordinary "no ticket" branch, and overwrites
 * deferred_ack_state -- silently dropping a NewSessionTicket that the first,
 * PHA pass had already decided to issue.
 */
static int test_dtls13_server_keyupdate_preserves_pha_ticket(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char buf[2048];
    size_t sent_tickets, new_quota;
    int i, ret, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    /*
     * Set the sid_ctx before the handshake, so that the session carries it,
     * and so does the copy the server makes when it accepts the PHA response.
     * The server issues no tickets for a session with no sid_ctx once
     * SSL_VERIFY_PEER is set, and setting it on the connection later does not
     * change the session.
     */
    if (!TEST_true(SSL_CTX_set_session_id_context(sctx,
            (const unsigned char *)"pha_ticket_test", 15)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    /*
     * create_ssl_connection() only has the client read (and thus ACK) the
     * initial handshake's NewSessionTicket messages; the server never reads
     * those ACKs. Drain them here so sent_messages starts out empty, rather
     * than carrying two leftover, unacked ticket entries into the scenario
     * below.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0))
        goto end;

    /* The initial handshake already issued its configured ticket quota. */
    sent_tickets = sc->sent_tickets;
    if (!TEST_size_t_gt(sent_tickets, 0)
        || !TEST_int_eq(ticket_count, (int)sent_tickets))
        goto end;

    /*
     * Raise the ticket quota. tls_post_process_client_certificate() is
     * going to reset sc->sent_tickets to 0 once it processes the PHA
     * response's Certificate below ("resend session tickets" on
     * re-authentication), so this is not "one extra ticket" -- it is the
     * quota the server will fully reissue from scratch, since num_tickets
     * > sent_tickets(==0) again once that reset happens.
     */
    new_quota = sent_tickets + 1;
    if (!TEST_true(SSL_set_num_tickets(server, new_quota)))
        goto end;

    /*
     * Request PHA first, and let the client answer it.  SSL_VERIFY_PEER is
     * needed for the server to request a client certificate.  With it set,
     * the server issues tickets only because the session has a sid_ctx.
     */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Send the server's own KeyUpdate. Processing it also reads the
     * client's already-waiting PHA response in the same call, deciding to
     * reissue the ticket quota -- but holding both that and the PHA
     * response's own ACK back behind the still-unacknowledged KeyUpdate.
     */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /* The client reads the server's KeyUpdate and acknowledges it. */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes that ACK. Its own KeyUpdate is now fully
     * acknowledged, so both the held-back PHA-response ACK and the full
     * reissued ticket quota decided above must now actually be sent.
     * TLS_ST_SW_SESSION_TICKET's write_transition case keeps constructing
     * tickets, once resumed, until sent_tickets reaches num_tickets again
     * (SSL_IS_FIRST_HANDSHAKE() stays true throughout this connection) --
     * i.e. sc->sent_tickets ends at new_quota, not at 1.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_OK)
        || !TEST_size_t_eq(sc->sent_tickets, new_quota)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /*
     * The pending bytes above are not just the tickets: the held-back ACK
     * for the client's PHA Finished must itself have actually been
     * constructed and sent, not silently skipped in favour of jumping
     * straight to the tickets. dtls_construct_ack() drains
     * sc->d1->ack_rec_num as it writes each entry, so a still-pending
     * entry here means the resume reached TLS_ST_SW_ACK without ever
     * dispatching to it for construction.
     */
    if (!TEST_true(ossl_list_record_number_is_empty(&sc->d1->ack_rec_num)))
        goto end;

    /*
     * Confirm these are genuine, processable tickets, not just bytes.
     * Mirror create_ssl_connection_ex()'s pattern for the initial
     * handshake's own tickets: one SSL_read() per ticket, not a single call
     * draining all of them.
     */
    for (i = 0; i < (int)new_quota; i++) {
        ret = SSL_read(client, buf, 1);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
            goto end;
    }
    if (!TEST_int_eq(ticket_count, (int)(sent_tickets + new_quota)))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A server's own KeyUpdate can be acknowledged while its write-key install
 * is still withheld behind an earlier, unrelated message that is itself
 * still unacknowledged (dtls1_check_deferred_write_key()'s
 * preceding_unacked check) -- the KeyUpdate's own ACK alone does not mean
 * the new keys are usable yet.
 *
 * This drives the same CertReq-then-KeyUpdate ordering as
 * test_dtls13_keyupdate_install_on_pha_cert_req_retirement() above (the PHA
 * response is held back, not delivered, until after the KeyUpdate is
 * acknowledged), with two additions: the ticket quota is raised so PHA
 * completion takes the ticket-reissuing branch, and the initial handshake's
 * own ticket ACK is dropped first, so that ticket is still the oldest
 * outstanding message by the time the held PHA response is finally
 * delivered -- at which point the KeyUpdate is acknowledged but the ticket
 * is not.
 *
 * The write-key install, and the PHA-response ACK and reissued ticket
 * quota waiting on it, must all stay deferred as long as that ticket is
 * outstanding: sending them under the still-current epoch would be content
 * the client, already expecting the new one, cannot accept. Forcing the
 * ticket's own retransmission and letting the client acknowledge it clears
 * the last predecessor; only then does the install complete, the deferred
 * ACK and tickets go out for real under the new epoch, and application
 * data flows normally in both directions.
 */
static int test_dtls13_server_keyupdate_pha_ticket_waits_for_earlier_ack(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048];
    uint64_t epoch_before;
    size_t new_quota;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    /* See test_dtls13_server_keyupdate_preserves_pha_ticket(). */
    if (!TEST_true(SSL_CTX_set_session_id_context(sctx,
            (const unsigned char *)"pha_ticket_wait_test", 20)))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    if (!TEST_size_t_gt(sc->sent_tickets, 0)
        || !TEST_size_t_gt(pqueue_size(&sc->d1->sent_messages), 0))
        goto end;

    /*
     * Drop the client's ACK for the initial handshake's ticket before the
     * server ever sees it. The ticket stays the oldest outstanding
     * predecessor for the rest of this test.
     */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    new_quota = sc->sent_tickets + 1;
    if (!TEST_true(SSL_set_num_tickets(server, new_quota)))
        goto end;

    /* Request PHA -- nothing else is outstanding except the dropped ticket. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;

    /*
     * The client reads the CertificateRequest and immediately builds and
     * sends its Certificate + Finished response.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Drop that response before the server ever sees it -- its eventual
     * retirement is only ever implicit, via RFC 9147 7.2, once delivered
     * below.
     */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* The server's own KeyUpdate is sent and acknowledged normally. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The KeyUpdate is acknowledged. Both the initial ticket (dropped
     * above) and the CertificateRequest (not yet delivered) are still
     * outstanding -- the write-key install must stay withheld.
     */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /* Force the client to retransmit its still-unacknowledged PHA response. */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /*
     * The server processes the recovered Certificate + Finished. This
     * implicitly retires the CertificateRequest (RFC 9147 7.2), leaving
     * only the still-dropped initial ticket outstanding. The KeyUpdate is
     * already acknowledged at this point, so retiring the CertificateRequest
     * must not be mistaken for "nothing left to wait for": issuing the
     * reissued ticket quota now would send it under the old epoch. The
     * write-key install must stay withheld while the initial ticket is
     * outstanding, and nothing new may be sent to the client yet.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /*
     * The initial ticket's ACK was dropped, not merely delayed, so recovery
     * depends on the server's own retransmit timer for it, not on anything
     * the client does unprompted. Force that retransmission; once the
     * client acknowledges it, nothing is left outstanding, the deferred
     * write-key install can finally complete, and the parked ACK plus
     * reissued ticket quota must be sent for real, under the new epoch.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_OK)
        || !TEST_size_t_eq(sc->sent_tickets, new_quota))
        goto end;

    /* The client receives the ACK and each reissued ticket under the new epoch. */
    for (ret = 0; ret < (int)new_quota; ret++) {
        int r = SSL_read(client, buf, sizeof(buf));

        if (!TEST_int_eq(SSL_get_error(client, r), SSL_ERROR_WANT_READ))
            goto end;
    }
    if (!TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_READ), epoch_before + 1))
        goto end;

    /*
     * Application data flows both ways under the new epoch -- explicitly,
     * not merely inferred from the writes/reads succeeding: a receiver that
     * still accepted the old, retired epoch would let this pass silently.
     */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_READ), epoch_before + 1)
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    /*
     * SSL_KEY_UPDATE_NOT_REQUESTED only updates the server's write/the
     * client's read direction -- the client never sends a reciprocal
     * KeyUpdate, so the server's own read epoch stays at epoch_before for
     * the life of this connection; "c" above was decrypted under that
     * unchanged epoch, not a new one.
     */
    if (!TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_READ), epoch_before))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * ossl_statem_server13_write_transition()'s top-of-function ack_for_retransmit
 * handling and its deferred-KeyUpdate resume handling (see
 * test_dtls13_server_keyupdate_preserves_pha_ticket() above) both use
 * st->deferred_ack_state, for two different purposes: the former saves
 * st->hand_state there to come back to after re-ACKing a stale
 * retransmission without reprocessing it; the latter saves there what
 * should happen once the held-back PHA-response ACK is finally sent (here,
 * issuing the reissued ticket quota).
 *
 * While the server is parked at TLS_ST_SW_KEY_UPDATE waiting for its own
 * KeyUpdate to be acknowledged, with deferred_ack_state holding that
 * ticket continuation, an entirely ordinary DTLS retransmission -- the
 * client's retransmit timer for its own still-unacknowledged PHA response
 * firing, because the server is deliberately holding that ACK back --
 * takes the ack_for_retransmit path and overwrites deferred_ack_state with
 * TLS_ST_SW_KEY_UPDATE (st->hand_state at that moment). The ticket
 * continuation is lost. Once the KeyUpdate is finally acknowledged, the
 * resume sends the held-back ACK correctly, but then reads the clobbered
 * deferred_ack_state back into hand_state, hits the
 * "already sent, don't construct another" guard for TLS_ST_SW_KEY_UPDATE,
 * and parks there permanently: deferred_key_update_state is already
 * TLS_ST_BEFORE by this point, so nothing will ever resume it again. The
 * ticket is never sent and the server's write side never reaches
 * TLS_ST_OK.
 */
static int test_dtls13_server_keyupdate_pha_ticket_survives_retransmit(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048];
    size_t sent_tickets, new_quota;
    int ret, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    /* See test_dtls13_server_keyupdate_preserves_pha_ticket(). */
    if (!TEST_true(SSL_CTX_set_session_id_context(sctx,
            (const unsigned char *)"pha_ticket_test", 15)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    /*
     * create_ssl_connection() only has the client read (and thus ACK) the
     * initial handshake's NewSessionTicket messages; the server never
     * reads those ACKs. Drain them here so sent_messages starts empty.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0))
        goto end;

    /* The initial handshake already issued its configured ticket quota. */
    sent_tickets = sc->sent_tickets;
    if (!TEST_size_t_gt(sent_tickets, 0)
        || !TEST_int_eq(ticket_count, (int)sent_tickets))
        goto end;

    /*
     * Raise the ticket quota. tls_post_process_client_certificate() resets
     * sc->sent_tickets to 0 once it processes the PHA response's
     * Certificate below, so the server reissues this whole quota once
     * Finished is processed and num_tickets > sent_tickets(==0) again.
     */
    new_quota = sent_tickets + 1;
    if (!TEST_true(SSL_set_num_tickets(server, new_quota)))
        goto end;

    /* Request PHA first, and let the client answer it. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * The client answers the CertificateRequest with Certificate and
     * Finished, sitting unprocessed in the server's rbio for now.
     */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Send the server's own KeyUpdate. Processing it also reads the
     * client's already-waiting PHA response in the same call, deciding to
     * reissue the ticket quota -- but holding both that and the PHA
     * response's own ACK back behind the still-unacknowledged KeyUpdate.
     */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * Before the server's own KeyUpdate is acknowledged, the client's
     * retransmit timer for its still-unacknowledged PHA response fires --
     * an entirely ordinary DTLS retransmission, not an adversarial one --
     * and it resends Certificate and Finished.
     */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
        ossl_seconds2time(1));
    if (!TEST_int_gt(DTLSv1_handle_timeout(client), 0))
        goto end;

    /*
     * The server recognizes this as a retransmission of an
     * already-processed message and takes the ack_for_retransmit path to
     * re-ACK it without reprocessing, while still parked at
     * TLS_ST_SW_KEY_UPDATE waiting for its own KeyUpdate's ACK.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The client reads the server's KeyUpdate and acknowledges it. */
    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes that ACK. Its own KeyUpdate is now fully
     * acknowledged, so both the held-back PHA-response ACK and the full
     * reissued ticket quota decided above must now actually be sent --
     * this is exactly what the ack_for_retransmit interleaving above must
     * not be able to prevent.
     */
    ret = SSL_read(server, buf, 1);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_OK)
        || !TEST_size_t_eq(sc->sent_tickets, new_quota)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * dtls_process_ack() must not install a pending KeyUpdate's new write keys
 * merely because the KeyUpdate's own record was acknowledged. RFC 9147
 * section 7 lets a peer ACK a buffered message before it has processed the
 * messages that precede it, so an ACK of the KeyUpdate alone does not
 * establish that the peer has processed everything sent before it and
 * installed the corresponding read keys. Erratum 8047 requires waiting for
 * every preceding message to be acknowledged too.
 *
 * The server sends a ticket, then -- without waiting for it to be
 * acknowledged -- a KeyUpdate, both still at the current write epoch. Only
 * the KeyUpdate datagram is delivered, so the client buffers it ahead of
 * the still-missing ticket and does not install new read keys; the record
 * is merely queued on its ACK list. Forcing the client to flush that
 * queued ACK immediately, before the ticket ever arrives, models a peer
 * acknowledging a buffered record it has not actually processed (OpenSSL's
 * own client would not otherwise flush it until the next in-order
 * message). The server must still withhold its new write keys, because the
 * ticket sent before the KeyUpdate remains unacknowledged.
 *
 * The ticket's retransmit timer is then forced, so the still-unacknowledged
 * ticket (and only the ticket -- the already-acknowledged KeyUpdate is not
 * retransmitted, per rfc9147) goes out again. The client processes it and
 * acknowledges it. The KeyUpdate it had buffered ahead of the ticket is now
 * unblocked -- dtls1_has_buffered_ready_message() is what lets the same
 * read that just handled the ticket loop back and dispatch it too, instead
 * of stranding it until some unrelated new record happens to arrive later.
 * Once the ticket's ACK arrives, everything is finally acknowledged, and
 * the server must install its new write keys; application data must then
 * flow normally both ways, since the client's own read epoch was updated
 * when it processed the KeyUpdate above.
 */
static int test_dtls13_keyupdate_ack_defers_write_keys(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char discard[2048], buf;
    uint64_t epoch_before;
    unsigned short seq_before;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* Send a ticket, then a KeyUpdate the client never gets to see yet. */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /* Drop the ticket datagram; the KeyUpdate datagram is still queued behind it. */
    if (!TEST_int_gt(BIO_read(SSL_get_rbio(client), discard, sizeof(discard)), 0))
        goto end;

    /* The client buffers the out-of-order KeyUpdate rather than processing it. */
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->rcvd_messages), 1)
        || !TEST_ptr(ossl_list_record_number_head(&cc->d1->ack_rec_num)))
        goto end;

    /*
     * Force the client to flush that queued ACK now, as though it were
     * acknowledging the buffered KeyUpdate on receipt rather than once it
     * is actually processed.
     */
    cc->statem.ack_for_retransmit = 1;
    ossl_statem_set_in_init(cc, 1);
    ret = SSL_do_handshake(client);
    if (ret != 1 && !TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The KeyUpdate's own record is now acknowledged, but the ticket sent
     * before it is not. The new write keys must still be withheld.
     */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * The ticket is still outstanding, so its retransmit timer is still
     * armed. Force it: the ticket goes out again, but the already-acked
     * KeyUpdate entry does not -- dtls1_retransmit_sent_messages() skips
     * anything with an empty record-number list.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /*
     * The client processes the retransmitted ticket -- now, finally, in
     * order -- and acknowledges it. The KeyUpdate it had buffered ahead of
     * the ticket is dispatched in this same call too: handshake_read_seq
     * advances by 2 (ticket, then KeyUpdate), and the reassembly buffer
     * drains completely rather than leaving the KeyUpdate stranded.
     */
    seq_before = cc->d1->handshake_read_seq;
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq((int)cc->d1->handshake_read_seq, (int)seq_before + 2)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->rcvd_messages), 0))
        goto end;

    /*
     * The server processes the ticket's ACK: everything is now
     * acknowledged, so the deferred write keys must finally be installed.
     */
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /*
     * Application data now flows both ways: the client's own read epoch
     * was updated when it processed the KeyUpdate above.
     */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The same deferred-write-key guarantee as
 * test_dtls13_keyupdate_ack_defers_write_keys() above, exercised end to end
 * without ever buffering anything out of order: the ticket is delivered and
 * processed normally, but its ACK specifically is what gets lost in
 * transit. The KeyUpdate sent after it is delivered and acknowledged
 * normally too, so the server ends up seeing exactly the preconditions
 * comment 1 is about -- the KeyUpdate's record acknowledged, the earlier
 * ticket's not -- through perfectly ordinary message delivery, nothing
 * buffered out of order at all.
 *
 * Recovering the lost ACK via the ticket's own retransmit timer -- the same
 * mechanism test_dtls13_cert_req_explicit_ack_preserves_ticket() already
 * proves elsewhere in this file, where a retransmission is recognized and
 * freshly acknowledged rather than reprocessed -- then lets both the
 * deferred write-key install and bidirectional application data be
 * verified completely: the client's own read epoch was already updated
 * when it processed the KeyUpdate in order, so unlike the sibling test
 * above there is nothing left needing a further trigger to catch up.
 */
static int test_dtls13_keyupdate_ack_defers_write_keys_ticket_ack_lost(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char discard[2048], buf;
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* The ticket is sent and delivered normally. */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Lose the client's ACK for it; the server still sees it outstanding. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), discard, sizeof(discard)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /* The KeyUpdate is sent, delivered, and acknowledged normally too. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The KeyUpdate is acknowledged, but the ticket sent before it is
     * not -- its ACK never arrived. The new write keys must still be
     * withheld.
     */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * Force the ticket's retransmit timer. The client already processed
     * the original, so this is recognized and acknowledged as a
     * retransmission rather than reprocessed.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes the fresh ACK: everything is now acknowledged,
     * so the deferred write keys must finally be installed.
     */
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /*
     * Application data flows both ways: the client's own read epoch was
     * already updated when it processed the KeyUpdate above, in order, so
     * this needs no further trigger to catch up.
     */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A ticket's ACK is lost, and the server's own KeyUpdate is then sent and
 * acknowledged normally, so it is correctly withheld behind that
 * still-unacknowledged ticket. The client then sends its own, independent
 * KeyUpdate; the server processing that finishes a read flight, which
 * clears the server's own, now fully-acknowledged KeyUpdate entry out of
 * sent_messages, leaving only the still-unacknowledged ticket behind.
 * Recovering the ticket's ACK after that must still install the deferred
 * write key, even though the KeyUpdate's own entry no longer exists in
 * sent_messages to be found.
 */
static int test_dtls13_keyupdate_ack_survives_entry_eviction(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char discard[2048], buf;
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* The ticket is sent and delivered normally. */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Lose the client's ACK for it; the server still sees it outstanding. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), discard, sizeof(discard)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /* The server's KeyUpdate is sent, delivered, and acknowledged normally. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The KeyUpdate is acknowledged, but the ticket sent before it is not.
     * The new write keys must still be withheld -- same as the sibling
     * test up to this point.
     */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * Now the client sends its own KeyUpdate. The server processing it
     * finishes a read flight, which clears the server's own,
     * already-acknowledged KeyUpdate entry out of sent_messages -- the
     * queue drops from two entries to one, leaving only the still-
     * unacknowledged ticket.
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /* The server's own KeyUpdate is still logically pending. */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /* Let the client see the server's ACK of its KeyUpdate. */
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Force the ticket's retransmit timer. The client already processed
     * the original, so this is recognized and acknowledged as a
     * retransmission rather than reprocessed.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    ret = SSL_read(client, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes the fresh ACK: everything is now acknowledged,
     * so the deferred write keys must finally be installed -- even though
     * the KeyUpdate's own sent_messages entry was evicted before this
     * point.
     */
    ret = SSL_read(server, &buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1))
        goto end;

    /* Application data now flows both ways under the new keys. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, &buf, 1), 1)
        || !TEST_uchar_eq(buf, 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The same entry-eviction scenario as
 * test_dtls13_keyupdate_ack_survives_entry_eviction() above, but with a
 * completed post-handshake authentication exchange as the trigger instead
 * of an inbound KeyUpdate from the peer: completing the client's PHA
 * response (Certificate + Finished) also finishes a read flight, the same
 * as processing that inbound KeyUpdate does in the sibling test.
 *
 * PHA must be requested before the server's own KeyUpdate even exists:
 * SSL_verify_client_post_handshake() refuses to start while any KeyUpdate
 * is still outstanding (see test_dtls13_server_keyupdate_preserves_pha()'s
 * doc comment above), so the reverse order used by the sibling test isn't
 * available here. The ticket being unacknowledged does not block it,
 * though, so that ordering constraint is the only one in play.
 *
 * To still isolate the KeyUpdate's send-and-ack cycle from the PHA
 * response -- rather than reading the response bundled into the same call
 * that sends the KeyUpdate, as the existing PHA tests do -- the client's
 * first PHA response is dropped before the server ever reads it. The
 * KeyUpdate is then sent and acknowledged on its own. Only afterward is
 * the client's still-unacknowledged response recovered, by forcing its own
 * retransmit timer: that recovery is what finishes the read flight and
 * evicts the server's already-acknowledged KeyUpdate entry, exactly as in
 * the sibling test, just reached by a different route.
 */
static int test_dtls13_keyupdate_ack_survives_pha_completion_eviction(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048];
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* The ticket is sent and delivered normally. */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Lose the client's ACK for it; the server still sees it outstanding. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * Request PHA -- allowed, since an outstanding ticket alone is not
     * "mid-handshake-activity" the way an outstanding KeyUpdate is.
     */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2))
        goto end;

    /*
     * The client reads the CertificateRequest and immediately builds and
     * sends its Certificate + Finished response.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Drop that response before the server ever sees it. This isolates the
     * server's own KeyUpdate, sent next, from being bundled together with
     * reading the PHA response in the same call, the way the existing PHA
     * tests do it -- the response is only delivered later, by the client's
     * own retransmit timer, once the KeyUpdate has already been fully
     * acknowledged.
     */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* The server's own KeyUpdate is sent and acknowledged normally. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 3)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The KeyUpdate is acknowledged, but the ticket sent before it is not.
     * The new write keys must still be withheld. The PHA response's entry
     * is still sitting in sent_messages too, unacknowledged -- the server
     * never saw the client's first attempt.
     */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * Force the client to retransmit its still-unacknowledged PHA
     * response -- the server never saw the original.
     */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /*
     * The server processes the recovered Certificate + Finished. This
     * finishes a read flight, which clears the server's own, already-
     * acknowledged KeyUpdate entry out of sent_messages -- leaving only the
     * still-unacknowledged ticket behind. PHA itself completes normally:
     * nothing here was waiting on the KeyUpdate's own ACK, only on the
     * ticket's, so the PHA response's ACK is not held back either.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * The server's own KeyUpdate is still logically pending -- even though
     * PHA just completed successfully and its ACK is already on the wire.
     */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * Application data flows both ways right now, under the client's
     * retained, still-current epoch -- demonstrating that this alone is
     * not proof the deferred key change completed.
     */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    /*
     * Force the ticket's retransmit timer. The client already processed
     * the original, so this is recognized and acknowledged as a
     * retransmission rather than reprocessed.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes the fresh ACK: everything is now acknowledged,
     * so the deferred write keys must finally be installed -- even though
     * the KeyUpdate's own sent_messages entry was evicted, by PHA
     * completion, before this point.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1))
        goto end;

    /* Application data still flows both ways, now under the new epoch. */
    if (!TEST_int_eq(SSL_write(server, "S", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'S')
        || !TEST_int_eq(SSL_write(client, "C", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'C'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The same guarantee as
 * test_dtls13_keyupdate_ack_survives_pha_completion_eviction() above --
 * install succeeds once every message the KeyUpdate was withheld behind is
 * resolved -- but reached a different way. Here the CertificateRequest
 * itself is the only preceding message, and RFC 9147 section 7.2 lets it
 * be retired purely implicitly, by the client's Certificate + Finished
 * response, with no ACK record involved at all. No ticket is involved
 * either, so by the time that response is processed, sent_messages goes
 * completely empty in that same call -- nothing else is ever going to
 * arrive afterward to prompt a recheck, so the install has to happen as a
 * direct consequence of processing that response.
 */
static int test_dtls13_keyupdate_install_on_pha_cert_req_retirement(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048];
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* Request PHA -- nothing else is outstanding yet. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    /*
     * The client reads the CertificateRequest and immediately builds and
     * sends its Certificate + Finished response.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Drop that response before the server ever sees it -- it is never
     * explicitly ACKed in this test at all. Its eventual retirement is
     * only ever implicit, via RFC 9147 7.2.
     */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* The server's own KeyUpdate is sent and acknowledged normally. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The KeyUpdate is acknowledged by an ordinary ACK record. The
     * CertificateRequest sent before it is the only thing still
     * outstanding -- and it was never, and will never be, explicitly
     * ACKed.
     */
    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * Force the client to retransmit its still-unacknowledged PHA
     * response -- the server never saw the original.
     */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /*
     * The server processes the recovered Certificate + Finished. This
     * implicitly retires the CertificateRequest (RFC 9147 7.2) -- no ACK
     * record is involved at all. With nothing else outstanding, the
     * sent_messages queue goes completely empty right here. The deferred
     * write key must be installed as a direct consequence of this, since
     * no ACK record will ever arrive to trigger it afterward.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 0))
        goto end;

    if (!TEST_false(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1))
        goto end;

    /* Application data flows both ways under the new epoch. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int pha_install_failure_armed;
static int pha_install_failure_hits;

/* Match by allocation size, not file/line -- portable and OPENSSL_NO_FILENAMES-safe. */
static void *pha_install_failure_malloc(size_t n, const char *file, int line)
{
    if (pha_install_failure_armed && n == sizeof(OSSL_RECORD_LAYER)) {
        pha_install_failure_hits++;
        pha_install_failure_armed = 0;
        return NULL;
    }
    return malloc(n);
}

static void *pha_install_failure_realloc(void *p, size_t n, const char *file,
    int line)
{
    return realloc(p, n);
}

static void pha_install_failure_free(void *p, const char *file, int line)
{
    free(p);
}

/*
 * dtls1_stop_timer_for_read_flight() calls dtls1_check_deferred_write_key()
 * and ignores the result. SSLfatal() records MSG_FLOW_ERROR, but
 * read_state_machine() returns SUB_STATE_FINISHED and state_machine() then
 * assigns MSG_FLOW_WRITING, silently discarding it. This drives the exact
 * same scenario as test_dtls13_keyupdate_install_on_pha_cert_req_retirement()
 * above, but forces the deferred write-key install's first allocation
 * (ssl/record/methods/tls_common.c, the OPENSSL_zalloc in
 * tls_int_new_record_layer()) to fail via CRYPTO_set_mem_functions().
 *
 * That call only succeeds as the very first thing a process does, before any
 * OpenSSL allocation -- but mfail_install() (test/mfail/mfail.c) already took
 * that slot, as the first statement of this binary's main(), before this
 * test or any other ever ran. Once installed, every allocation routes
 * through its replacement malloc_impl instead of CRYPTO_malloc()'s own
 * fallback -- the only place that would otherwise block later customization
 * -- so swapping it again here, this deep into the run, still succeeds.
 */
static int test_dtls13_pha_install_failure(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048];
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;
    CRYPTO_malloc_fn save_malloc;
    CRYPTO_realloc_fn save_realloc;
    CRYPTO_free_fn save_free;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1))
        goto end;

    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Drop the client's PHA response; its retirement will be implicit. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 2)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    if (!TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /* Force the client to retransmit its still-unacknowledged PHA response. */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /*
     * The call under test: processing the recovered Certificate + Finished
     * implicitly retires the CertificateRequest and attempts the deferred
     * write-key install. Force its first allocation to fail, restoring the
     * previous allocator immediately afterward so nothing later in this
     * binary is affected.
     */
    CRYPTO_get_mem_functions(&save_malloc, &save_realloc, &save_free);
    if (!TEST_true(CRYPTO_set_mem_functions(pha_install_failure_malloc,
            pha_install_failure_realloc, pha_install_failure_free)))
        goto end;
    pha_install_failure_armed = 1;
    ret = SSL_read(server, buf, sizeof(buf));
    CRYPTO_set_mem_functions(save_malloc, save_realloc, save_free);

    if (!TEST_int_eq(pha_install_failure_hits, 1)
        || !TEST_uint64_t_ne(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * The explicit ACK path (dtls_process_ack() checking
     * dtls1_check_deferred_write_key()'s return) leaves MSG_FLOW_ERROR on
     * this same allocation failure and rejects the next write. This
     * implicit path must do the same: the traffic secret and epoch have
     * already changed, so recovering silently here would mean using the new
     * epoch's keys for content the peer never agreed to.
     */
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_SSL)
        || !TEST_true(ossl_statem_in_error(sc)))
        goto end;

    ret = SSL_write(server, "x", 1);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_SSL))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#define PHA_ACK_STOPS_TIMER_MAX_RECS 4

/*
 * Split a buffer of concatenated DTLS 1.3 unified-header records -- as
 * produced by this stack's own writer, which always sets both the
 * sequence-number and length bits -- into its individual records' lengths,
 * so each can be delivered to the peer as its own separate datagram.
 */
static int split_unified_header_records(const unsigned char *in, size_t inlen,
    size_t reclen[PHA_ACK_STOPS_TIMER_MAX_RECS])
{
    size_t off = 0;
    int n = 0;

    while (off < inlen) {
        size_t len;

        if (n >= PHA_ACK_STOPS_TIMER_MAX_RECS
            || inlen - off < DTLS13_UNI_HDR_FIXED_LENGTH
            || !DTLS13_UNI_HDR_FIX_BITS_IS_SET(in[off])
            || DTLS13_UNI_HDR_CID_BIT_IS_SET(in[off])
            || !DTLS13_UNI_HDR_LEN_BIT_IS_SET(in[off])
            || !DTLS13_UNI_HDR_SEQ_BIT_IS_SET(in[off]))
            return -1;
        len = DTLS13_UNI_HDR_FIXED_LENGTH
            + (((size_t)in[off + 3] << 8) | in[off + 4]);
        if (inlen - off < len)
            return -1;
        reclen[n++] = len;
        off += len;
    }
    return n;
}

/*
 * A datagram sent before PHA can arrive between Certificate and Finished.
 * This reaches the generic application-data fallback in TLS_ST_SR_CERT,
 * rather than the earlier TLS_ST_OK/ACK-wait buffering path.
 *
 * idx 0: Finished is already queued behind the delayed application data.
 * idx 1: Finished arrives after a read retry with the data still buffered.
 */
static int test_dtls13_pha_interleaved_app_data(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char held[2048], flight[4096], buf[64];
    const unsigned char msg[] = { 'G', 'O', 'O', 'D' };
    size_t flightlen = 0, reclen[PHA_ACK_STOPS_TIMER_MAX_RECS];
    int heldlen, nrec, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    /* Hold a genuine application record, retaining its original sequence. */
    if (!TEST_int_eq(SSL_write(client, msg, sizeof(msg)), sizeof(msg)))
        goto end;
    heldlen = BIO_read(SSL_get_rbio(server), held, sizeof(held));
    if (!TEST_int_gt(heldlen, 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Split the real empty-Certificate/Finished response into two records. */
    while (BIO_ctrl_pending(SSL_get_rbio(server)) > 0) {
        if (!TEST_size_t_lt(flightlen, sizeof(flight)))
            goto end;
        ret = BIO_read(SSL_get_rbio(server), flight + flightlen,
            (int)(sizeof(flight) - flightlen));
        if (!TEST_int_gt(ret, 0))
            goto end;
        flightlen += (size_t)ret;
    }
    nrec = split_unified_header_records(flight, flightlen, reclen);
    if (!TEST_int_eq(nrec, 2)
        || !TEST_int_eq(BIO_write(SSL_get_rbio(server), flight, (int)reclen[0]),
            (int)reclen[0]))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_SR_CERT)
        || !TEST_true(SSL_in_init(server))
        || !TEST_uint64_t_eq(sc->rlayer.rrl->epoch, 3))
        goto end;

    if (!TEST_int_eq(BIO_write(SSL_get_rbio(server), held, heldlen), heldlen))
        goto end;
    if (idx == 1) {
        ret = SSL_read(server, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(SSL_get_state(server), TLS_ST_SR_CERT)
            || !TEST_false(SSL_is_init_finished(server))
            || !TEST_size_t_eq(pqueue_size(sc->rlayer.d->buffered_app_data), 1))
            goto end;
    }

    if (!TEST_int_eq(BIO_write(SSL_get_rbio(server), flight + reclen[0],
                         (int)reclen[1]),
            (int)reclen[1]))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(ret, sizeof(msg))
        || !TEST_mem_eq(buf, sizeof(msg), msg, sizeof(msg))
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_size_t_eq(pqueue_size(sc->rlayer.d->buffered_app_data), 0))
        goto end;

    /* Complete the client's ACK wait and verify subsequent traffic both ways. */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(SSL_write(client, "next", 4), 4)
        || !TEST_int_eq(SSL_read(server, buf, sizeof(buf)), 4)
        || !TEST_mem_eq(buf, 4, "next", 4)
        || !TEST_int_eq(SSL_write(server, "reply", 5), 5)
        || !TEST_int_eq(SSL_read(client, buf, sizeof(buf)), 5)
        || !TEST_mem_eq(buf, 5, "reply", 5))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * dtls_process_ack() must stop the retransmission timer when an ACK
 * completes the outstanding flight even while the read sub-state-machine
 * is still mid-flight on an incomplete post-handshake authentication
 * response: returning MSG_PROCESS_CONTINUE_READING there bypasses the
 * dtls1_stop_timer_for_read_flight() call that ordinary flight completion
 * makes, so a fully-acknowledged flight's timer was otherwise left
 * running, eventually failing the connection with SSL_R_READ_TIMEOUT_EXPIRED
 * even though nothing was left to retransmit.
 *
 * The client's PHA response (an empty Certificate, then Finished) is split
 * into its individual records here and delivered one at a time -- OpenSSL
 * would otherwise coalesce them into one datagram -- so an explicit ACK of
 * the CertificateRequest (rfc9147 section 7.1) can be injected between
 * them, leaving the server mid-read (TLS_ST_SR_CERT) at the moment its own
 * flight becomes fully acknowledged.
 */
static int test_dtls13_pha_ack_stops_timer(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    dtls_sent_msg *msg;
    DTLS1_RECORD_NUMBER *recnum;
    piterator iter;
    pitem *item;
    unsigned char dgram[4096], ack[18], buf[256];
    size_t dgramlen, reclen[PHA_ACK_STOPS_TIMER_MAX_RECS], off;
    WPACKET pkt;
    uint64_t epoch, seqnum;
    size_t acklen, written;
    int ret, nrec, i, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    /* Request PHA; this sends just the CertificateRequest. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1)
        || !TEST_size_t_eq(pqueue_size(&sc->d1->sent_messages), 1)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /* The CertificateRequest's own record number, to forge its ACK below. */
    iter = pqueue_iterator(&sc->d1->sent_messages);
    if (!TEST_ptr(item = pqueue_next(&iter)))
        goto end;
    msg = item->data;
    if (!TEST_ptr(recnum = ossl_list_record_number_head(&msg->rec_nums)))
        goto end;
    epoch = recnum->epoch;
    seqnum = recnum->seqnum;

    ret = SSL_read(client, buf, 1);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Capture the client's PHA response without letting the server see any
     * of it yet, and split it into its individual records.
     */
    dgramlen = 0;
    while (BIO_ctrl_pending(SSL_get_rbio(server)) > 0) {
        ret = BIO_read(SSL_get_rbio(server), dgram + dgramlen,
            (int)(sizeof(dgram) - dgramlen));
        if (!TEST_int_gt(ret, 0))
            goto end;
        dgramlen += (size_t)ret;
    }
    nrec = split_unified_header_records(dgram, dgramlen, reclen);
    if (!TEST_int_ge(nrec, 2))
        goto end;

    /* Deliver only the Certificate. Hold the rest back. */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(server), dgram, (int)reclen[0]),
            (int)reclen[0]))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->statem.hand_state, TLS_ST_SR_CERT)
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /*
     * The explicit ACK, as permitted by rfc9147 section 7.1, arrives after
     * Certificate and before Finished -- while the server is still mid-read
     * of the PHA response.
     */
    if (!TEST_true(WPACKET_init_static_len(&pkt, ack, sizeof(ack), 2))
        || !TEST_true(WPACKET_put_bytes_u64(&pkt, epoch))
        || !TEST_true(WPACKET_put_bytes_u64(&pkt, seqnum))
        || !TEST_true(WPACKET_finish(&pkt))
        || !TEST_true(WPACKET_get_total_written(&pkt, &acklen))) {
        WPACKET_cleanup(&pkt);
        goto end;
    }
    WPACKET_cleanup(&pkt);
    if (!TEST_int_eq(dtls1_write_bytes(cc, SSL3_RT_ACK, ack, acklen, &written), 1)
        || !TEST_size_t_eq(written, acklen)
        || !TEST_int_gt(BIO_flush(cc->wbio), 0))
        goto end;

    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        /*
         * A fully-ACKed entry isn't swept out of sent_messages until
         * something calls dtls1_clear_sent_buffer(), so check
         * acknowledgment directly rather than via pqueue_size().
         */
        || !TEST_false(dtls_any_sent_messages_are_missing_acknowledge(sc))
        || !TEST_int_eq(sc->statem.hand_state, TLS_ST_SR_CERT))
        goto end;

    /*
     * The flight is now fully acknowledged, but the server is still
     * mid-read: the timer must be stopped here regardless, not left
     * running until the rest of the PHA response completes it.
     */
    if (!TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /* The withheld records still complete the authentication exchange. */
    off = reclen[0];
    for (i = 1; i < nrec; i++) {
        if (!TEST_int_eq(BIO_write(SSL_get_rbio(server), dgram + off,
                             (int)reclen[i]),
                (int)reclen[i]))
            goto end;
        off += reclen[i];
    }
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_int_eq(sc->statem.hand_state, TLS_ST_OK)
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * ossl_statem_client_post_work()'s TLS_ST_OK case can complete a finished
 * post-handshake authentication exchange by looping straight back into
 * reading an already-buffered message, instead of calling
 * tls_finish_handshake(). post_handshake_auth must still be restored to
 * SSL_PHA_EXT_SENT either way, so that a second CertificateRequest is
 * recognized rather than rejected as unexpected.
 *
 * Completing round 1 from the client's own side normally happens by
 * processing the server's ACK of its response -- but an ACK never advances
 * handshake_read_seq, so it can never be the trigger for this early-return
 * path (dtls1_has_buffered_ready_message() keys strictly off
 * handshake_read_seq). The trigger instead has to be a genuine handshake
 * message whose processing both advances handshake_read_seq to match an
 * already-buffered one and independently drives hand_state back to
 * TLS_ST_OK -- and round 1's own ACK is deliberately never delivered here
 * at all, so post_handshake_auth is still sitting at SSL_PHA_REQUESTED,
 * unreset, when that happens.
 *
 * Round 2's CertificateRequest is delivered first, on its own: its sequence
 * number is one past a ticket that hasn't been sent to the client yet, so
 * it buffers rather than dispatching. The withheld ticket is delivered
 * next: processing it advances handshake_read_seq to match the buffered
 * CertificateRequest, and acking it drives hand_state through
 * TLS_ST_CW_ACK back to TLS_ST_OK -- the exact moment under test, with
 * post_handshake_auth still unreset from round 1. post_handshake_auth must
 * come out of that same call correctly transitioned for round 2, not
 * stranded at whatever the skipped reset left it at.
 */
static int test_dtls13_pha_second_request_survives_buffered_dispatch(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048], discard[2048], ticket[2048], certreq2[2048];
    size_t ticketlen, certreq2len;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);

    /* Round 1: request PHA, let the client answer, and the server finish it. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;

    /*
     * Discard the server's ACK of that response -- it is never delivered
     * to the client at all in this test. post_handshake_auth is left
     * sitting at SSL_PHA_REQUESTED, exactly as it was when round 1's
     * CertificateRequest first arrived.
     */
    while (BIO_read(SSL_get_rbio(client), discard, sizeof(discard)) > 0)
        continue;
    if (!TEST_int_eq(cc->post_handshake_auth, SSL_PHA_REQUESTED))
        goto end;

    /*
     * The server sends a ticket, captured and withheld -- it is the thing
     * round 2's CertificateRequest will be buffered behind.
     */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ticketlen = 0;
    while (BIO_ctrl_pending(SSL_get_rbio(client)) > 0) {
        ret = BIO_read(SSL_get_rbio(client), ticket + ticketlen,
            (int)(sizeof(ticket) - ticketlen));
        if (!TEST_int_gt(ret, 0))
            goto end;
        ticketlen += (size_t)ret;
    }
    if (!TEST_size_t_gt(ticketlen, 0))
        goto end;

    /*
     * The server, already idle again, immediately requests round 2. Its
     * CertificateRequest is captured too.
     */
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    certreq2len = 0;
    while (BIO_ctrl_pending(SSL_get_rbio(client)) > 0) {
        ret = BIO_read(SSL_get_rbio(client), certreq2 + certreq2len,
            (int)(sizeof(certreq2) - certreq2len));
        if (!TEST_int_gt(ret, 0))
            goto end;
        certreq2len += (size_t)ret;
    }
    if (!TEST_size_t_gt(certreq2len, 0))
        goto end;

    /*
     * Deliver round 2's CertificateRequest on its own, first. Its sequence
     * number is one past the still-withheld ticket's, so it buffers rather
     * than dispatching -- hand_state never moves, and post_handshake_auth
     * is untouched.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(client), certreq2,
                         (int)certreq2len),
            (int)certreq2len))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->rcvd_messages), 1)
        || !TEST_int_eq(cc->post_handshake_auth, SSL_PHA_REQUESTED))
        goto end;

    /*
     * Deliver the withheld ticket. Processing it advances
     * handshake_read_seq to match the buffered CertificateRequest, and
     * acking it drives hand_state back to TLS_ST_OK with that
     * CertificateRequest already sitting there ready -- the exact
     * TLS_ST_OK early-return path under test, reached without
     * tls_finish_handshake() ever running, and with post_handshake_auth
     * still unreset from round 1. It must come out of this call correctly
     * transitioned to SSL_PHA_REQUESTED for round 2, not stranded at
     * whatever the skipped reset left it at.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(client), ticket, (int)ticketlen),
            (int)ticketlen))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_eq(pqueue_size(&cc->d1->rcvd_messages), 0)
        || !TEST_int_eq(cc->post_handshake_auth, SSL_PHA_REQUESTED))
        goto end;

    /* Round 2 completes normally: the server reads the client's response. */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;

    /*
     * Let the client process the server's ACK of that second response too.
     * This doesn't yet bring the client fully idle: round 1's own flight
     * (Certificate + CertificateVerify + Finished) was never acknowledged
     * -- its ACK was deliberately discarded above, to set up the scenario
     * -- so dtls_any_sent_messages_are_missing_acknowledge() still sees it
     * outstanding, and dtls_process_ack() keeps reverting hand_state to
     * pre_ack_hand_state (TLS_ST_CW_FINISHED) instead of reaching
     * TLS_ST_OK.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Force that still-outstanding round 1 flight to retransmit, and let
     * the server acknowledge it for real this time, so the connection can
     * finish settling to idle on both sides.
     */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(client)))
        goto end;

    /* The connection is now genuinely usable. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A client's own deferred write-key install must be respected not just by
 * the install logic itself, but by anything else deciding whether it's
 * safe to send new post-handshake content.
 *
 * A first PHA response is sent and left deliberately unacknowledged. A
 * ticket returns the client to idle anyway -- post-handshake message
 * categories don't acknowledge each other, so this doesn't retire that
 * response. The client then sends its own KeyUpdate, withheld behind the
 * still-unacknowledged first response; only the KeyUpdate's own ACK is
 * delivered, so the KeyUpdate itself ends up acknowledged while the
 * install it's waiting on stays pending.
 *
 * A second CertificateRequest arriving in that window must still be
 * deferred, not answered immediately: answering it would send genuinely
 * new content under the client's current write epoch, which hasn't
 * actually switched over yet. Delivering the withheld first response's
 * own ACK afterward must complete the install and release the deferred
 * second response at the new epoch, which the server must then accept.
 */
static int test_dtls13_pha_defer_waits_for_write_key_install(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048], ack1[2048];
    size_t ack1len;
    uint64_t epoch_before;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(cc, SSL3_CC_WRITE);

    /* Round 1: request PHA, let the client answer. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_CW_FINISHED)
        || !TEST_int_eq(cc->post_handshake_auth, SSL_PHA_REQUESTED))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;

    /*
     * Capture the server's ACK of that response instead of delivering it
     * -- held back until the very end of this test.
     */
    ack1len = 0;
    while (BIO_ctrl_pending(SSL_get_rbio(client)) > 0) {
        ret = BIO_read(SSL_get_rbio(client), ack1 + ack1len,
            (int)(sizeof(ack1) - ack1len));
        if (!TEST_int_gt(ret, 0))
            goto end;
        ack1len += (size_t)ret;
    }
    if (!TEST_size_t_gt(ack1len, 0))
        goto end;

    /*
     * A ticket takes the client back to idle anyway, without acknowledging
     * the still-outstanding first response.
     */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(cc->post_handshake_auth, SSL_PHA_EXT_SENT))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The client's own KeyUpdate is sent and withheld behind the still-
     * outstanding first response.
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(cc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_READ), epoch_before + 1))
        goto end;

    /*
     * Only the KeyUpdate's own ACK is delivered. The KeyUpdate is now
     * acked, but its write-key install is still withheld behind the
     * first response.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(cc->d1->key_update_write_pending)
        || !TEST_false(dtls_has_unacked_key_update(cc))
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * A second CertificateRequest arrives in exactly this window. It must
     * be deferred, not answered now.
     */
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq((int)cc->statem.deferred_key_update_state,
            (int)TLS_ST_CR_CERT_REQ)
        || !TEST_int_eq(SSL_get_state(client), TLS_ST_CW_KEY_UPDATE)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * Delivering the withheld first response's ACK completes the install
     * and releases the deferred second response at the new epoch.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(client), ack1, (int)ack1len),
            (int)ack1len))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(cc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before + 1)
        || !TEST_int_eq((int)cc->statem.deferred_key_update_state,
            (int)TLS_ST_BEFORE))
        goto end;

    /* The server accepts the now-released second response. */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;

    /* Let the client process the server's ACK of that second response too. */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(client)))
        goto end;

    /* The connection is genuinely usable afterward. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A server with its own deferred write-key install still outstanding must
 * not report itself idle just because some unrelated KeyUpdate gets
 * acknowledged along the way.
 *
 * The server's own KeyUpdate is sent and withheld behind an earlier,
 * unacknowledged ticket. The peer then sends its own, independent
 * KeyUpdate, and the server acknowledges it -- a wholly separate exchange
 * from the server's own still-pending install. That must not be mistaken
 * for the connection becoming idle: SSL_is_init_finished() must stay
 * false, and SSL_new_session_ticket()/SSL_verify_client_post_handshake()
 * must both still refuse to start. Admitting either would send it under
 * the still-current write epoch, which the peer -- already on the new
 * read epoch from installing that independent KeyUpdate -- would
 * silently drop.
 */
static int test_dtls13_server_idle_waits_for_write_key_install(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char buf[2048], discard[2048];
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* The ticket is sent and delivered normally. */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Lose the client's ACK for it; the server still sees it outstanding. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), discard, sizeof(discard)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* The server's own KeyUpdate is sent and acknowledged normally. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_false(dtls_has_unacked_key_update(sc))
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * The client independently sends its own KeyUpdate. Acknowledging it
     * is what reaches the idle decision under test.
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server must not report itself idle: its own deferred write-key
     * install is still outstanding, even though the peer's KeyUpdate is
     * now fully acknowledged.
     */
    if (!TEST_false(SSL_is_init_finished(server))
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /* Neither a new ticket nor a new authentication request may start yet. */
    if (!TEST_false(SSL_new_session_ticket(server)))
        goto end;
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_false(SSL_verify_client_post_handshake(server)))
        goto end;

    /*
     * Force the ticket's retransmit timer. The client already processed
     * the original, so this is recognized and acknowledged as a
     * retransmission rather than reprocessed.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes the fresh ACK: the deferred write key must
     * finally be installed, and the connection genuinely becomes idle.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1)
        || !TEST_true(SSL_is_init_finished(server)))
        goto end;

    /* Application data flows both ways under the new epoch. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A client with its own deferred write-key install still outstanding must
 * not report itself idle just because some unrelated post-handshake
 * message gets acknowledged along the way.
 *
 * The client's own KeyUpdate is sent and withheld behind an earlier,
 * unacknowledged PHA response. A new ticket then arrives and the client
 * acknowledges it -- a wholly separate exchange from the client's own
 * still-pending install. That must not be mistaken for the connection
 * becoming idle: SSL_is_init_finished() must stay false until the
 * withheld response is finally acknowledged and the install completes.
 */
static int test_dtls13_client_idle_waits_for_write_key_install(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048], ack1[2048];
    size_t ack1len;
    uint64_t epoch_before;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(cc, SSL3_CC_WRITE);

    /* Request PHA and let the client answer. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(cc->post_handshake_auth, SSL_PHA_REQUESTED))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;

    /*
     * Capture the server's ACK of that response instead of delivering it
     * -- held back until the very end of this test.
     */
    ack1len = 0;
    while (BIO_ctrl_pending(SSL_get_rbio(client)) > 0) {
        ret = BIO_read(SSL_get_rbio(client), ack1 + ack1len,
            (int)(sizeof(ack1) - ack1len));
        if (!TEST_int_gt(ret, 0))
            goto end;
        ack1len += (size_t)ret;
    }
    if (!TEST_size_t_gt(ack1len, 0))
        goto end;

    /*
     * A ticket takes the client back to idle anyway, without acknowledging
     * the still-outstanding response.
     */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(cc->post_handshake_auth, SSL_PHA_EXT_SENT))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The client's own KeyUpdate is sent and withheld behind the still-
     * outstanding PHA response.
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(cc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_READ), epoch_before + 1))
        goto end;

    /*
     * Only the KeyUpdate's own ACK is delivered. The KeyUpdate is now
     * acked, but its write-key install is still withheld behind the PHA
     * response.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(cc->d1->key_update_write_pending)
        || !TEST_false(dtls_has_unacked_key_update(cc))
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * A second ticket arrives in exactly this window. Acknowledging it
     * must not be mistaken for the connection becoming idle: the
     * client's own deferred write-key install is still outstanding.
     */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(SSL_is_init_finished(client))
        || !TEST_true(cc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Delivering the withheld PHA response's ACK completes the install. */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(client), ack1, (int)ack1len),
            (int)ack1len))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(cc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), epoch_before + 1)
        || !TEST_true(SSL_is_init_finished(client)))
        goto end;

    /* The connection is genuinely usable afterward. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The same entry-eviction scenario as
 * test_dtls13_keyupdate_ack_survives_pha_completion_eviction() above, but
 * checking whether a completed PHA round, by itself, is mistaken for
 * permission to start something new -- a ticket or a second PHA round --
 * while the server's own deferred write-key install is still outstanding,
 * rather than whether app data can still be sent on the existing
 * connection, which that test covers.
 */
static int test_dtls13_pha_completion_eviction_blocks_new_actions(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048];
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* The ticket is sent and delivered normally. */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Lose the client's ACK for it; the server still sees it outstanding. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* Request PHA. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Drop the client's response before the server ever sees it. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* The server's own KeyUpdate is sent and acknowledged normally. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Force the client to retransmit its still-unacknowledged PHA response. */
    cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(client))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /*
     * The server processes the recovered Certificate + Finished. PHA
     * completes, evicting the server's own, already-acknowledged KeyUpdate
     * entry -- leaving only the still-unacknowledged ticket behind.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * The server must not admit a new ticket, a new authentication
     * request, or a second KeyUpdate: its own deferred write-key install
     * is still outstanding, even though PHA just completed and the
     * connection is otherwise idle.
     */
    if (!TEST_false(SSL_new_session_ticket(server))
        || !TEST_false(SSL_verify_client_post_handshake(server))
        || !TEST_false(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;

    /* Application data still flows normally in the meantime. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A reciprocal KeyUpdate requested by the peer is still subject to the
 * same pending write-key install as anything else in this window -- even
 * though nothing about requesting one goes through the public API that
 * normally guards against sending a KeyUpdate too early.
 *
 * The server's own KeyUpdate is sent and withheld behind an earlier,
 * unacknowledged ticket. The peer then asks for a reciprocal KeyUpdate
 * instead of sending its own independent one. That request must not be
 * allowed to jump the queue: it must not be treated as making the
 * connection idle, and a later write must not flush it under the
 * still-current write epoch either.
 */
static int test_dtls13_requested_key_update_waits_for_write_key_install(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc;
    unsigned char buf[2048], discard[2048];
    uint64_t epoch_before;
    int ret, dropped, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    epoch_before = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    /* The ticket is sent and delivered normally. */
    if (!TEST_true(SSL_new_session_ticket(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Lose the client's ACK for it; the server still sees it outstanding. */
    dropped = 0;
    while (BIO_read(SSL_get_rbio(server), discard, sizeof(discard)) > 0)
        dropped++;
    if (!TEST_int_gt(dropped, 0))
        goto end;

    /* The server's own KeyUpdate is sent and acknowledged normally. */
    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_READ), epoch_before + 1))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_false(dtls_has_unacked_key_update(sc))
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * The public API already refuses to start a fresh KeyUpdate here,
     * confirming the server is not considered idle by that check.
     */
    if (!TEST_false(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;

    /*
     * The client requests a reciprocal KeyUpdate. Processing it bypasses
     * SSL_key_update() entirely: tls_process_key_update() schedules the
     * response by assigning s->key_update directly.
     */
    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_READ), epoch_before + 1))
        goto end;

    /*
     * The reciprocal KeyUpdate must not jump ahead of the still-pending
     * install: the server must not consider itself idle, and the write
     * epoch must not have moved.
     */
    if (!TEST_false(SSL_is_init_finished(server))
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * A write attempt must not flush the scheduled KeyUpdate under the
     * still-current epoch either.
     */
    ret = SSL_write(server, "s", 1);
    if (!TEST_int_eq(sc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /*
     * Force the ticket's retransmit timer. The client already processed
     * the original, so this is recognized and acknowledged as a
     * retransmission rather than reprocessed.
     */
    sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(), ossl_seconds2time(1));
    if (!TEST_true(SSL_handle_events(server))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes the fresh ACK: the deferred write key must
     * finally be installed. Processing an ACK is bookkeeping, not a
     * trigger to write something new on its own, so the scheduled
     * reciprocal KeyUpdate isn't flushed by this read alone -- and with it
     * still scheduled, the connection correctly isn't considered fully
     * idle yet either.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(sc->d1->key_update_write_pending)
        || !TEST_int_eq(sc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1))
        goto end;

    /*
     * A write now drives the scheduled reciprocal KeyUpdate out, at the
     * new epoch -- not before. Sending it leaves the connection waiting
     * on its own fresh ACK, same as any other KeyUpdate send, so this
     * returns WANT_READ rather than a clean success.
     */
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->key_update, SSL_KEY_UPDATE_NONE)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), epoch_before + 1))
        goto end;

    /* The client receives the server's now-released reciprocal KeyUpdate. */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_READ), epoch_before + 2))
        goto end;

    /* Application data flows both ways under the new epoch. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A received KeyUpdate requesting a reciprocal response leaves hand_state
 * at TLS_ST_OK with in_init still set until that reciprocal KeyUpdate has
 * been sent, and dtls1_read_bytes() can reach an application-data record,
 * sent under the peer's own still-current epoch, before that happens.
 * Receiving a record under those conditions (TLS_ST_OK, in_init set) is
 * exactly what DTLS 1.3 buffers application data behind: genuine data, not
 * an error, that will be delivered once the reciprocal exchange completes.
 * dtls1_read_bytes() must report that as an ordinary retry condition
 * (SSL_ERROR_WANT_READ), not a syscall-level failure, and must still
 * deliver the data afterward rather than losing it.
 *
 * It must also not leave the receiver idle while it waits. Buffering the
 * record has to drive the state machine so the reciprocal KeyUpdate is sent
 * and its retransmit timer armed before WANT_READ is returned; otherwise
 * nothing is in flight and no event would ever end the wait.
 *
 * The client requests the reciprocal KeyUpdate and holds its own
 * application datagram back so it reaches the server right after, in the
 * same read -- both records sit in the server's buffer before SSL_read()
 * ever touches either one. Processing the KeyUpdate schedules the server's
 * own response; the application record is then buffered rather than
 * delivered, and the response is sent before SSL_read() returns. Only once
 * that reciprocal KeyUpdate is acknowledged and its write-key install
 * completes does the buffered data finally surface.
 */
static int test_dtls13_reciprocal_keyupdate_app_data_classification(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char buf[2048], held[2048];
    int ret, held_len, is_infinite, testresult = 0;
    struct timeval tv;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    /*
     * The client writes application data under the current epoch, then
     * requests a reciprocal KeyUpdate. Hold the application datagram back
     * so it can be delivered to the server right after the KeyUpdate --
     * both records sit in the server's buffer before it reads either one.
     */
    if (!TEST_int_eq(SSL_write(client, "ABCD", 4), 4))
        goto end;
    held_len = BIO_read(SSL_get_rbio(server), held, sizeof(held));
    if (!TEST_int_gt(held_len, 0))
        goto end;

    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The server's rbio already has the KeyUpdate; add ABCD back right behind it. */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(server), held, held_len), held_len))
        goto end;

    /*
     * One SSL_read() processes the KeyUpdate -- scheduling the server's own
     * reciprocal response -- then buffers the application record that
     * follows and sends the response before returning.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_false(SSL_is_init_finished(server)))
        goto end;

    /*
     * Returning WANT_READ with the application data buffered must not leave
     * the server idle: its reciprocal KeyUpdate has to be on the wire
     * already, so an application waiting on SSL_poll() or the event timeout
     * is woken by the peer's ACK, with no further SSL_read() needed to
     * start the exchange.
     */
    if (!TEST_int_eq(SSL_get_event_timeout(server, &tv, &is_infinite), 1)
        || !TEST_false(is_infinite)
        || !TEST_int_gt((int)BIO_ctrl_pending(SSL_get_rbio(client)), 0))
        goto end;

    /*
     * The client consumes the server's ACK of its KeyUpdate, then the
     * reciprocal KeyUpdate sent in the same read, and acknowledges it.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server processes that ACK, completing its own write-key install.
     * The application data buffered several reads ago finally surfaces --
     * it was never lost, only deferred.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(ret, 4)
        || !TEST_mem_eq(buf, 4, "ABCD", 4)
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_false(sc->d1->key_update_write_pending))
        goto end;

    /* Application data flows both ways under the fully-updated epoch. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * With no application data in flight, a reciprocal KeyUpdate can remain
 * scheduled while both endpoints wait for input. SSL_in_init() describes
 * handshake state, not readiness, so it is not a reason to retry a read.
 * A later application write must send the response before its application
 * data. idx selects the requester: 0 for the client, 1 for the server.
 */
static int test_dtls13_reciprocal_keyupdate_no_app_data_classification(int idx)
{
    static const char msg[] = "p";
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL *local, *peer;
    SSL_CONNECTION *pc;
    unsigned char buf[2048];
    uint64_t epoch_before;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    local = (idx == 0) ? client : server;
    peer = (idx == 0) ? server : client;
    pc = SSL_CONNECTION_FROM_SSL(peer);
    epoch_before = dtls1_get_epoch(pc, SSL3_CC_WRITE);

    if (!TEST_true(SSL_key_update(local, SSL_KEY_UPDATE_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(local);
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The peer processes the KeyUpdate, scheduling its own reciprocal
     * response and leaving it parked at TLS_ST_OK with in_init set. With no
     * application data anywhere in flight, this is the only thing left
     * outstanding.
     */
    ret = SSL_read(peer, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(pc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
        || !TEST_true(SSL_in_init(peer))
        || !TEST_false(SSL_is_init_finished(peer)))
        goto end;

    /* The requester consumes the ACK and has no further input to send. */
    if (!TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(local)), 0))
        goto end;
    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(SSL_in_init(local)))
        goto end;
    if (!TEST_int_eq(SSL_pending(peer), 0)
        || !TEST_false(SSL_has_pending(peer))
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(peer)), 0)
        || !TEST_true(SSL_in_init(peer)))
        goto end;

    /*
     * No input is available, so do not retry SSL_read(). A later application
     * write sends the scheduled reciprocal KeyUpdate, then waits for its ACK.
     */
    ret = SSL_write(peer, msg, sizeof(msg) - 1);
    if (!TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The requester receives the reciprocal KeyUpdate and acknowledges it. */
    if (!TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(local)), 0))
        goto end;
    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Input is available for the blocked write: retry with the same data to
     * consume the ACK, install the write keys and send the application record.
     */
    if (!TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(peer)), 0)
        || !TEST_int_eq(SSL_write(peer, msg, sizeof(msg) - 1), 1)
        || !TEST_true(SSL_is_init_finished(peer))
        || !TEST_false(pc->d1->key_update_write_pending)
        || !TEST_uint64_t_ne(dtls1_get_epoch(pc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /* Application data flows both ways under the fully-updated epoch. */
    if (!TEST_int_eq(SSL_read(local, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'p')
        || !TEST_int_eq(SSL_write(local, "l", 1), 1)
        || !TEST_int_eq(SSL_read(peer, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'l'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * An unsent reciprocal KeyUpdate must not prevent an orderly close. Exercise
 * both responder roles without application data or buffered input, and check
 * that shutdown does not start another KeyUpdate exchange.
 */
static int test_dtls13_scheduled_keyupdate_shutdown(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL *local, *peer;
    SSL_CONNECTION *pc;
    unsigned char buf[1];
    uint64_t epoch_before;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;

    local = (idx == 0) ? client : server;
    peer = (idx == 0) ? server : client;
    pc = SSL_CONNECTION_FROM_SSL(peer);
    epoch_before = dtls1_get_epoch(pc, SSL3_CC_WRITE);

    if (!TEST_true(SSL_key_update(local, SSL_KEY_UPDATE_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(local);
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Receive the request and schedule, but do not send, the response. */
    ret = SSL_read(peer, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Consume the request's ACK so that neither transport has pending input. */
    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(local))
        || !TEST_int_eq(SSL_get_state(peer), TLS_ST_OK)
        || !TEST_int_eq(pc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
        || !TEST_false(pc->d1->key_update_write_pending)
        || !TEST_int_eq(SSL_pending(peer), 0)
        || !TEST_false(SSL_has_pending(peer))
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(peer)), 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(local)), 0))
        goto end;

    if (!TEST_int_eq(SSL_shutdown(peer), 0)
        || !TEST_int_eq(SSL_get_shutdown(peer), SSL_SENT_SHUTDOWN)
        || !TEST_int_eq(pc->key_update, SSL_KEY_UPDATE_NONE)
        || !TEST_false(pc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(pc, SSL3_CC_WRITE), epoch_before))
        goto end;

    /* The requester receives close_notify, not a reciprocal KeyUpdate. */
    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(ret, 0)
        || !TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_ZERO_RETURN)
        || !TEST_int_eq(SSL_get_shutdown(local), SSL_RECEIVED_SHUTDOWN)
        || !TEST_int_eq(SSL_shutdown(local), 1)
        || !TEST_int_eq(SSL_shutdown(peer), 1)
        || !TEST_int_eq(SSL_get_shutdown(peer),
            SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN)
        || !TEST_false(pc->d1->key_update_write_pending)
        || !TEST_uint64_t_eq(dtls1_get_epoch(pc, SSL3_CC_WRITE), epoch_before))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Combines two mechanisms that have only ever been tested separately: the
 * simultaneous-bidirectional-KeyUpdate deadlock avoidance (see
 * test_dtls13_server_keyupdate_preserves_ack) and application data racing a
 * KeyUpdate's resolution (see
 * test_dtls13_reciprocal_keyupdate_app_data_classification). Both sides
 * write and hold application data, then both independently send their own
 * KeyUpdate before either has read anything from the other, and the held
 * application data is reinjected immediately behind each KeyUpdate.
 *
 * idx selects which side moves first (SSL_key_update()+SSL_do_handshake()):
 * idx == 0 the server, idx == 1 the client. This matters because whichever
 * side moves *second* finds the first side's KeyUpdate already sitting in
 * its rbio, so its own SSL_do_handshake() call bundles its new KeyUpdate
 * together with its ack of the first one -- held data injected after that
 * lands behind both records. Whichever side moves *first* has nothing to
 * process yet, so its KeyUpdate goes out alone -- held data injected right
 * behind it lands ahead of the ack, which doesn't exist yet. Both orderings
 * need to classify buffered application data correctly, so both sides take
 * a turn at each role across the two idx values.
 */
static int test_dtls13_simultaneous_keyupdate_app_data_classification(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL *first, *second;
    unsigned char buf[2048], held_first[2048], held_second[2048];
    int held_first_len, held_second_len, ret;
    int first_delivered = 0, second_delivered = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    first = (idx == 0) ? server : client;
    second = (idx == 0) ? client : server;

    /* Each side writes and holds its own application data, before either KeyUpdate goes out. */
    if (!TEST_int_eq(SSL_write(first, "1", 1), 1))
        goto end;
    held_first_len = BIO_read(SSL_get_rbio(second), held_first, sizeof(held_first));
    if (!TEST_int_gt(held_first_len, 0))
        goto end;
    if (!TEST_int_eq(SSL_write(second, "2", 1), 1))
        goto end;
    held_second_len = BIO_read(SSL_get_rbio(first), held_second, sizeof(held_second));
    if (!TEST_int_gt(held_second_len, 0))
        goto end;

    /* The first mover sends its own KeyUpdate -- nothing from the other side has arrived yet. */
    if (!TEST_true(SSL_key_update(first, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(first);
    if (!TEST_int_eq(SSL_get_error(first, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Squeeze the first mover's held application data right behind its lone
     * KeyUpdate, in the second mover's rbio -- there is no ack to land
     * behind yet, since the second mover hasn't read anything.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(second), held_first, held_first_len), held_first_len))
        goto end;

    /*
     * The second mover independently sends its own, unrelated KeyUpdate --
     * but SSL_do_handshake() here still has to process what's already
     * sitting in its rbio (the first mover's KeyUpdate, with the first
     * mover's held data squeezed right behind it) as a side effect of
     * advancing the state machine, and in the same call also constructs and
     * sends its own new KeyUpdate *and* its ack of the first mover's. That
     * must not misreport as a syscall error just because application data
     * was buffered along the way.
     */
    if (!TEST_true(SSL_key_update(second, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(second);
    if (!TEST_int_eq(SSL_get_error(second, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Put the second mover's held application data behind both of what that
     * call just sent -- its own KeyUpdate and its ack of the first mover's,
     * bundled together -- in the first mover's rbio.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(first), held_second, held_second_len), held_second_len))
        goto end;

    /*
     * The first mover processes the second mover's KeyUpdate, acknowledges
     * it, and in the same call also receives the second mover's
     * acknowledgment of its own KeyUpdate, completing it -- with the second
     * mover's held application data sitting immediately behind all of that.
     * Either the resolution finishes synchronously and the data comes back
     * right now, or it's correctly deferred; either way this must never be
     * SYSCALL.
     */
    ret = SSL_read(first, buf, sizeof(buf));
    if (ret > 0) {
        if (!TEST_mem_eq(buf, ret, "2", 1))
            goto end;
        second_delivered = 1;
    } else if (!TEST_int_eq(SSL_get_error(first, ret), SSL_ERROR_WANT_READ)) {
        goto end;
    }

    /*
     * The second mover processes the first mover's KeyUpdate and the first
     * mover's acknowledgment of its own KeyUpdate, completing it -- with
     * the first mover's held application data (squeezed in ahead of that
     * ack, before it existed) sitting somewhere in that same stream.
     */
    ret = SSL_read(second, buf, sizeof(buf));
    if (ret > 0) {
        if (!TEST_mem_eq(buf, ret, "1", 1))
            goto end;
        first_delivered = 1;
    } else if (!TEST_int_eq(SSL_get_error(second, ret), SSL_ERROR_WANT_READ)) {
        goto end;
    }

    /* Whichever side's application data was not already delivered above must still surface now. */
    if (!first_delivered) {
        ret = SSL_read(second, buf, sizeof(buf));
        if (!TEST_int_eq(ret, 1) || !TEST_mem_eq(buf, 1, "1", 1))
            goto end;
    }
    if (!second_delivered) {
        ret = SSL_read(first, buf, sizeof(buf));
        if (!TEST_int_eq(ret, 1) || !TEST_mem_eq(buf, 1, "2", 1))
            goto end;
    }

    /* Both newly installed write keys must actually work. */
    if (!TEST_int_eq(SSL_write(second, "3", 1), 1))
        goto end;
    ret = SSL_read(first, buf, sizeof(buf));
    if (!TEST_int_eq(ret, 1) || !TEST_mem_eq(buf, 1, "3", 1))
        goto end;
    if (!TEST_int_eq(SSL_write(first, "4", 1), 1))
        goto end;
    ret = SSL_read(second, buf, sizeof(buf));
    if (!TEST_int_eq(ret, 1) || !TEST_mem_eq(buf, 1, "4", 1))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Application data racing a post-handshake authentication exchange: the
 * server is parked at TLS_ST_OK with SSL_in_init() set, waiting for the
 * client's Certificate/Finished response, when application data the client
 * sent earlier arrives first. This is the same dtls1_read_bytes() buffering
 * path already proven for KeyUpdate (see
 * test_dtls13_reciprocal_keyupdate_app_data_classification), exercised here
 * for PHA instead.
 */
static int test_dtls13_pha_response_app_data_classification(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    unsigned char buf[2048], held[2048];
    int held_len, ret, data_delivered = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    /* The client writes and holds application data before PHA is ever requested. */
    if (!TEST_int_eq(SSL_write(client, "ABCD", 4), 4))
        goto end;
    held_len = BIO_read(SSL_get_rbio(server), held, sizeof(held));
    if (!TEST_int_gt(held_len, 0))
        goto end;

    /* The server requests post-handshake authentication. */
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    if (!TEST_true(SSL_verify_client_post_handshake(server))
        || !TEST_int_eq(SSL_do_handshake(server), 1))
        goto end;

    /*
     * Put the held application data into the server's rbio now, before the
     * client's response flight is even built -- it must be the first thing
     * the server sees once it starts waiting for that response.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(server), held, held_len), held_len))
        goto end;

    /* The client processes the CertificateRequest and sends its (empty) response flight. */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server, still waiting for that response, hits the held
     * application data first -- nothing else is queued yet, so this may
     * either buffer it (reporting WANT_READ) or, since finding nothing else
     * to read while still marked in-init ends this post-handshake attempt
     * and falls back to ordinary app-data reading, deliver it immediately
     * within this same call. Either is fine; SYSCALL or losing the data
     * would not be.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (ret > 0) {
        if (!TEST_mem_eq(buf, ret, "ABCD", 4))
            goto end;
        data_delivered = 1;
    } else if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)) {
        goto end;
    }

    /* Now the server processes the actual PHA response, completing the exchange. */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
        goto end;

    if (!data_delivered) {
        /* The application data was not lost -- it finally surfaces now. */
        ret = SSL_read(server, buf, sizeof(buf));
        if (!TEST_int_eq(ret, 4) || !TEST_mem_eq(buf, 4, "ABCD", 4))
            goto end;
    }

    /* Application data flows both ways afterward. */
    if (!TEST_int_eq(SSL_write(server, "x", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'x')
        || !TEST_int_eq(SSL_write(client, "y", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'y'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Application data racing a NewSessionTicket delivery: the client is
 * reading, having just received a ticket, with application data the server
 * sent right behind it. Same dtls1_read_bytes() buffering path as
 * test_dtls13_reciprocal_keyupdate_app_data_classification, exercised here
 * for a ticket instead of a KeyUpdate.
 */
static int test_dtls13_ticket_app_data_classification(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    unsigned char buf[2048], held_ticket[2048], held_data[2048];
    int held_ticket_len, held_data_len, ret, testresult = 0;

    ticket_count = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 1)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cctx, count_ticket);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL)))
        goto end;

    /*
     * Use the bare handshake primitive instead of create_ssl_connection():
     * the latter forces an SSL_read_ex() call on the client purely to
     * deliver the ticket, which would consume it before we get a chance to
     * intercept it.
     */
    if (!TEST_true(create_bare_ssl_connection_ex(server, client,
            SSL_ERROR_NONE, 1, 0, NULL, NULL)))
        goto end;

    /* Capture the ticket, then capture some application data sent right behind it. */
    held_ticket_len = BIO_read(SSL_get_rbio(client), held_ticket, sizeof(held_ticket));
    if (!TEST_int_gt(held_ticket_len, 0))
        goto end;
    if (!TEST_int_eq(SSL_write(server, "ABCD", 4), 4))
        goto end;
    held_data_len = BIO_read(SSL_get_rbio(client), held_data, sizeof(held_data));
    if (!TEST_int_gt(held_data_len, 0))
        goto end;

    /* Redeliver the ticket, with the application data right behind it, in that order. */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(client), held_ticket, held_ticket_len),
            held_ticket_len)
        || !TEST_int_eq(BIO_write(SSL_get_rbio(client), held_data, held_data_len),
            held_data_len))
        goto end;

    /*
     * One read processes the ticket -- this must never misreport as a
     * syscall error just because application data was sitting right behind
     * it, whether that data is buffered for later or (since reassembling
     * and processing a single, unfragmented ticket can settle back to idle
     * within this same call) delivered immediately.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (ret > 0) {
        if (!TEST_mem_eq(buf, ret, "ABCD", 4))
            goto end;
    } else if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)) {
        goto end;
    } else {
        /* Deferred -- it must still surface, and the ticket must have been processed. */
        ret = SSL_read(client, buf, sizeof(buf));
        if (!TEST_int_eq(ret, 4) || !TEST_mem_eq(buf, 4, "ABCD", 4))
            goto end;
    }
    if (!TEST_int_eq(ticket_count, 1))
        goto end;

    /* Application data flows both ways afterward. */
    if (!TEST_int_eq(SSL_write(client, "y", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'y')
        || !TEST_int_eq(SSL_write(server, "x", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'x'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Mirror of test_dtls13_reciprocal_keyupdate_app_data_classification with
 * roles reversed: that test only ever asserts the server's SSL_get_error()
 * during the race. This asserts the client's own read path instead -- same
 * shared dtls1_read_bytes() code, but never directly exercised from this
 * side with application data in flight.
 */
static int test_dtls13_client_keyupdate_app_data_classification(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *cc;
    unsigned char buf[2048], held[2048];
    int ret, held_len, is_infinite, testresult = 0;
    struct timeval tv;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    cc = SSL_CONNECTION_FROM_SSL(client);

    /*
     * The server writes application data under the current epoch, then
     * requests a reciprocal KeyUpdate. Hold the application datagram back
     * so it can be delivered to the client right after the KeyUpdate --
     * both records sit in the client's buffer before it reads either one.
     */
    if (!TEST_int_eq(SSL_write(server, "ABCD", 4), 4))
        goto end;
    held_len = BIO_read(SSL_get_rbio(client), held, sizeof(held));
    if (!TEST_int_gt(held_len, 0))
        goto end;

    if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The client's rbio already has the KeyUpdate; add ABCD back right behind it. */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(client), held, held_len), held_len))
        goto end;

    /*
     * One SSL_read() processes the KeyUpdate -- scheduling the client's own
     * reciprocal response -- then buffers the application record that
     * follows and sends the response before returning.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(cc->d1->key_update_write_pending)
        || !TEST_false(SSL_is_init_finished(client)))
        goto end;

    /*
     * The reciprocal KeyUpdate must already be on the wire, with its
     * retransmit timer armed, rather than waiting for another SSL_read().
     */
    if (!TEST_int_eq(SSL_get_event_timeout(client, &tv, &is_infinite), 1)
        || !TEST_false(is_infinite)
        || !TEST_int_gt((int)BIO_ctrl_pending(SSL_get_rbio(server)), 0))
        goto end;

    /*
     * The server consumes the client's ACK of its KeyUpdate, then the
     * reciprocal KeyUpdate sent in the same read, and acknowledges it.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The server receives the reciprocal KeyUpdate and acknowledges it. */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The client processes that ACK, completing its own write-key install.
     * The application data buffered several reads ago finally surfaces --
     * it was never lost, only deferred.
     */
    ret = SSL_read(client, buf, sizeof(buf));
    if (!TEST_int_eq(ret, 4)
        || !TEST_mem_eq(buf, 4, "ABCD", 4)
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_false(cc->d1->key_update_write_pending))
        goto end;

    /* Application data flows both ways under the fully-updated epoch. */
    if (!TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c')
        || !TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A write that is refused by the transport (WANT_WRITE) and later retried
 * must not complete by sending the pending application data before an
 * intervening reciprocal KeyUpdate has been sent, even though a single
 * handshake_func() call inside the retry can report success while that
 * KeyUpdate is still unconstructed.
 *
 * idx == 0: the server's write is refused right when it must also send a
 * reciprocal KeyUpdate. idx == 1: same, with roles reversed.
 */
static int test_dtls13_pending_write_completes_before_reciprocal_keyupdate(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL *local, *peer;
    SSL_CONNECTION *lc, *pc;
    BIO *retry = NULL;
    static const unsigned char payload[] = "pending-write-payload";
    unsigned char buf[2048];
    uint64_t epoch_before, peer_epoch_before;
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;

    local = (idx == 0) ? server : client;
    peer = (idx == 0) ? client : server;
    lc = SSL_CONNECTION_FROM_SSL(local);
    pc = SSL_CONNECTION_FROM_SSL(peer);
    epoch_before = dtls1_get_epoch(lc, SSL3_CC_WRITE);
    peer_epoch_before = dtls1_get_epoch(pc, SSL3_CC_WRITE);

    /* Interpose a filter that can refuse local's writes on demand. */
    if (!TEST_ptr(retry = BIO_new(bio_s_maybe_retry()))
        || !TEST_true(BIO_up_ref(SSL_get_wbio(local))))
        goto end;

    SSL_set0_wbio(local, BIO_push(retry, SSL_get_wbio(local)));
    retry = NULL;

    /* Refuse exactly the next write: nothing reaches the peer. */
    if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(local),
                          MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 0, NULL),
            1))
        goto end;

    ret = SSL_write(local, payload, sizeof(payload));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_WRITE))
        goto end;

    /* Reopen the filter: the refused record was dropped, not queued. */
    if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(local),
                          MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 100, NULL),
            1))
        goto end;

    /* The peer requests a reciprocal KeyUpdate. */
    if (!TEST_true(SSL_key_update(peer, SSL_KEY_UPDATE_REQUESTED)))
        goto end;

    ret = SSL_do_handshake(peer);
    if (!TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Block the next write before local reads the peer's KeyUpdate.
     * Processing it does two things: it schedules local's own reciprocal
     * KeyUpdate, and it immediately tries to send the ACK for the KeyUpdate
     * just received. That ACK send is what gets blocked here, leaving the
     * reciprocal KeyUpdate still unsent when the pending write below
     * retries.
     */
    if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(local),
                          MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 0, NULL),
            1))
        goto end;

    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_WRITE)
        || !TEST_int_eq(lc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
        || !TEST_true(SSL_in_init(local)))
        goto end;

    /* Reopen the filter and retry the original pending write. */
    if (!TEST_long_eq(BIO_ctrl(SSL_get_wbio(local),
                          MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT, 100, NULL),
            1))
        goto end;

    /*
     * The completing retry of the original pending write -- the call under
     * test. It must send the reciprocal KeyUpdate and then, like any write
     * that has just sent a KeyUpdate, wait for its ACK instead of sending
     * the payload: key_update == SSL_KEY_UPDATE_NONE confirms the KeyUpdate
     * was constructed (tls_construct_key_update() only resets key_update
     * once that message has been built), and WANT_READ confirms the payload
     * was not sent in this call.
     */
    ret = SSL_write(local, payload, sizeof(payload));
    if (!TEST_int_eq(ret, -1)
        || !TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(lc->key_update, SSL_KEY_UPDATE_NONE))
        goto end;

    /*
     * Nothing ever blocks the peer's own writes in this test, so a single
     * SSL_read() reads the delayed ACK, reads the KeyUpdate and sends its own
     * ACK for it. No application data may have arrived ahead of the
     * KeyUpdate, so there is nothing to return yet.
     */
    ret = SSL_read(peer, buf, sizeof(buf));
    if (!TEST_int_eq(ret, -1)
        || !TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ)
        || !TEST_uint64_t_eq(dtls1_get_epoch(pc, SSL3_CC_WRITE), peer_epoch_before + 1))
        goto end;

    /*
     * The peer's ACK of the reciprocal KeyUpdate completes local's write-key
     * install, bumping the write epoch past where this test started.
     */
    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ)
        || !TEST_false(lc->d1->key_update_write_pending)
        || !TEST_true(SSL_is_init_finished(local))
        || !TEST_uint64_t_eq(dtls1_get_epoch(lc, SSL3_CC_WRITE), epoch_before + 1))
        goto end;

    /* The pending write now completes under the new epoch. */
    if (!TEST_int_eq(SSL_write(local, payload, sizeof(payload)), (int)sizeof(payload)))
        goto end;
    ret = SSL_read(peer, buf, sizeof(buf));
    if (!TEST_int_eq(ret, (int)sizeof(payload))
        || !TEST_mem_eq(buf, ret, payload, sizeof(payload)))
        goto end;

    /* Application data now flows both ways under the new epoch. */
    if (!TEST_int_eq(SSL_write(local, "l", 1), 1)
        || !TEST_int_eq(SSL_read(peer, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'l')
        || !TEST_int_eq(SSL_write(peer, "p", 1), 1)
        || !TEST_int_eq(SSL_read(local, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'p'))
        goto end;

    testresult = 1;
end:
    BIO_free(retry);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A KeyUpdate(update_requested) from the peer must not make a side build its
 * reply while its own earlier KeyUpdate still has its write-key install
 * withheld.
 *
 * The replying side's KeyUpdate is acknowledged, but its install stays
 * pending behind an earlier message that is still unacknowledged. The peer's
 * own KeyUpdate arrives in that window. Building the reply right away would
 * reset the pending install, send the reply under the old epoch that the peer
 * has already left, and leave the replier retransmitting it forever. The
 * reply must instead wait for the install, then go out under the new epoch
 * and be accepted.
 *
 * idx 0: the server replies. It parks at TLS_ST_OK after completing PHA, then
 *        receives the client's KeyUpdate; driven with SSL_read().
 * idx 1: the server replies. The client's PHA response reaches it only after
 *        the client's KeyUpdate, so it already owes a reply when it completes
 *        PHA; driven with SSL_read().
 * idx 2: as idx 0, but the server is driven with SSL_write().
 * idx 3: as idx 1, but the server is driven with SSL_write().
 * idx 4: the client replies. Its KeyUpdate is pending behind its own
 *        unacknowledged PHA response when the server's KeyUpdate arrives;
 *        driven with SSL_read().
 * idx 5: the client replies. The server's second CertificateRequest arrives
 *        ahead of its KeyUpdate, so the client is deferring a PHA response as
 *        well as owing the reply; driven with SSL_read().
 * idx 6: as idx 4, but the client is driven with SSL_write().
 * idx 7: as idx 5, but the client is driven with SSL_write().
 */
static int test_dtls13_reciprocal_keyupdate_waits_for_pending_install(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL_CONNECTION *sc, *cc, *repc, *reqc;
    unsigned char buf[2048], ack1[2048];
    size_t ack1len = 0;
    uint64_t rep_epoch, req_epoch;
    int client_replies = idx >= 4;
    int extra_pha = idx & 1, via_write = (idx >> 1) & 1;
    int i, ret, dropped, converged = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    if (client_replies && !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);
    cc = SSL_CONNECTION_FROM_SSL(client);
    repc = client_replies ? cc : sc;
    reqc = client_replies ? sc : cc;
    rep_epoch = dtls1_get_epoch(repc, SSL3_CC_WRITE);
    req_epoch = dtls1_get_epoch(reqc, SSL3_CC_WRITE);

    if (!client_replies) {
        if (!TEST_size_t_gt(sc->sent_tickets, 0)
            || !TEST_size_t_gt(pqueue_size(&sc->d1->sent_messages), 0))
            goto end;

        /* Lose the client's ACK of the initial ticket: it stays outstanding. */
        dropped = 0;
        while (BIO_read(SSL_get_rbio(server), buf, sizeof(buf)) > 0)
            dropped++;
        if (!TEST_int_gt(dropped, 0))
            goto end;

        /* No ticket reissue on PHA completion, so the server parks at TLS_ST_OK. */
        if (!TEST_true(SSL_set_num_tickets(server, 0)))
            goto end;

        /* Request PHA. */
        SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
        if (!TEST_true(SSL_set_session_id_context(server,
                (const unsigned char *)"reciprocal_ku_test", 18))
            || !TEST_true(SSL_verify_client_post_handshake(server))
            || !TEST_int_eq(SSL_do_handshake(server), 1))
            goto end;

        if (!extra_pha) {
            /* The client answers the request before the server's KeyUpdate. */
            ret = SSL_read(client, buf, sizeof(buf));
            if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
                goto end;
        }

        /*
         * The server's KeyUpdate goes out. Without extra_pha, the client's
         * waiting PHA response is processed in the same call and, the
         * KeyUpdate being unacknowledged, the server parks with a TLS_ST_OK
         * continuation. With extra_pha, the response has not been sent yet.
         */
        if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED)))
            goto end;
        ret = SSL_do_handshake(server);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(sc->d1->key_update_write_pending))
            goto end;
        if (!extra_pha
            && (!TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
                || !TEST_int_eq((int)sc->statem.deferred_key_update_state,
                    (int)TLS_ST_OK)))
            goto end;

        if (!extra_pha) {
            /* The client reads the KeyUpdate and acknowledges it. */
            ret = SSL_read(client, buf, sizeof(buf));
            if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
                goto end;
        }

        /*
         * The client sends its own KeyUpdate asking for a reply. Without
         * extra_pha it goes out behind the ACK above. With extra_pha the
         * client has not read anything yet: its KeyUpdate goes out first, the
         * same call then reads the CertificateRequest and the server's
         * KeyUpdate, and its PHA response is held back until its own
         * KeyUpdate is installed.
         */
        if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_REQUESTED)))
            goto end;
        ret = SSL_do_handshake(client);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
            goto end;

        /*
         * The server reads the client's KeyUpdate and the ACK. Its own
         * install is still withheld behind the ticket.
         */
        if (via_write) {
            ret = SSL_write(server, "s", 1);
            if (!TEST_int_eq(ret, -1))
                goto end;
        } else {
            ret = SSL_read(server, buf, sizeof(buf));
        }
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(sc->d1->key_update_write_pending)
            || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), rep_epoch))
            goto end;

        if (extra_pha) {
            /*
             * The client reads the server's ACK of its KeyUpdate, which
             * installs it and releases the held PHA response. The server then
             * completes PHA while still owing the reply.
             */
            ret = SSL_read(client, buf, sizeof(buf));
            if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
                goto end;
            ret = SSL_read(server, buf, sizeof(buf));
            if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
                || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED)
                || !TEST_true(sc->d1->key_update_write_pending)
                || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE),
                    rep_epoch))
                goto end;
        }
    } else {
        /* Request PHA and let the client answer it. */
        SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
        if (!TEST_true(SSL_verify_client_post_handshake(server))
            || !TEST_int_eq(SSL_do_handshake(server), 1))
            goto end;
        ret = SSL_read(client, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(cc->post_handshake_auth, SSL_PHA_REQUESTED))
            goto end;
        ret = SSL_read(server, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
            || !TEST_int_eq(sc->post_handshake_auth, SSL_PHA_EXT_RECEIVED))
            goto end;

        /* Hold back the server's ACK of that response: it stays outstanding. */
        while (BIO_ctrl_pending(SSL_get_rbio(client)) > 0) {
            ret = BIO_read(SSL_get_rbio(client), ack1 + ack1len,
                (int)(sizeof(ack1) - ack1len));
            if (!TEST_int_gt(ret, 0))
                goto end;
            ack1len += (size_t)ret;
        }
        if (!TEST_size_t_gt(ack1len, 0))
            goto end;

        /* A ticket takes the client back to idle without retiring the response. */
        if (!TEST_true(SSL_new_session_ticket(server))
            || !TEST_int_eq(SSL_do_handshake(server), 1))
            goto end;
        ret = SSL_read(client, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(SSL_is_init_finished(client)))
            goto end;
        ret = SSL_read(server, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
            goto end;

        /* The client's KeyUpdate is sent and withheld behind the response. */
        if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED)))
            goto end;
        ret = SSL_do_handshake(client);
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(cc->d1->key_update_write_pending)
            || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), rep_epoch))
            goto end;
        ret = SSL_read(server, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
            goto end;

        /* Only its ACK is delivered: acknowledged, but the install is withheld. */
        ret = SSL_read(client, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(cc->d1->key_update_write_pending)
            || !TEST_false(dtls_has_unacked_key_update(cc))
            || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), rep_epoch))
            goto end;

        if (extra_pha
            && (!TEST_true(SSL_verify_client_post_handshake(server))
                || !TEST_int_eq(SSL_do_handshake(server), 1)))
            goto end;

        /* The server's KeyUpdate asks the client for a reply. */
        if (!TEST_true(SSL_key_update(server, SSL_KEY_UPDATE_REQUESTED)))
            goto end;
        ret = SSL_do_handshake(server);
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
            goto end;

        /*
         * The client reads everything the server sent. It owes the reply but
         * must not build it while its install waits. With extra_pha it also
         * defers the second PHA response.
         */
        if (via_write) {
            ret = SSL_write(client, "c", 1);
            if (!TEST_int_eq(ret, -1))
                goto end;
        } else {
            ret = SSL_read(client, buf, sizeof(buf));
        }
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ)
            || !TEST_true(cc->d1->key_update_write_pending)
            || !TEST_int_eq(cc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
            || !TEST_uint64_t_eq(dtls1_get_epoch(cc, SSL3_CC_WRITE), rep_epoch))
            goto end;
        if (extra_pha
            && !TEST_int_eq((int)cc->statem.deferred_key_update_state,
                (int)TLS_ST_CR_CERT_REQ))
            goto end;

        /* Delivering the held ACK retires the first response. */
        if (!TEST_int_eq(BIO_write(SSL_get_rbio(client), ack1, (int)ack1len),
                (int)ack1len))
            goto end;
    }

    /*
     * Recover anything lost by retransmission and let both sides run. The
     * install can then complete, the reply goes out under the new epoch, and
     * the peer acknowledges it. A wedged replier keeps retransmitting a reply
     * the peer never accepts, and never converges.
     */
    for (i = 0; i < 10 && !converged; i++) {
        sc->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
            ossl_seconds2time(1));
        cc->d1->next_timeout = ossl_time_subtract(ossl_time_now(),
            ossl_seconds2time(1));
        if (!TEST_true(SSL_handle_events(server))
            || !TEST_true(SSL_handle_events(client)))
            goto end;
        ret = SSL_read(client, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
            goto end;
        ret = SSL_read(server, buf, sizeof(buf));
        if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
            goto end;
        converged = dtls1_get_epoch(repc, SSL3_CC_WRITE) == rep_epoch + 2
            && !repc->d1->key_update_write_pending
            && dtls1_get_epoch(reqc, SSL3_CC_WRITE) == req_epoch + 1
            && !reqc->d1->key_update_write_pending;
    }
    if (!TEST_true(converged)
        || !TEST_uint64_t_eq(dtls1_get_epoch(reqc, SSL3_CC_READ), rep_epoch + 2)
        || !TEST_uint64_t_eq(dtls1_get_epoch(repc, SSL3_CC_READ), req_epoch + 1))
        goto end;

    /* Application data flows both ways under the final epochs. */
    if (!TEST_int_eq(SSL_write(server, "s", 1), 1)
        || !TEST_int_eq(SSL_read(client, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(client, "c", 1), 1)
        || !TEST_int_eq(SSL_read(server, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'c'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

struct overlap_pump_st {
    SSL *peer;
    int stage;
    int pumping;
    int failed;
};

/*
 * BIO callback on the writer's write filter. Each datagram the writer gets
 * accepted drives the peer one step, so the peer's replies are in flight
 * while the writer is still inside a single SSL_write() call:
 *
 *   stage 0: the writer's ACK of the peer's first KeyUpdate (A) is accepted.
 *            The peer consumes it and sends a second requested KeyUpdate (C).
 *   stage 1: the writer's reciprocal KeyUpdate (B) is accepted. The peer
 *            consumes it and ACKs it.
 *   stage 2: the writer's ACK of C is accepted. The peer consumes it.
 */
static long overlap_pump_cb(BIO *b, int oper, const char *argp, size_t len,
    int argi, long argl, int ret, size_t *processed)
{
    struct overlap_pump_st *pump = (struct overlap_pump_st *)BIO_get_callback_arg(b);
    unsigned char buf[32];
    int r;

    if (oper != (BIO_CB_WRITE | BIO_CB_RETURN) || ret <= 0)
        return ret;
    if (pump == NULL || pump->peer == NULL || pump->pumping
        || pump->stage > 2)
        return ret;

    pump->pumping = 1;
    ERR_clear_error();
    r = SSL_read(pump->peer, buf, sizeof(buf));
    if (r > 0 || SSL_get_error(pump->peer, r) != SSL_ERROR_WANT_READ) {
        pump->failed = 1;
        goto done;
    }

    if (pump->stage == 0) {
        if (SSL_key_update(pump->peer, SSL_KEY_UPDATE_REQUESTED) != 1) {
            pump->failed = 1;
            goto done;
        }
        ERR_clear_error();
        r = SSL_do_handshake(pump->peer);
        if (r > 0 || SSL_get_error(pump->peer, r) != SSL_ERROR_WANT_READ) {
            pump->failed = 1;
            goto done;
        }
    }
    pump->stage++;

done:
    pump->pumping = 0;
    return ret;
}

/*
 * A pending SSL_write() must send the reciprocal KeyUpdate owed for a second
 * requested KeyUpdate before it sends application data, even when that second
 * request arrives while the write is still completing the first exchange.
 *
 * The write is first refused by the transport, then the peer sends a
 * requested KeyUpdate (A) whose ACK the writer is also unable to send. While
 * the original write is retried, a second requested KeyUpdate (C) arrives
 * between the writer sending its reciprocal KeyUpdate (B) and receiving the
 * ACK of it. The handshake_func() call in dtls1_write_app_data_bytes() that
 * completes B therefore returns success with a new KeyUpdate still owed.
 * RFC 8446 section 4.6.3 requires that response to precede the writer's next
 * application record.
 *
 * idx 0: the server is the writer. idx 1: the client is the writer.
 */
static int test_dtls13_overlapping_keyupdate_before_app_data(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    SSL *local, *peer;
    SSL_CONNECTION *lc, *pc;
    BIO *retry = NULL, *filter = NULL;
    struct overlap_pump_st pump = { NULL, 0, 0, 0 };
    static const unsigned char payload[] = "pending-write-payload";
    unsigned char buf[2048];
    uint64_t peer_read_epoch;
    int ret, wrote, got, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;

    local = (idx == 0) ? server : client;
    peer = (idx == 0) ? client : server;
    lc = SSL_CONNECTION_FROM_SSL(local);
    pc = SSL_CONNECTION_FROM_SSL(peer);

    /* Interpose a filter that can refuse local's writes on demand. */
    if (!TEST_ptr(retry = BIO_new(bio_s_maybe_retry()))
        || !TEST_true(BIO_up_ref(SSL_get_wbio(local))))
        goto end;

    filter = retry;
    SSL_set0_wbio(local, BIO_push(retry, SSL_get_wbio(local)));
    retry = NULL;

    /* Refuse the next write: nothing reaches the peer. */
    if (!TEST_long_eq(BIO_ctrl(filter, MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT,
                          0, NULL),
            1))
        goto end;

    ret = SSL_write(local, payload, sizeof(payload));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_WRITE))
        goto end;

    /* Reopen the filter: the refused record was dropped, not queued. */
    if (!TEST_long_eq(BIO_ctrl(filter, MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT,
                          100, NULL),
            1))
        goto end;

    /* The peer requests a reciprocal KeyUpdate (A). */
    if (!TEST_true(SSL_key_update(peer, SSL_KEY_UPDATE_REQUESTED)))
        goto end;

    ret = SSL_do_handshake(peer);
    if (!TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * Block the write that ACKs A. Local schedules its reciprocal KeyUpdate
     * (B) but can neither ACK A nor send B yet.
     */
    if (!TEST_long_eq(BIO_ctrl(filter, MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT,
                          0, NULL),
            1))
        goto end;

    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_WRITE)
        || !TEST_int_eq(lc->key_update, SSL_KEY_UPDATE_NOT_REQUESTED)
        || !TEST_true(SSL_in_init(local)))
        goto end;

    /* Reopen the filter and arm the peer to react to local's writes. */
    if (!TEST_long_eq(BIO_ctrl(filter, MAYBE_RETRY_CTRL_SET_RETRY_AFTER_CNT,
                          100, NULL),
            1))
        goto end;

    pump.peer = peer;
    BIO_set_callback_ex(filter, overlap_pump_cb);
    BIO_set_callback_arg(filter, (char *)&pump);

    /* The completing retry of the original write: the call under test. */
    ERR_clear_error();
    ret = SSL_write(local, payload, sizeof(payload));
    wrote = (ret == (int)sizeof(payload));

    /*
     * Both of the peer's requests and all three replies must have happened.
     * The write either waits for the ACK of its reciprocal KeyUpdate or, if
     * it can finish outright, has already sent the payload.
     */
    if (!TEST_false(pump.failed)
        || !TEST_int_eq(pump.stage, 3)
        || (!wrote
            && !TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ)))
        goto end;

    /*
     * Everything the peer receives from here on was sent by the call above
     * after the peer had already seen B. If application data comes out
     * ahead of the reciprocal KeyUpdate for C, the peer returns it without
     * its read epoch having advanced again.
     */
    peer_read_epoch = dtls1_get_epoch(pc, SSL3_CC_READ);
    ERR_clear_error();
    ret = SSL_read(peer, buf, sizeof(buf));
    got = (ret == (int)sizeof(payload)
        && memcmp(buf, payload, sizeof(payload)) == 0);
    if (!TEST_uint64_t_eq(dtls1_get_epoch(pc, SSL3_CC_READ), peer_read_epoch + 1))
        goto end;
    if (!got && !TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* Local sees the peer's ACK of the reciprocal KeyUpdate. */
    ERR_clear_error();
    ret = SSL_read(local, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(local, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(local)))
        goto end;

    /* The payload is delivered exactly once, under the new epoch. */
    if (!wrote) {
        ERR_clear_error();
        if (!TEST_int_eq(SSL_write(local, payload, sizeof(payload)),
                (int)sizeof(payload)))
            goto end;
    }
    if (!got) {
        ERR_clear_error();
        ret = SSL_read(peer, buf, sizeof(buf));
        if (!TEST_int_eq(ret, (int)sizeof(payload))
            || !TEST_mem_eq(buf, ret, payload, sizeof(payload)))
            goto end;
    }

    /* Application data now flows both ways under the new epochs. */
    if (!TEST_int_eq(SSL_write(local, "l", 1), 1)
        || !TEST_int_eq(SSL_read(peer, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'l')
        || !TEST_int_eq(SSL_write(peer, "p", 1), 1)
        || !TEST_int_eq(SSL_read(local, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'p'))
        goto end;

    testresult = 1;
end:
    BIO_free(retry);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#define EPOCH_QUEUE_OLD "OLD-EPOCH-RECORD!!"
#define EPOCH_QUEUE_NEW "NEW-EPOCH-RECORD!!"

/*
 * Application records from different DTLS 1.3 epochs must not collide when
 * they are buffered. Sequence numbers restart in every epoch, so two records
 * of different epochs can carry the same one.
 *
 * The sender writes one application record, then sends requested KeyUpdate
 * A. The receiver processes A and moves its read epoch forward before that
 * application record is delivered, so the record belongs to the previous
 * epoch when it is buffered. The receiver sends its reciprocal KeyUpdate and
 * waits for it to be acknowledged. That ACK is withheld while the sender
 * completes its own update and sends a current-epoch application record,
 * which is buffered as well. DTLS makes no ordering promise for application
 * data, so returning both records in either order passes.
 *
 * idx 0: the server receives. idx 1: the client receives.
 */
static int test_dtls13_buffered_app_data_across_epochs(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL, *sender, *receiver;
    unsigned char old_pkt[2048], new_pkt[2048], ack[2048], reciprocal_ack[2048];
    SSL_CONNECTION *rc, *sc;
    unsigned char buf[64];
    uint64_t recv_read_epoch, recv_write_epoch, send_read_epoch, send_write_epoch;
    int old_len = 0, new_len = 0, ack_len = 0, reciprocal_ack_len = 0;
    int ret, i, got_old = 0, got_new = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_ssl_objects(sctx, cctx, &server, &client, NULL, NULL))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;

    receiver = (idx == 0) ? server : client;
    sender = (idx == 0) ? client : server;
    rc = SSL_CONNECTION_FROM_SSL(receiver);
    sc = SSL_CONNECTION_FROM_SSL(sender);

    /* Remember where every epoch starts so each move can be checked. */
    recv_read_epoch = dtls1_get_epoch(rc, SSL3_CC_READ);
    recv_write_epoch = dtls1_get_epoch(rc, SSL3_CC_WRITE);
    send_read_epoch = dtls1_get_epoch(sc, SSL3_CC_READ);
    send_write_epoch = dtls1_get_epoch(sc, SSL3_CC_WRITE);

    ERR_clear_error();
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The sender writes the old-epoch application record. Take it out of the
     * transport instead of letting the receiver see it, so it can be
     * delivered only after the receiver has processed requested KeyUpdate A.
     * Exactly one datagram must be queued for the receiver.
     */
    if (!TEST_int_eq(SSL_write(sender, EPOCH_QUEUE_OLD, (int)strlen(EPOCH_QUEUE_OLD)),
            (int)strlen(EPOCH_QUEUE_OLD))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(receiver)), 0))
        goto end;
    old_len = BIO_read(SSL_get_rbio(receiver), old_pkt, sizeof(old_pkt));
    if (!TEST_int_gt(old_len, 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(receiver)), 0))
        goto end;

    /* The sender sends requested KeyUpdate A and waits for its ACK. */
    if (!TEST_true(SSL_key_update(sender, SSL_KEY_UPDATE_REQUESTED)))
        goto end;
    ERR_clear_error();
    ret = SSL_do_handshake(sender);
    if (!TEST_int_eq(SSL_get_error(sender, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The receiver processes A, moving its read epoch forward, and parks
     * waiting on its reciprocal KeyUpdate. Take what it sent back for A out
     * of the transport so the sender does not see it yet.
     */
    ERR_clear_error();
    ret = SSL_read(receiver, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(receiver, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_in_init(receiver))
        || !TEST_uint64_t_eq(dtls1_get_epoch(rc, SSL3_CC_READ), recv_read_epoch + 1)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(sender)), 0))
        goto end;
    ack_len = BIO_read(SSL_get_rbio(sender), ack, sizeof(ack));
    if (!TEST_int_gt(ack_len, 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(sender)), 0))
        goto end;

    /*
     * Deliver the old-epoch record to the receiver by writing it back into
     * the receiver's read queue. The receiver is already on the new read
     * epoch, so the record is from the previous epoch, and since the
     * receiver is still in init it is buffered.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(receiver), old_pkt, old_len), old_len))
        goto end;
    ERR_clear_error();
    ret = SSL_read(receiver, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(receiver, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_in_init(receiver)))
        goto end;

    /*
     * Deliver what the receiver sent for A to the sender by writing it back
     * into the sender's read queue. The sender answers the receiver's
     * reciprocal KeyUpdate with an ACK. Take that ACK out of the transport
     * and withhold it, so the receiver stays parked waiting for it.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(sender), ack, ack_len), ack_len))
        goto end;
    ERR_clear_error();
    ret = SSL_read(sender, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(sender, ret), SSL_ERROR_WANT_READ)
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(receiver)), 0))
        goto end;
    reciprocal_ack_len = BIO_read(SSL_get_rbio(receiver), reciprocal_ack,
        sizeof(reciprocal_ack));
    if (!TEST_int_gt(reciprocal_ack_len, 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(receiver)), 0))
        goto end;

    /*
     * The sender completes its own update: it is no longer in init and has
     * moved to the next write epoch, so the record written below is from a
     * different epoch than the old one.
     */
    ERR_clear_error();
    if (!TEST_int_eq(SSL_do_handshake(sender), 1)
        || !TEST_false(SSL_in_init(sender))
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), send_write_epoch + 1))
        goto end;

    /*
     * The sender writes a current-epoch application record. Take it out of
     * the transport (exactly one datagram) and write it into the receiver's
     * read queue. The receiver is still parked waiting for the withheld ACK,
     * so this record is buffered as well.
     */
    if (!TEST_int_eq(SSL_write(sender, EPOCH_QUEUE_NEW, (int)strlen(EPOCH_QUEUE_NEW)),
            (int)strlen(EPOCH_QUEUE_NEW))
        || !TEST_size_t_gt(BIO_ctrl_pending(SSL_get_rbio(receiver)), 0))
        goto end;
    new_len = BIO_read(SSL_get_rbio(receiver), new_pkt, sizeof(new_pkt));
    if (!TEST_int_gt(new_len, 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(SSL_get_rbio(receiver)), 0)
        || !TEST_int_eq(BIO_write(SSL_get_rbio(receiver), new_pkt, new_len), new_len))
        goto end;
    ERR_clear_error();
    ret = SSL_read(receiver, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(receiver, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_in_init(receiver))
        || !TEST_int_gt(SSL_pending(receiver), 0))
        goto end;

    /*
     * Release the withheld ACK of the reciprocal KeyUpdate by writing it into
     * the receiver's read queue. No more application data is written, so
     * every later read can only return what was accepted above.
     */
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(receiver), reciprocal_ack,
                         reciprocal_ack_len),
            reciprocal_ack_len))
        goto end;

    /* Read until both buffered records have been returned, in either order. */
    for (i = 0; i < 6 && !(got_old && got_new); i++) {
        ERR_clear_error();
        ret = SSL_read(receiver, buf, sizeof(buf));
        if (ret == (int)strlen(EPOCH_QUEUE_OLD)
            && memcmp(buf, EPOCH_QUEUE_OLD, (size_t)ret) == 0) {
            got_old = 1;
        } else if (ret == (int)strlen(EPOCH_QUEUE_NEW)
            && memcmp(buf, EPOCH_QUEUE_NEW, (size_t)ret) == 0) {
            got_new = 1;
        } else if (!TEST_int_eq(SSL_get_error(receiver, ret), SSL_ERROR_WANT_READ)) {
            goto end;
        } else if (SSL_pending(receiver) == 0 && !SSL_in_init(receiver)) {
            break;
        }
    }

    if (!TEST_true(got_old) || !TEST_true(got_new))
        goto end;

    /*
     * Let the receiver finish processing the released ACK, then check that
     * both directions of both sides moved forward by exactly one epoch: the
     * KeyUpdate exchange completed and no further update happened.
     */
    ERR_clear_error();
    ret = SSL_read(receiver, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(receiver, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_is_init_finished(receiver))
        || !TEST_uint64_t_eq(dtls1_get_epoch(rc, SSL3_CC_READ), recv_read_epoch + 1)
        || !TEST_uint64_t_eq(dtls1_get_epoch(rc, SSL3_CC_WRITE), recv_write_epoch + 1)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_READ), send_read_epoch + 1)
        || !TEST_uint64_t_eq(dtls1_get_epoch(sc, SSL3_CC_WRITE), send_write_epoch + 1))
        goto end;

    /* Application data now flows both ways under the new epochs. */
    if (!TEST_int_eq(SSL_write(sender, "s", 1), 1)
        || !TEST_int_eq(SSL_read(receiver, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 's')
        || !TEST_int_eq(SSL_write(receiver, "r", 1), 1)
        || !TEST_int_eq(SSL_read(sender, buf, 1), 1)
        || !TEST_uchar_eq(buf[0], 'r'))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

#if !defined(OPENSSL_NO_DTLS1_3) && !defined(OPENSSL_NO_SOCK)
/*
 * Fake URXE (unprocessed receive element) queue used to test
 * tls_default_read_n_urxe(), the DTLS listener's URXE-backed read path.
 */
#define FAKE_URXE_MAX 4

typedef struct fake_urxe_st {
    unsigned char *data;
    size_t len;
} FAKE_URXE;

typedef struct fake_urxe_queue_st {
    FAKE_URXE queue[FAKE_URXE_MAX];
    size_t queue_len;
    size_t next_fetch;
    int get_calls;
    int release_count[FAKE_URXE_MAX];
} FAKE_URXE_QUEUE;

static int fake_get_urxe_packet(void *cbarg, unsigned char **data,
    size_t *len, void **packet_handle)
{
    FAKE_URXE_QUEUE *q = cbarg;

    if (q->next_fetch >= q->queue_len)
        return 0;

    *data = q->queue[q->next_fetch].data;
    *len = q->queue[q->next_fetch].len;
    /* The queue slot's own address doubles as the fake handle */
    *packet_handle = &q->queue[q->next_fetch];
    q->next_fetch++;
    q->get_calls++;
    return 1;
}

static void fake_release_urxe_packet(void *cbarg, void *packet_handle)
{
    FAKE_URXE_QUEUE *q = cbarg;
    size_t idx = (FAKE_URXE *)packet_handle - q->queue;

    if (ossl_assert(idx < FAKE_URXE_MAX))
        q->release_count[idx]++;
}

static OSSL_RECORD_LAYER *new_fake_urxe_rl(FAKE_URXE_QUEUE *q)
{
    OSSL_RECORD_LAYER *rl = OPENSSL_zalloc(sizeof(*rl));

    if (rl == NULL)
        return NULL;

    rl->isdtls = 1;
    rl->use_urxe = 1;
    rl->get_urxe_packet = fake_get_urxe_packet;
    rl->release_urxe_packet = fake_release_urxe_packet;
    rl->cbarg = q;

    /*
     * A real record layer gets these from tls_int_new_record_layer(). Set
     * them explicitly so dtls_get_more_records() can process a plaintext
     * epoch-0 record the same way a listener's freshly-created connection
     * does, before any version or cipher has been negotiated.
     */
    rl->funcs = &dtls_any_funcs;
    rl->version = DTLS_ANY_VERSION;
    rl->alert = SSL_AD_NO_ALERT;
    rl->is_first_record = 1;
    rl->max_frag_len = SSL3_RT_MAX_PLAIN_LENGTH;

    return rl;
}

/*
 * Builds one classic (non-DTLS-1.3-unified-header) record -- header plus
 * payload -- into buf, and returns its total length. A listener's record
 * layer starts out at DTLS_ANY_VERSION with no cipher installed, so an
 * epoch-0 record is plaintext and uses this classic header rather than the
 * DTLS 1.3 unified one.
 */
static size_t build_dtls_record(unsigned char *buf, unsigned char type,
    unsigned char seq, const unsigned char *payload, size_t payload_len)
{
    buf[0] = type;
    buf[1] = (DTLS1_2_VERSION >> 8) & 0xff;
    buf[2] = DTLS1_2_VERSION & 0xff;
    buf[3] = 0; /* epoch, high byte */
    buf[4] = 0; /* epoch, low byte */
    memset(buf + 5, 0, 5); /* sequence number, high 5 bytes */
    buf[10] = seq; /* sequence number, low byte */
    buf[11] = (unsigned char)((payload_len >> 8) & 0xff);
    buf[12] = (unsigned char)(payload_len & 0xff);
    if (payload_len > 0)
        memcpy(buf + DTLS1_RT_HEADER_LENGTH, payload, payload_len);
    return DTLS1_RT_HEADER_LENGTH + payload_len;
}

/*
 * A single UDP datagram can carry more than one DTLS record, so the URXE
 * must stay held until every record in it has been processed -- releasing
 * it after just the first would inadvertently corrupt the records still
 * behind it.
 */
static int test_urxe_multi_record_no_premature_release(void)
{
    OSSL_RECORD_LAYER *rl = NULL;
    FAKE_URXE_QUEUE q;
    static const unsigned char payload1[] = { 'A', 'A', 'A', 'A' };
    static const unsigned char payload2[] = { 'B', 'B', 'B', 'B' };
    unsigned char datagram[2 * (DTLS1_RT_HEADER_LENGTH + sizeof(payload1))];
    size_t rec1_len, rec2_len;
    int testresult = 0;

    rec1_len = build_dtls_record(datagram, SSL3_RT_HANDSHAKE, 0,
        payload1, sizeof(payload1));
    rec2_len = build_dtls_record(datagram + rec1_len, SSL3_RT_HANDSHAKE, 1,
        payload2, sizeof(payload2));

    memset(&q, 0, sizeof(q));
    q.queue[0].data = datagram;
    q.queue[0].len = rec1_len + rec2_len;
    q.queue_len = 1;

    if (!TEST_ptr(rl = new_fake_urxe_rl(&q)))
        goto end;

    /* Record 1 */
    if (!TEST_int_eq(dtls_get_more_records(rl), OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_size_t_eq(rl->rrec[0].length, sizeof(payload1))
        || !TEST_mem_eq(rl->rrec[0].data, rl->rrec[0].length,
            payload1, sizeof(payload1)))
        goto end;

    /* A URXE-backed read record layer must never allocate rl->rbuf */
    if (!TEST_ptr_null(rl->rbuf.buf))
        goto end;

    /*
     * Mark the record as handed to the app and release it, standing in for
     * ssl_release_record() (ssl/record/rec_layer_s3.c), which is what
     * really calls tls_release_record() once SSL_read() has copied the
     * record's data out to the caller.
     */
    rl->curr_rec = 1;
    if (!TEST_int_eq(tls_release_record(rl, &rl->rrec[0], rl->rrec[0].length),
            OSSL_RECORD_RETURN_SUCCESS))
        goto end;

    /* Record 2 is still unread -- the URXE must not have been released yet */
    if (!TEST_int_eq(q.get_calls, 1)
        || !TEST_int_eq(q.release_count[0], 0)
        || !TEST_size_t_eq(rl->urxe_left, rec2_len))
        goto end;

    /* Record 2, draining the datagram exactly */
    if (!TEST_int_eq(dtls_get_more_records(rl), OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_size_t_eq(rl->rrec[0].length, sizeof(payload2))
        || !TEST_mem_eq(rl->rrec[0].data, rl->rrec[0].length,
            payload2, sizeof(payload2)))
        goto end;

    /*
     * Mark the record as handed to the app and release it, standing in for
     * ssl_release_record() (ssl/record/rec_layer_s3.c), which is what
     * really calls tls_release_record() once SSL_read() has copied the
     * record's data out to the caller.
     */
    rl->curr_rec = 1;
    if (!TEST_int_eq(tls_release_record(rl, &rl->rrec[0], rl->rrec[0].length),
            OSSL_RECORD_RETURN_SUCCESS))
        goto end;

    /*
     * Now that the whole datagram is drained, the URXE must be released --
     * exactly once, and no second fetch should ever have been needed for
     * it (both records came from the one held URXE).
     */
    if (!TEST_int_eq(q.get_calls, 1)
        || !TEST_int_eq(q.release_count[0], 1)
        || !TEST_size_t_eq(rl->urxe_left, 0))
        goto end;

    testresult = 1;
end:
    tls_free(rl);
    return testresult;
}

/*
 * A record can be dropped internally (e.g. a zero-length record, or one
 * that fails to decrypt) without tls_release_record() ever being called on
 * it. When that happens, the next read must release its URXE itself before
 * fetching a new one, or the handle leaks.
 */
static int test_urxe_discarded_record_releases_before_next_fetch(void)
{
    OSSL_RECORD_LAYER *rl = NULL;
    FAKE_URXE_QUEUE q;
    static const unsigned char payload[] = { 'C', 'C', 'C', 'C' };
    unsigned char datagram1[DTLS1_RT_HEADER_LENGTH];
    unsigned char datagram2[DTLS1_RT_HEADER_LENGTH + sizeof(payload)];
    int testresult = 0;

    /* A zero-length record: read in full, then silently dropped */
    build_dtls_record(datagram1, SSL3_RT_HANDSHAKE, 0, NULL, 0);
    build_dtls_record(datagram2, SSL3_RT_HANDSHAKE, 1, payload, sizeof(payload));

    memset(&q, 0, sizeof(q));
    q.queue[0].data = datagram1;
    q.queue[0].len = sizeof(datagram1);
    q.queue[1].data = datagram2;
    q.queue[1].len = sizeof(datagram2);
    q.queue_len = 2;

    if (!TEST_ptr(rl = new_fake_urxe_rl(&q)))
        goto end;

    /*
     * dtls_get_more_records() reads and drops the first (empty) record
     * internally, then keeps going until it has a real one to return --
     * releasing the first URXE and fetching the second along the way.
     */
    if (!TEST_int_eq(dtls_get_more_records(rl), OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_size_t_eq(rl->rrec[0].length, sizeof(payload))
        || !TEST_mem_eq(rl->rrec[0].data, rl->rrec[0].length,
            payload, sizeof(payload)))
        goto end;

    /* A URXE-backed read record layer must never allocate rl->rbuf */
    if (!TEST_ptr_null(rl->rbuf.buf))
        goto end;

    if (!TEST_int_eq(q.get_calls, 2)
        || !TEST_int_eq(q.release_count[0], 1)
        || !TEST_int_eq(q.release_count[1], 0))
        goto end;

    /*
     * Mark the record as handed to the app and release it, standing in for
     * ssl_release_record() (ssl/record/rec_layer_s3.c), which is what
     * really calls tls_release_record() once SSL_read() has copied the
     * record's data out to the caller.
     */
    rl->curr_rec = 1;
    if (!TEST_int_eq(tls_release_record(rl, &rl->rrec[0], rl->rrec[0].length),
            OSSL_RECORD_RETURN_SUCCESS))
        goto end;

    if (!TEST_int_eq(q.release_count[0], 1)
        || !TEST_int_eq(q.release_count[1], 1))
        goto end;

    testresult = 1;
end:
    tls_free(rl);
    return testresult;
}

/*
 * Verifies tls_free() forwards any bytes an epoch's record layer never got
 * a chance to examine before being torn down, rather than silently
 * dropping them. If the held URXE's remaining bytes belong to the next
 * epoch (e.g. the last record of this epoch and the first of the next
 * arrived coalesced in one datagram, which rfc9147's wire format permits
 * even though this library's own sender never produces it), dropping them
 * would leave a gap the peer has to retransmit into.
 */
static int test_urxe_teardown_forwards_undrained_bytes(void)
{
    OSSL_RECORD_LAYER *rl = NULL;
    FAKE_URXE_QUEUE q;
    static const unsigned char payload[] = { 'D', 'D', 'D', 'D' };
    /* Stand-in for a record this epoch's record layer never looks at */
    static const unsigned char untouched[] = { 0xaa, 0xbb, 0xcc, 0xdd };
    unsigned char datagram[DTLS1_RT_HEADER_LENGTH + sizeof(payload)
        + sizeof(untouched)];
    unsigned char forwarded[sizeof(untouched)];
    size_t rec_len, read_back;
    BIO *next = NULL;
    int ret, testresult = 0;

    rec_len = build_dtls_record(datagram, SSL3_RT_HANDSHAKE, 0,
        payload, sizeof(payload));
    memcpy(datagram + rec_len, untouched, sizeof(untouched));

    memset(&q, 0, sizeof(q));
    q.queue[0].data = datagram;
    q.queue[0].len = rec_len + sizeof(untouched);
    q.queue_len = 1;

    if (!TEST_ptr(rl = new_fake_urxe_rl(&q)))
        goto end;

    if (!TEST_ptr(next = BIO_new(BIO_s_mem())))
        goto end;
    /* rl takes its own reference, mirroring tls_int_new_record_layer(); we
     * keep our own so we can still read from it after tls_free() drops
     * rl's. */
    if (!TEST_true(BIO_up_ref(next)))
        goto end;
    rl->next = next;

    /*
     * Process the one real record normally, but leave the trailing bytes
     * completely unexamined -- as if this epoch's record layer got what it
     * needed and moved on without asking dtls_get_more_records() for more.
     */
    if (!TEST_int_eq(dtls_get_more_records(rl), OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_size_t_eq(rl->rrec[0].length, sizeof(payload))
        || !TEST_size_t_eq(rl->urxe_left, sizeof(untouched)))
        goto end;

    /* A URXE-backed read record layer must never allocate rl->rbuf */
    if (!TEST_ptr_null(rl->rbuf.buf))
        goto end;

    /*
     * Mark the record as handed to the app and release it, standing in for
     * ssl_release_record() (ssl/record/rec_layer_s3.c), which is what
     * really calls tls_release_record() once SSL_read() has copied the
     * record's data out to the caller.
     */
    rl->curr_rec = 1;
    if (!TEST_int_eq(tls_release_record(rl, &rl->rrec[0], rl->rrec[0].length),
            OSSL_RECORD_RETURN_SUCCESS))
        goto end;

    /*
     * The untouched bytes still remain, so tls_release_record() must not
     * have released the URXE yet -- tls_free() is what's under test here.
     */
    if (!TEST_int_eq(q.release_count[0], 0))
        goto end;

    ret = tls_free(rl);
    rl = NULL; /* tls_free() already released it */
    if (!TEST_true(ret))
        goto end;

    if (!TEST_true(BIO_read_ex(next, forwarded, sizeof(forwarded),
            &read_back))
        || !TEST_size_t_eq(read_back, sizeof(untouched))
        || !TEST_mem_eq(forwarded, sizeof(untouched), untouched,
            sizeof(untouched)))
        goto end;

    if (!TEST_int_eq(q.release_count[0], 1))
        goto end;

    testresult = 1;
end:
    tls_free(rl);
    BIO_free(next);
    return testresult;
}
/*
 * Listener reads can leave a trailing record in a held URXE rather than rbuf.
 * The DTLS 1.3 epoch-retention hook must forward it while the old layer remains
 * alive. Plaintext records isolate the handoff from handshake and decryption:
 * this test checks the wire bytes passed to the next layer, not epoch keys.
 */
static int test_urxe_retained_epoch_forwards_unread_record(void)
{
    OSSL_RECORD_LAYER *oldrl = NULL, *newrl = NULL;
    FAKE_URXE_QUEUE q = { 0 }, empty = { 0 };
    static const unsigned char payload1[] = { 'A', 'A', 'A', 'A' };
    static const unsigned char payload2[] = { 'B', 'B', 'B', 'B' };
    unsigned char datagram[2 * (DTLS1_RT_HEADER_LENGTH + sizeof(payload1))];
    unsigned char forwarded[DTLS1_RT_HEADER_LENGTH + sizeof(payload2)];
    BIO *handoff = NULL;
    size_t len1, len2, readbytes;
    int ret, testresult = 0;

    /* Coalesce two records into one datagram; only the first will be consumed. */
    len1 = build_dtls_record(datagram, SSL3_RT_HANDSHAKE, 0,
        payload1, sizeof(payload1));
    len2 = build_dtls_record(datagram + len1, SSL3_RT_HANDSHAKE, 1,
        payload2, sizeof(payload2));
    q.queue[0].data = datagram;
    q.queue[0].len = len1 + len2;
    q.queue_len = 1;

    /* The new layer has no fresh input that could substitute for the remainder. */
    if (!TEST_ptr(oldrl = new_fake_urxe_rl(&q))
        || !TEST_ptr(newrl = new_fake_urxe_rl(&empty))
        || !TEST_ptr(handoff = BIO_new(BIO_s_dgram_mem())))
        goto end;

    /*
     * The old layer's next BIO is the new layer's prev BIO. Each owns a
     * reference; the test keeps one to check for duplicate forwarding at free.
     */
    if (!TEST_true(BIO_up_ref(handoff)))
        goto end;
    oldrl->next = handoff;
    if (!TEST_true(BIO_up_ref(handoff)))
        goto end;
    newrl->prev = handoff;

    /* Parse the first record through the listener's URXE-backed read path. */
    if (!TEST_int_eq(dtls_get_more_records(oldrl), OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_mem_eq(oldrl->rrec[0].data, oldrl->rrec[0].length,
            payload1, sizeof(payload1)))
        goto end;

    /* Consume that record, leaving the second wire record in the held URXE. */
    oldrl->curr_rec = 1;
    if (!TEST_int_eq(tls_release_record(oldrl, &oldrl->rrec[0],
                         oldrl->rrec[0].length),
            OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_int_eq(q.release_count[0], 0)
        || !TEST_size_t_eq(oldrl->urxe_left, len2))
        goto end;

    /*
     * Retain the old layer through ssl_set_new_record_layer()'s method hook.
     * Forwarding must happen here, not wait until the retained layer is freed.
     */
    ret = ossl_dtls_record_method.set_prev_epoch_rl(newrl, oldrl);
    oldrl = NULL; /* The hook takes ownership even if forwarding fails. */
    if (!TEST_true(ret)
        || !TEST_ptr(newrl->prev_epoch_rl)
        || !TEST_size_t_eq(BIO_ctrl_pending(newrl->prev), len2))
        goto end;

    /*
     * Check immediate, byte-for-byte handoff with no additional packet fetch.
     * The retained layer must relinquish the URXE and its unread-byte state.
     */
    if (!TEST_true(BIO_read_ex(newrl->prev, forwarded, sizeof(forwarded), &readbytes))
        || !TEST_mem_eq(forwarded, readbytes, datagram + len1, len2)
        || !TEST_size_t_eq(BIO_ctrl_pending(newrl->prev), 0)
        || !TEST_size_t_eq(newrl->prev_epoch_rl->urxe_left, 0)
        || !TEST_ptr_null(newrl->prev_epoch_rl->packet_handle)
        || !TEST_int_eq(q.get_calls, 1)
        || !TEST_int_eq(empty.get_calls, 0)
        || !TEST_int_eq(q.release_count[0], 1))
        goto end;

    /* Destroy both layers: neither a second release nor another copy is allowed. */
    ret = ossl_dtls_record_method.free(newrl);
    newrl = NULL;
    if (!TEST_true(ret)
        || !TEST_int_eq(q.release_count[0], 1)
        || !TEST_size_t_eq(BIO_ctrl_pending(handoff), 0))
        goto end;

    testresult = 1;
end:
    /* After retention newrl owns oldrl; before it, each is independently owned. */
    if (newrl != NULL)
        ossl_dtls_record_method.free(newrl);
    tls_free(oldrl);
    BIO_free(handoff);
    return testresult;
}

/*
 * Pending-data queries must see a trailing record held outside the read buffer.
 * Exercise the record-method predicate used by SSL_has_pending() and polling,
 * without an epoch transition or another datagram supplying readiness.
 */
static int test_urxe_unread_record_pending(void)
{
    OSSL_RECORD_LAYER *rl = NULL;
    FAKE_URXE_QUEUE q = { 0 };
    static const unsigned char payload1[] = { 'A', 'A', 'A', 'A' };
    static const unsigned char payload2[] = { 'B', 'B', 'B', 'B' };
    unsigned char datagram[2 * (DTLS1_RT_HEADER_LENGTH + sizeof(payload1))];
    size_t len1, len2;
    int testresult = 0;

    /* Put two distinguishable records in the queue's only datagram. */
    len1 = build_dtls_record(datagram, SSL3_RT_HANDSHAKE, 0,
        payload1, sizeof(payload1));
    len2 = build_dtls_record(datagram + len1, SSL3_RT_HANDSHAKE, 1,
        payload2, sizeof(payload2));
    q.queue[0].data = datagram;
    q.queue[0].len = len1 + len2;
    q.queue_len = 1;

    /* Nothing is held initially; the first read fetches the shared datagram. */
    if (!TEST_ptr(rl = new_fake_urxe_rl(&q))
        || !TEST_false(ossl_dtls_record_method.unprocessed_read_pending(rl))
        || !TEST_int_eq(dtls_get_more_records(rl), OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_mem_eq(rl->rrec[0].data, rl->rrec[0].length,
            payload1, sizeof(payload1)))
        goto end;

    /*
     * Fully consume the first record. There is no processed record or rbuf
     * remainder, but the second record still makes unprocessed input pending.
     */
    rl->curr_rec = 1;
    if (!TEST_int_eq(tls_release_record(rl, &rl->rrec[0], rl->rrec[0].length),
            OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_false(ossl_dtls_record_method.processed_read_pending(rl))
        || !TEST_size_t_eq(rl->rbuf.left, 0)
        || !TEST_size_t_eq(rl->urxe_left, len2)
        || !TEST_int_eq(q.release_count[0], 0)
        || !TEST_true(ossl_dtls_record_method.unprocessed_read_pending(rl)))
        goto end;

    /* Read the pending record directly from the same URXE. */
    if (!TEST_int_eq(dtls_get_more_records(rl), OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_mem_eq(rl->rrec[0].data, rl->rrec[0].length,
            payload2, sizeof(payload2)))
        goto end;

    /* Draining the datagram clears both pending predicates and releases it once. */
    rl->curr_rec = 1;
    if (!TEST_int_eq(tls_release_record(rl, &rl->rrec[0], rl->rrec[0].length),
            OSSL_RECORD_RETURN_SUCCESS)
        || !TEST_false(ossl_dtls_record_method.processed_read_pending(rl))
        || !TEST_false(ossl_dtls_record_method.unprocessed_read_pending(rl))
        || !TEST_int_eq(q.get_calls, 1)
        || !TEST_int_eq(q.release_count[0], 1))
        goto end;

    testresult = 1;
end:
    tls_free(rl);
    return testresult;
}
#endif /* !OPENSSL_NO_DTLS1_3 && !OPENSSL_NO_SOCK */

int setup_tests(void)
{
    if (!TEST_ptr(cert = test_get_argument(0))
        || !TEST_ptr(privkey = test_get_argument(1)))
        return 0;

    ADD_ALL_TESTS(test_pqueue_size, 2);
    ADD_ALL_TESTS(test_dtls_crypt_sequence_number, OSSL_NELEM(cipher_names));
    ADD_ALL_TESTS(test_seq_num_reconstruction, OSSL_NELEM(seq_num_tests));
#ifndef OPENSSL_NO_DTLS1_3
    ADD_TEST(test_dtls13_epoch0_app_data);
    ADD_TEST(test_dtls13_active_epoch2_app_data);
    ADD_ALL_TESTS(test_dtls13_ack_length, 4);
    ADD_TEST(test_dtls13_increment_epoch_max);
    ADD_ALL_TESTS(test_dtls13_ack_coverage, 2);
    ADD_ALL_TESTS(test_dtls13_ticket_ack_retransmit, 8);
    ADD_TEST(test_dtls13_pha_ack_retransmit);
    ADD_TEST(test_dtls13_ack_list_bound);
    ADD_ALL_TESTS(test_dtls13_ack_records, 3);
    ADD_ALL_TESTS(test_dtls13_keyupdate_ack_history, 2);
    ADD_ALL_TESTS(test_dtls13_finished_ack_history, 2);
    ADD_ALL_TESTS(test_dtls13_ticket_ack_history_fragmented, 2);
    ADD_TEST(test_dtls13_interrupted_retransmit_range);
    ADD_TEST(test_dtls13_ack_bitmap_oob);
    ADD_TEST(test_dtls13_finished_ack_loss_recovers);
    ADD_ALL_TESTS(test_dtls13_keyupdate_ack_loss_recovers, 2);
    ADD_TEST(test_dtls13_prev_epoch_rl_buffer_freed);
    ADD_TEST(test_dtls_prev_epoch_allows_type);
    ADD_TEST(test_dtls_record_from_retained_epoch);
    ADD_ALL_TESTS(test_dtls13_out_of_seq_retained_epoch, 3);
    ADD_TEST(test_dtls13_retained_epoch_seq_match);
    ADD_TEST(test_dtls13_retained_epoch_app_data_rejected);
    ADD_TEST(test_dtls13_retained_epoch_ack_authority);
    ADD_ALL_TESTS(test_dtls13_hrr_lost_server_hello, 2);
    ADD_TEST(test_dtls13_server_flight_partial_ack);
    ADD_TEST(test_dtls13_server_flight_full_ack);
    ADD_ALL_TESTS(test_dtls13_plaintext_ack_epoch, 3);
    ADD_ALL_TESTS(test_dtls13_delayed_server_ack, 4);
    ADD_ALL_TESTS(test_dtls13_reordered_ack, 4);
    ADD_ALL_TESTS(test_dtls13_keyupdate_preserves_flight, 2);
    ADD_TEST(test_dtls13_cert_req_preserves_flight);
    ADD_ALL_TESTS(test_dtls13_pha_keyupdate_shared_wrl, 2);
    ADD_TEST(test_dtls13_cert_req_finished_preserves_ticket);
    ADD_TEST(test_dtls13_cert_req_explicit_ack_preserves_ticket);
    ADD_TEST(test_dtls13_server_keyupdate_preserves_ack);
    ADD_TEST(test_dtls13_server_keyupdate_preserves_pha);
    ADD_TEST(test_dtls13_server_keyupdate_preserves_pha_ticket);
    ADD_TEST(test_dtls13_server_keyupdate_pha_ticket_waits_for_earlier_ack);
    ADD_TEST(test_dtls13_server_keyupdate_pha_ticket_survives_retransmit);
    ADD_TEST(test_dtls13_keyupdate_ack_defers_write_keys);
    ADD_TEST(test_dtls13_keyupdate_ack_defers_write_keys_ticket_ack_lost);
    ADD_TEST(test_dtls13_keyupdate_ack_survives_entry_eviction);
    ADD_TEST(test_dtls13_keyupdate_ack_survives_pha_completion_eviction);
    ADD_TEST(test_dtls13_keyupdate_install_on_pha_cert_req_retirement);
    ADD_TEST(test_dtls13_pha_install_failure);
    ADD_ALL_TESTS(test_dtls13_pha_interleaved_app_data, 2);
    ADD_TEST(test_dtls13_pha_ack_stops_timer);
    ADD_TEST(test_dtls13_pha_second_request_survives_buffered_dispatch);
    ADD_TEST(test_dtls13_pha_defer_waits_for_write_key_install);
    ADD_TEST(test_dtls13_server_idle_waits_for_write_key_install);
    ADD_TEST(test_dtls13_client_idle_waits_for_write_key_install);
    ADD_TEST(test_dtls13_pha_completion_eviction_blocks_new_actions);
    ADD_TEST(test_dtls13_requested_key_update_waits_for_write_key_install);
    ADD_TEST(test_dtls13_reciprocal_keyupdate_app_data_classification);
    ADD_ALL_TESTS(test_dtls13_reciprocal_keyupdate_no_app_data_classification, 2);
    ADD_ALL_TESTS(test_dtls13_scheduled_keyupdate_shutdown, 2);
    ADD_ALL_TESTS(test_dtls13_simultaneous_keyupdate_app_data_classification, 2);
    ADD_TEST(test_dtls13_pha_response_app_data_classification);
    ADD_TEST(test_dtls13_ticket_app_data_classification);
    ADD_TEST(test_dtls13_client_keyupdate_app_data_classification);
    ADD_ALL_TESTS(test_dtls13_pending_write_completes_before_reciprocal_keyupdate, 2);
    ADD_ALL_TESTS(test_dtls13_reciprocal_keyupdate_waits_for_pending_install, 8);
    ADD_ALL_TESTS(test_dtls13_overlapping_keyupdate_before_app_data, 2);
    ADD_ALL_TESTS(test_dtls13_buffered_app_data_across_epochs, 2);
#endif
#if !defined(OPENSSL_NO_DTLS1_3) && !defined(OPENSSL_NO_SOCK)
    ADD_TEST(test_urxe_multi_record_no_premature_release);
    ADD_TEST(test_urxe_discarded_record_releases_before_next_fetch);
    ADD_TEST(test_urxe_teardown_forwards_undrained_bytes);
    ADD_TEST(test_urxe_retained_epoch_forwards_unread_record);
    ADD_TEST(test_urxe_unread_record_pending);
#endif
    return 1;
}

void cleanup_tests(void)
{
    bio_s_maybe_retry_free();
}
