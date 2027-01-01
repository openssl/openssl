/*
 * Copyright 2022-2025 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/ssl.h>
#include "helpers/quictestlib.h"
#include "internal/quic_error.h"
#include "internal/quic_pmtud.h"
#include "testutil.h"

static char *cert = NULL;
static char *privkey = NULL;

/*
 * Basic test that just creates a connection and sends some data without any
 * faults injected.
 */
static int test_basic(void)
{
    int testresult = 0;
    SSL_CTX *cctx = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL *cssl = NULL, *listener = NULL, *sconn = NULL;
    char *msg = "Hello World!";
    size_t msglen = strlen(msg);
    unsigned char buf[80];
    size_t bytesread;

    if (!TEST_ptr(cctx))
        goto err;

    if (!TEST_true(qtest_create_quic_objects_ex(NULL, cctx, NULL, cert, privkey,
            0, &listener, &cssl, NULL, NULL)))
        goto err;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, cssl, &sconn)))
        goto err;

    if (!TEST_int_eq(SSL_write(cssl, msg, (int)msglen), (int)msglen))
        goto err;

    if (!TEST_true(SSL_read_ex(sconn, buf, sizeof(buf), &bytesread)))
        goto err;

    /*
     * We assume the entire message is read from the server in one go. In
     * theory this could get fragmented but its a small message so we assume
     * not.
     */
    if (!TEST_mem_eq(msg, msglen, buf, bytesread))
        goto err;

    testresult = 1;
err:
    SSL_free(cssl);
    SSL_free(sconn);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that adding an unknown frame type is handled correctly
 */
static int add_unknown_frame_cb(QTEST_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len, void *cbarg)
{
    static size_t done = 0;
    /*
     * There are no "reserved" frame types which are definitately safe for us
     * to use for testing purposes - but we just use the highest possible
     * value (8 byte length integer) and with no payload bytes
     */
    unsigned char unknown_frame[] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };

    /* We only ever add the unknown frame to one packet */
    if (done++)
        return 1;

    return qtest_fault_prepend_frame(fault, unknown_frame,
        sizeof(unknown_frame));
}

static int test_unknown_frame(void)
{
    int testresult = 0, ret;
    SSL_CTX *cctx = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL *cssl = NULL, *listener = NULL, *sconn = NULL, *sstream = NULL;
    char *msg = "Hello World!";
    size_t msglen = strlen(msg);
    unsigned char buf[80];
    size_t byteswritten;
    QTEST_FAULT *fault = NULL;

    if (!TEST_ptr(cctx))
        goto err;

    if (!TEST_true(qtest_create_quic_objects_ex(NULL, cctx, NULL, cert, privkey,
            0, &listener, &cssl, &fault, NULL)))
        goto err;

    if (!TEST_true(qtest_create_quic_connection_ssl(listener, cssl, &sconn)))
        goto err;

    /*
     * Write a message from the server to the client and add an unknown frame
     * type
     */
    if (!TEST_true(qtest_fault_set_packet_plain_listener(fault,
            add_unknown_frame_cb,
            NULL)))
        goto err;

    if (!TEST_ptr(sstream = SSL_new_stream(sconn, 0))
        || !TEST_uint64_t_eq(SSL_get_stream_id(sstream), 1))
        goto err;

    if (!TEST_true(SSL_write_ex(sstream, msg, msglen, &byteswritten)))
        goto err;

    if (!TEST_size_t_eq(msglen, byteswritten))
        goto err;

    if (!TEST_true(SSL_handle_events(cssl)))
        goto err;

    if (!TEST_int_le(ret = SSL_read(cssl, buf, sizeof(buf)), 0))
        goto err;

    if (!TEST_int_eq(SSL_get_error(cssl, ret), SSL_ERROR_SSL))
        goto err;

    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_error()),
            SSL_R_QUIC_PROTOCOL_ERROR))
        goto err;

    if (!TEST_true(qtest_check_server_transport_err_ssl(sconn,
            OSSL_QUIC_ERR_FRAME_ENCODING_ERROR)))
        goto err;

    testresult = 1;
err:
    qtest_fault_free(fault);
    SSL_free(cssl);
    SSL_free(sstream);
    SSL_free(sconn);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that a server that fails to provide transport params cannot be
 * connected to.
 */
static int drop_extensions_cb(QTEST_FAULT *fault,
    QTEST_ENCRYPTED_EXTENSIONS *ee,
    size_t eelen, void *encextcbarg)
{
    int *ext = (int *)encextcbarg;

    if (!qtest_fault_delete_extension(fault, *ext, ee->extensions,
            &ee->extensionslen, NULL))
        return 0;

    return 1;
}

static int test_drop_extensions(int idx)
{
    int testresult = 0;
    SSL_CTX *cctx = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL *cssl = NULL, *listener = NULL, *sconn = NULL;
    QTEST_FAULT *fault = NULL;
    int ext, err;

    if (!TEST_ptr(cctx))
        goto err;

    if (!TEST_true(qtest_create_quic_objects_ex(NULL, cctx, NULL, cert, privkey,
            0, &listener, &cssl, &fault, NULL)))
        goto err;

    if (idx == 0) {
        ext = TLSEXT_TYPE_quic_transport_parameters;
        err = OSSL_QUIC_ERR_CRYPTO_MISSING_EXT;
    } else {
        ext = TLSEXT_TYPE_application_layer_protocol_negotiation;
        err = OSSL_QUIC_ERR_CRYPTO_NO_APP_PROTO;
    }

    if (!TEST_true(qtest_fault_set_hand_enc_ext_listener(fault,
            drop_extensions_cb,
            &ext)))
        goto err;

    /*
     * We expect the connection to fail because the server failed to provide
     * transport parameters
     */
    if (!TEST_false(qtest_create_quic_connection_ssl(listener, cssl, &sconn)))
        goto err;

    if (!TEST_true(qtest_check_server_transport_err_ssl(sconn, err)))
        goto err;

    testresult = 1;
err:
    qtest_fault_free(fault);
    SSL_free(cssl);
    SSL_free(sconn);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that corrupted packets/datagrams are dropped and retransmitted
 */
static int docorrupt = 0;

static int on_packet_cipher_cb(QTEST_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len, void *cbarg)
{
    if (!docorrupt || len == 0)
        return 1;

    buf[(size_t)test_random() % len] ^= 0xff;
    docorrupt = 0;

    return 1;
}

static int on_datagram_cb(QTEST_FAULT *fault, BIO_MSG *m, size_t stride,
    void *cbarg)
{
    if (!docorrupt || m->data_len == 0)
        return 1;

    if (!qtest_fault_resize_datagram(fault, m->data_len - 1))
        return 1;

    docorrupt = 0;

    return 1;
}

/*
 * Test 1: Corrupt by flipping bits in an encrypted packet
 * Test 2: Corrupt by truncating an entire datagram
 */
static int test_corrupted_data(int idx)
{
    QTEST_FAULT *fault = NULL;
    int testresult = 0;
    SSL_CTX *cctx = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL *cssl = NULL, *listener = NULL, *sconn = NULL, *sstream = NULL;
    char *msg = "Hello World!";
    size_t msglen = strlen(msg);
    unsigned char buf[80];
    size_t bytesread, byteswritten;

    if (!TEST_ptr(cctx))
        goto err;

    if (!TEST_true(qtest_create_quic_objects_ex(NULL, cctx, NULL, cert, privkey,
            QTEST_FLAG_FAKE_TIME, &listener,
            &cssl, &fault, NULL)))
        goto err;

    if (idx == 0) {
        /* Listen for encrypted packets being sent */
        if (!TEST_true(qtest_fault_set_packet_cipher_listener(fault,
                on_packet_cipher_cb,
                NULL)))
            goto err;
    } else {
        /* Listen for datagrams being sent */
        if (!TEST_true(qtest_fault_set_datagram_listener(fault,
                on_datagram_cb,
                NULL)))
            goto err;
    }
    if (!TEST_true(qtest_create_quic_connection_ssl(listener, cssl, &sconn)))
        goto err;

    /* Corrupt the next server packet*/
    docorrupt = 1;

    if (!TEST_ptr(sstream = SSL_new_stream(sconn, 0))
        || !TEST_uint64_t_eq(SSL_get_stream_id(sstream), 1))
        goto err;

    /*
     * Send first 5 bytes of message. This will get corrupted and is treated as
     * "lost"
     */
    if (!TEST_true(SSL_write_ex(sstream, msg, 5, &byteswritten)))
        goto err;

    if (!TEST_size_t_eq(byteswritten, 5))
        goto err;

    /*
     * Introduce a small delay so that the above packet has time to be detected
     * as lost. Loss detection times are based on RTT which should be very
     * fast for us since there isn't really a network. The loss delay timer is
     * always at least 1ms though. We skip forward 100ms
     */
    qtest_add_time(100);

    /* Send rest of message */
    if (!TEST_true(SSL_write_ex(sstream, msg + 5, msglen - 5, &byteswritten)))
        goto err;

    if (!TEST_size_t_eq(byteswritten, msglen - 5))
        goto err;

    /*
     * Receive the corrupted packet. This should get dropped and is effectively
     * "lost". We also process the second packet which should be decrypted
     * successfully. Therefore we ack the frames in it
     */
    if (!TEST_true(SSL_handle_events(cssl)))
        goto err;

    /*
     * Process the ack. Detect that the first part of the message must have
     * been lost due to the time elapsed since it was sent and resend it
     */
    if (!TEST_true(SSL_handle_events(sconn)))
        goto err;

    /* Receive and process the newly arrived message data resend */
    if (!TEST_true(SSL_handle_events(cssl)))
        goto err;

    /* The whole message should now have arrived */
    if (!TEST_true(SSL_read_ex(cssl, buf, sizeof(buf), &bytesread)))
        goto err;

    if (!TEST_mem_eq(msg, msglen, buf, bytesread))
        goto err;

    /*
     * If the test was successful then we corrupted exactly one packet and
     * docorrupt was reset
     */
    if (!TEST_false(docorrupt))
        goto err;

    testresult = 1;
err:
    qtest_fault_free(fault);
    SSL_free(cssl);
    SSL_free(sstream);
    SSL_free(sconn);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Path MTU discovery. The datagrams of the server take a path which drops
 * those larger than limit bytes, or none for 0, to a client which takes
 * datagrams of up to client_max bytes (max_udp_payload_size), or 0 for the
 * default of 1200. Once the server has sent much data, its datagrams are as
 * large as the path and the client allow, less at most QUIC_PMTUD_SEARCH_STEP
 * and the overhead of the frames, and the data arrives whole.
 */
static const struct {
    size_t limit, client_max;
} pmtud_paths[] = {
    /* A datagram BIO pair carries 1472 bytes, more than the largest probe. */
    { 0, 1472 },
    { 1350, 1472 },
    { 1250, 1472 },
    { 0, 1300 },
    { 0, 0 },
};
static size_t pmtud_limit, pmtud_largest, pmtud_full, pmtud_full_count;

static int on_datagram_pmtud_cb(QTEST_FAULT *fault, BIO_MSG *m, size_t stride,
    void *cbarg)
{
    if (pmtud_limit != 0 && m->data_len > pmtud_limit)
        /* Too short to hold a packet, so the client drops it. */
        return qtest_fault_resize_datagram(fault, 1);

    if (m->data_len > pmtud_largest)
        pmtud_largest = m->data_len;
    if (m->data_len >= pmtud_full)
        ++pmtud_full_count;

    return 1;
}

/* Sends len bytes of msg from the server to the client, which must get them whole. */
static int pmtud_transfer(SSL *sconn, SSL *sstream, SSL *cssl,
    const unsigned char *msg, unsigned char *buf, size_t len)
{
    size_t sent = 0, received = 0, n, i;

    for (i = 0; i < 100000 && received < len; ++i) {
        if (sent < len) {
            if (SSL_write_ex(sstream, msg + sent, len - sent, &n))
                sent += n;
            else if (!TEST_int_eq(SSL_get_error(sstream, 0),
                         SSL_ERROR_WANT_WRITE))
                return 0;
        }

        if (!TEST_true(SSL_handle_events(sconn)))
            return 0;
        qtest_add_time(1);

        if (SSL_read_ex(cssl, buf + received, len - received, &n))
            received += n;
        else if (!TEST_int_eq(SSL_get_error(cssl, 0), SSL_ERROR_WANT_READ))
            return 0;
    }

    return TEST_mem_eq(msg, len, buf, received);
}

/* Lets the connection run with no data for a second. */
static int pmtud_idle(SSL *sconn, SSL *sstream, SSL *cssl)
{
    size_t i;

    for (i = 0; i < 1000; ++i) {
        if (!TEST_true(SSL_handle_events(sconn)))
            return 0;
        qtest_add_time(1);
        if (!TEST_true(SSL_handle_events(cssl)))
            return 0;
    }

    return 1;
}

static int test_pmtud(int idx)
{
    QTEST_FAULT *fault = NULL;
    SSL_CTX *cctx = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL *cssl = NULL, *listener = NULL, *sconn = NULL, *sstream = NULL;
    unsigned char *msg = NULL, *buf = NULL;
    size_t msglen = 1024 * 1024, i, max;
    int testresult = 0;

    pmtud_limit = pmtud_paths[idx].limit;
    max = QUIC_PMTUD_DEFAULT_MAX;
    if (pmtud_limit != 0 && pmtud_limit < max)
        max = pmtud_limit;
    if (pmtud_paths[idx].client_max == 0)
        max = QUIC_MIN_INITIAL_DGRAM_LEN;
    else if (pmtud_paths[idx].client_max < max)
        max = pmtud_paths[idx].client_max;
    pmtud_full = max - QUIC_PMTUD_SEARCH_STEP - 16;

    if (!TEST_ptr(cctx)
        || !TEST_ptr(msg = OPENSSL_malloc(msglen))
        || !TEST_ptr(buf = OPENSSL_malloc(msglen)))
        goto err;

    for (i = 0; i < msglen; ++i)
        msg[i] = (unsigned char)(i * 7 + i / 251);

    if (!TEST_true(qtest_create_quic_objects_ex(NULL, cctx, NULL, cert, privkey,
            QTEST_FLAG_FAKE_TIME, &listener,
            &cssl, &fault, NULL))
        || (pmtud_paths[idx].client_max != 0
            && !TEST_true(SSL_set_value_uint(cssl, SSL_VALUE_CLASS_FEATURE_REQUEST,
                SSL_VALUE_QUIC_UDP_PAYLOAD_SIZE_MAX,
                pmtud_paths[idx].client_max)))
        || !TEST_true(qtest_fault_set_datagram_listener(fault,
            on_datagram_pmtud_cb, NULL))
        || !TEST_true(qtest_create_quic_connection_ssl(listener, cssl, &sconn))
        || !TEST_ptr(sstream = SSL_new_stream(sconn, 0)))
        goto err;

    /*
     * The search takes a round trip for each probe, and the data in flight
     * doubles with each one in slow start: send much data, then let the last
     * probes finish with none, then look at the datagrams of more data.
     */
    if (!pmtud_transfer(sconn, sstream, cssl, msg, buf, msglen)
        || !pmtud_idle(sconn, sstream, cssl))
        goto err;

    pmtud_largest = 0;
    pmtud_full_count = 0;
    if (!pmtud_transfer(sconn, sstream, cssl, msg, buf, msglen / 4)
        || !TEST_size_t_le(pmtud_largest, max)
        || !TEST_size_t_ge(pmtud_full_count, 50))
        goto err;

    testresult = 1;
err:
    qtest_fault_free(fault);
    SSL_free(cssl);
    SSL_free(sstream);
    SSL_free(sconn);
    SSL_free(listener);
    SSL_CTX_free(cctx);
    OPENSSL_free(msg);
    OPENSSL_free(buf);
    return testresult;
}

OPT_TEST_DECLARE_USAGE("certsdir\n")

int setup_tests(void)
{
    char *certsdir = NULL;

    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(certsdir = test_get_argument(0)))
        return 0;

    cert = test_mk_file_path(certsdir, "servercert.pem");
    if (cert == NULL)
        goto err;

    privkey = test_mk_file_path(certsdir, "serverkey.pem");
    if (privkey == NULL)
        goto err;

    ADD_TEST(test_basic);
    ADD_TEST(test_unknown_frame);
    ADD_ALL_TESTS(test_drop_extensions, 2);
    ADD_ALL_TESTS(test_corrupted_data, 2);
    ADD_ALL_TESTS(test_pmtud, OSSL_NELEM(pmtud_paths));

    return 1;

err:
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    return 0;
}

void cleanup_tests(void)
{
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
}
