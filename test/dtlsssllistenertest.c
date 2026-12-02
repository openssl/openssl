/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

/*
 * Tests for SSL_new_listener() API for DTLS.
 *
 * This test file covers the new DTLS SSL Listener API:
 *   - SSL_new_listener()
 *   - SSL_is_listener()
 *   - SSL_get0_listener()
 *   - SSL_listen()
 *   - SSL_accept_connection()
 *   - SSL_get_accept_connection_queue_len()
 *   - SSL_poll()
 */

#include <errno.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/conf.h>
#include "internal/time.h"
#include "internal/sockets.h"
#include "internal/dgram_demux.h"
#include "internal/dtls_record_rx.h"
#include "internal/ssl_unwrap.h"
#include "internal/quic_ssl.h"
#include "internal/quic_port.h"
#include "helpers/ssltestlib.h"
#include "testutil.h"
#include "../ssl/ssl_local.h"

#if defined(_AIX) && !defined(__64BIT__)
#undef revents
#undef events
#endif
static char *cert = NULL;
static char *privkey = NULL;

/*
 * Fake time support for timeout testing.
 * timeout_test_fake_time holds the simulated current time, and
 * timeout_test_now_cb is passed to the listener to override its time source.
 */
static OSSL_TIME timeout_test_fake_time;

static OSSL_TIME timeout_test_now_cb(void *arg)
{
    return timeout_test_fake_time;
}

/*
 * Helper function that waits for data using SSL_poll and then reads.
 * Uses SSL_poll() to wait for data since server connections from a listener
 * don't have their own socket fd.
 *
 * This function retries in a loop because SSL_poll() may report data is
 * available (based on the URXE queue having encrypted records) but SSL_read_ex()
 * may return SSL_ERROR_WANT_READ if those records don't yet constitute a
 * complete application data message. The retry loop allows the
 * demux to pump additional packets and complete the message.
 */
#define DTLS_READ_TIMEOUT_SEC 2
#define DTLS_READ_MAX_RETRIES 10

static int dtls_read_with_retry(SSL *ssl, void *buf, size_t bufsize,
    size_t *readbytes)
{
    SSL_POLL_ITEM item;
    struct timeval timeout;
    size_t result_count;
    int ret, err, retries;

    item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    item.desc.value.ssl = ssl;
    item.events = SSL_POLL_EVENT_R;
    item.revents = 0;

    timeout.tv_sec = DTLS_READ_TIMEOUT_SEC;
    timeout.tv_usec = 0;

    for (retries = 0; retries < DTLS_READ_MAX_RETRIES; retries++) {
        item.revents = 0;
        if (!SSL_poll(&item, 1, sizeof(item), &timeout, 0, &result_count)) {
            TEST_error("SSL_poll failed");
            return 0;
        }

        /* No data yet or not read-ready, continue polling */
        if (result_count == 0 || (item.revents & SSL_POLL_EVENT_R) == 0)
            continue;

        ret = SSL_read_ex(ssl, buf, bufsize, readbytes);
        if (ret == 1)
            return 1;

        err = SSL_get_error(ssl, ret);
        if (err != SSL_ERROR_WANT_READ) {
            TEST_error("SSL_read_ex failed with error %d", err);
            return 0;
        }
        /* SSL_ERROR_WANT_READ: retry the poll/read cycle */
    }

    TEST_error("dtls_read_with_retry exhausted retries");
    return 0;
}

/*
 * Helper to create a DTLS or QUIC listener with a real UDP socket.
 *
 * This sets up:
 *   - Server UDP socket bound to loopback with ephemeral port
 *   - Listener of the type selected by sctx, with SSL_listen() called
 *
 * Returns 1 on success, 0 on failure.
 * On success, caller is responsible for cleanup using the returned pointers/fds.
 */
static int create_udp_listener_unconfigured(SSL_CTX *sctx, uint64_t listener_flags,
    SSL **listener, BIO_ADDR **server_addr, int *server_fd)
{
    BIO *listener_bio = NULL;
    struct in_addr ina;
    union BIO_sock_info_u info;
    int ret = 0;

    *listener = NULL;
    *server_addr = NULL;
    *server_fd = -1;

    ina.s_addr = htonl(INADDR_LOOPBACK);

    /* Create and bind server UDP socket */
    *server_fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(*server_fd, 0))
        goto err;

    if (!TEST_true(BIO_socket_nbio(*server_fd, 1)))
        goto err;

    *server_addr = BIO_ADDR_new();
    if (!TEST_ptr(*server_addr))
        goto err;

    if (!TEST_true(BIO_ADDR_rawmake(*server_addr, AF_INET, &ina, sizeof(ina), 0)))
        goto err;

    if (!TEST_true(BIO_bind(*server_fd, *server_addr, 0)))
        goto err;

    /* Get the actual bound address (with assigned port) */
    info.addr = *server_addr;
    if (!TEST_true(BIO_sock_info(*server_fd, BIO_SOCK_INFO_ADDRESS, &info)))
        goto err;

    /* Create listener BIO and attach to listener */
    listener_bio = BIO_new_dgram(*server_fd, BIO_NOCLOSE);
    if (!TEST_ptr(listener_bio))
        goto err;

    if (!TEST_ptr(*listener = SSL_new_listener(sctx, listener_flags)))
        goto err;

    SSL_set_bio(*listener, listener_bio, listener_bio);
    listener_bio = NULL;

    /* Start listening */
    if (!TEST_int_eq(SSL_listen(*listener), 1))
        goto err;

    ret = 1;

err:
    BIO_free(listener_bio);
    if (ret == 0) {
        SSL_free(*listener);
        BIO_ADDR_free(*server_addr);
        if (*server_fd >= 0)
            BIO_closesocket(*server_fd);
        *listener = NULL;
        *server_addr = NULL;
        *server_fd = -1;
    }
    return ret;
}

/*
 * As create_udp_listener_unconfigured(), but also opts out of blocking mode.
 *
 * These tests drive both ends of a handshake from a single thread, so the server
 * side must not block: a blocking read would wait for a client which only this
 * thread can advance. A listener is blocking by default, so opt out here rather
 * than in each test, and note that connections accepted from it inherit this.
 *
 * A test which needs to observe the default, or to exercise blocking mode, should
 * use create_udp_listener_unconfigured() and configure what it needs.
 */
static int create_udp_listener(SSL_CTX *sctx, uint64_t listener_flags,
    SSL **listener, BIO_ADDR **server_addr, int *server_fd)
{
    if (!create_udp_listener_unconfigured(sctx, listener_flags, listener,
            server_addr, server_fd))
        return 0;

    if (!TEST_true(SSL_set_blocking_mode(*listener, 0))) {
        SSL_free(*listener);
        BIO_ADDR_free(*server_addr);
        if (*server_fd >= 0)
            BIO_closesocket(*server_fd);
        *listener = NULL;
        *server_addr = NULL;
        *server_fd = -1;
        return 0;
    }

    return 1;
}

/*
 * Helper to create a DTLS client connected to a server address.
 *
 * This sets up:
 *   - Client UDP socket
 *   - Client SSL connected to the server address
 *
 * Returns 1 on success, 0 on failure.
 * On success, caller is responsible for cleanup using the returned pointers/fds.
 */
static int create_dtls_client_for_addr(SSL_CTX *cctx, const BIO_ADDR *server_addr,
    SSL **clientssl, int *client_fd)
{
    BIO *c_bio = NULL;
    int ret = 0;

    *clientssl = NULL;
    *client_fd = -1;

    /* Create client UDP socket */
    *client_fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(*client_fd, 0))
        goto err;

    if (!TEST_true(BIO_socket_nbio(*client_fd, 1)))
        goto err;

    c_bio = BIO_new_dgram(*client_fd, BIO_NOCLOSE);
    if (!TEST_ptr(c_bio))
        goto err;

    if (!TEST_true(BIO_dgram_set_peer(c_bio, server_addr)))
        goto err;

    /* Create client SSL and attach BIO */
    if (!TEST_ptr(*clientssl = SSL_new(cctx)))
        goto err;

    SSL_set_bio(*clientssl, c_bio, c_bio);
    c_bio = NULL;

    ret = 1;

err:
    BIO_free(c_bio);
    if (ret == 0) {
        SSL_free(*clientssl);
        if (*client_fd >= 0)
            BIO_closesocket(*client_fd);
        *clientssl = NULL;
        *client_fd = -1;
    }
    return ret;
}

#ifndef OPENSSL_NO_DTLS1_3
/*
 * Helper to create a DTLS client with a bound local address.
 *
 * Similar to create_dtls_client_for_addr but also binds to an ephemeral
 * local port so the client can be identified by its source address.
 * This is useful for tests that need to match accepted server connections
 * back to their corresponding clients.
 *
 * Returns 1 on success, 0 on failure.
 * On success, caller is responsible for cleanup using the returned pointers/fds.
 * The local_addr will be filled with the actual bound address (including port).
 */
static int create_dtls_client_bound(SSL_CTX *cctx, const BIO_ADDR *server_addr,
    SSL **clientssl, int *client_fd, BIO_ADDR *local_addr)
{
    BIO *c_bio = NULL;
    struct in_addr ina;
    union BIO_sock_info_u info;
    int ret = 0;

    *clientssl = NULL;
    *client_fd = -1;

    ina.s_addr = htonl(INADDR_LOOPBACK);

    /* Create client UDP socket */
    *client_fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(*client_fd, 0))
        goto err;

    if (!TEST_true(BIO_socket_nbio(*client_fd, 1)))
        goto err;

    /* Bind to ephemeral port so we can identify this client later */
    if (!TEST_true(BIO_ADDR_rawmake(local_addr, AF_INET, &ina, sizeof(ina), 0)))
        goto err;

    if (!TEST_true(BIO_bind(*client_fd, local_addr, 0)))
        goto err;

    /* Get the actual assigned port */
    info.addr = local_addr;
    if (!TEST_true(BIO_sock_info(*client_fd, BIO_SOCK_INFO_ADDRESS, &info)))
        goto err;

    c_bio = BIO_new_dgram(*client_fd, BIO_NOCLOSE);
    if (!TEST_ptr(c_bio))
        goto err;

    if (!TEST_true(BIO_dgram_set_peer(c_bio, server_addr)))
        goto err;

    /* Create client SSL and attach BIO */
    if (!TEST_ptr(*clientssl = SSL_new(cctx)))
        goto err;

    SSL_set_bio(*clientssl, c_bio, c_bio);
    c_bio = NULL;

    ret = 1;

err:
    BIO_free(c_bio);
    if (ret == 0) {
        SSL_free(*clientssl);
        if (*client_fd >= 0)
            BIO_closesocket(*client_fd);
        *clientssl = NULL;
        *client_fd = -1;
    }
    return ret;
}
#endif /* OPENSSL_NO_DTLS1_3 */

/*
 * Helper to create a DTLS listener and client using memory BIOs.
 *
 * This uses BIO_new_bio_dgram_pair() to create a connected pair of dgram BIOs
 * for in-memory testing without real sockets.
 */
static int create_dtls_listener_and_client_mem(SSL_CTX *sctx, SSL_CTX *cctx,
    uint64_t listener_flags,
    SSL **listener, SSL **clientssl,
    BIO_ADDR **client_addr)
{
    BIO *server_bio = NULL, *client_bio = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO_ADDR *client_local_addr = NULL;
    struct in_addr ina;
    int ret = 0;
    int bio_caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR;

    *listener = NULL;
    *clientssl = NULL;
    *client_addr = NULL;

    /* Create dgram BIO pair for in-memory communication */
    if (!TEST_int_eq(BIO_new_bio_dgram_pair(&server_bio, 0, &client_bio, 0), 1))
        goto err;

    /* Set capabilities on both BIOs to support addressed mode */
    if (!TEST_true(BIO_dgram_set_caps(server_bio, bio_caps))
        || !TEST_true(BIO_dgram_set_caps(client_bio, bio_caps)))
        goto err;

    ina.s_addr = htonl(INADDR_LOOPBACK);

    /* Create and set server's local address (127.0.0.1:54321) */
    if (!TEST_ptr(server_addr = BIO_ADDR_new()))
        goto err;
    if (!TEST_true(BIO_ADDR_rawmake(server_addr, AF_INET, &ina,
            sizeof(ina), htons(54321))))
        goto err;
    if (!TEST_int_eq(BIO_dgram_set0_local_addr(server_bio, server_addr), 1))
        goto err;
    server_addr = NULL; /* ownership transferred */

    /* Create and set client's local address (127.0.0.1:12345) */
    if (!TEST_ptr(client_local_addr = BIO_ADDR_new()))
        goto err;
    if (!TEST_true(BIO_ADDR_rawmake(client_local_addr, AF_INET, &ina,
            sizeof(ina), htons(12345))))
        goto err;
    if (!TEST_int_eq(BIO_dgram_set0_local_addr(client_bio, client_local_addr), 1))
        goto err;
    client_local_addr = NULL; /* ownership transferred */

    /* Create the listener and attach the server BIO */
    if (!TEST_ptr(*listener = SSL_new_listener(sctx, listener_flags)))
        goto err;

    SSL_set_bio(*listener, server_bio, server_bio);
    server_bio = NULL; /* ownership transferred */

    /* Start listening */
    if (!TEST_int_eq(SSL_listen(*listener), 1))
        goto err;

    /* Create client SSL */
    if (!TEST_ptr(*clientssl = SSL_new(cctx)))
        goto err;

    /*
     * NOTE: For regular DTLS clients with dgram pair BIOs, we do NOT call
     * SSL_set1_initial_peer_addr(). That function is for listener-created
     * connections. For dgram pairs, the BIOs are already connected and
     * BIO_write() will work without an explicit peer address.
     */

    /* Attach the client BIO */
    SSL_set_bio(*clientssl, client_bio, client_bio);
    client_bio = NULL; /* ownership transferred */

    /* Create the returned client_addr for the caller */
    if (!TEST_ptr(*client_addr = BIO_ADDR_new()))
        goto err;
    if (!TEST_true(BIO_ADDR_rawmake(*client_addr, AF_INET, &ina,
            sizeof(ina), htons(12345))))
        goto err;

    ret = 1;

err:
    BIO_free(server_bio);
    BIO_free(client_bio);
    BIO_ADDR_free(server_addr);
    BIO_ADDR_free(client_local_addr);
    if (ret == 0) {
        SSL_free(*listener);
        SSL_free(*clientssl);
        BIO_ADDR_free(*client_addr);
        *listener = NULL;
        *clientssl = NULL;
        *client_addr = NULL;
    }
    return ret;
}

/*
 * Test SSL_new_listener for DTLS.
 * Verifies that a DTLS listener can be created from a DTLS context.
 */
static int test_dtls_new_listener(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    /* Create a DTLS listener */
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;
    /* Verify the listener is valid */
    if (!TEST_true(SSL_is_dtls(listener)))
        goto err;
    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test BIO management for DTLS listener.
 * Tests SSL_set0_rbio, SSL_set0_wbio, SSL_get_rbio, SSL_get_wbio, and SSL_set_bio.
 */
static int test_dtls_listener_bio(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    BIO *bio = NULL;
    BIO *bio2 = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    /* Initially, there should be no BIO */
    if (!TEST_ptr_null(SSL_get_rbio(listener))
        || !TEST_ptr_null(SSL_get_wbio(listener)))
        goto err;

    /* Test SSL_set0_rbio/SSL_get_rbio */
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem())))
        goto err;
    SSL_set0_rbio(listener, bio);
    if (!TEST_ptr_eq(SSL_get_rbio(listener), bio))
        goto err;
    /* bio is now owned by listener, will be freed by SSL_free */

    /* Test SSL_set0_wbio/SSL_get_wbio */
    if (!TEST_ptr(bio2 = BIO_new(BIO_s_mem())))
        goto err;
    SSL_set0_wbio(listener, bio2);
    if (!TEST_ptr_eq(SSL_get_wbio(listener), bio2))
        goto err;
    /* bio2 is now owned by listener, will be freed by SSL_free */

    /* Clear pointers since ownership transferred - SSL_free will clean up */
    bio = NULL;
    bio2 = NULL;

    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    BIO_free(bio);
    BIO_free(bio2);
    return success;
}

/*
 * Test SSL_new_listener with DTLS 1.2 only context.
 * Verifies that listeners work with DTLS 1.2.
 */
#ifndef OPENSSL_NO_DTLS1_2
static int test_dtls_new_listener_dtls12(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION))
        || !TEST_true(SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION)))
        goto err;

    /* Create a DTLS listener */
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    /* Verify the listener is valid */
    if (!TEST_true(SSL_is_dtls(listener)))
        goto err;

    if (!TEST_true(SSL_is_listener(listener)))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}
#endif /* OPENSSL_NO_DTLS1_2 */

/*
 * Test SSL_get0_listener and SSL_is_listener on a non-listener DTLS SSL object.
 */
static int test_dtls_get0_listener_non_dtls_listener(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    /* Create a DTLS connection object */
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;
    /* A normal DTLS connection has no associated listener */
    if (!TEST_ptr_null(SSL_get0_listener(ssl)))
        goto err;
    /* And it is not itself a listener */
    if (!TEST_int_eq(SSL_is_listener(ssl), 0))
        goto err;
    success = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_get0_listener and SSL_is_listener on a DTLS_LISTENER object.
 */
static int test_dtls_get0_listener_listener(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    /* Create a DTLS listener */
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;
    /* The listener should identify itself as the listener */
    if (!TEST_ptr_eq(SSL_get0_listener(listener), listener))
        goto err;
    /* And SSL_is_listener should confirm it */
    if (!TEST_int_eq(SSL_is_listener(listener), 1))
        goto err;
    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_listen on a DTLS_LISTENER object.
 * The first call should set listening=1 and return 1.
 */
static int test_dtls_listen_basic(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;
    /* SSL_listen on a fresh listener must succeed */
    if (!TEST_int_eq(SSL_listen(listener), 1))
        goto err;
    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test that SSL_listen returns 0 when given a normal DTLS Connection
 */
static int test_dtls_listen_wrong_type(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    if (!TEST_int_eq(SSL_listen(ssl), 0))
        goto err;
    success = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_accept_connection with a non-listener DTLS SSL object.
 */
static int test_dtls_accept_connection_wrong_type(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;
    /* IS_DTLS routes to ossl_dtls_accept_connection, which must reject this */
    if (!TEST_ptr_null(SSL_accept_connection(ssl, SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto err;
    success = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_accept_connection on an empty queue with NO_BLOCK.
 * No connections have been queued, so NULL must be returned immediately.
 */
static int test_dtls_accept_connection_empty_no_block(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;
    /* Empty queue + NO_BLOCK -> NULL, no error */
    if (!TEST_ptr_null(SSL_accept_connection(listener,
            SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto err;
    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_get_accept_connection_queue_len with a non-listener DTLS object.
 * A plain SSL_CONNECTION must return 0.
 */
static int test_dtls_queue_len_wrong_type(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;
    if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(ssl), 0))
        goto err;
    success = 1;
err:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_get_accept_connection_queue_len on an empty listener.
 * A freshly created listener with no queued connections must return 0.
 */
static int test_dtls_queue_len_empty(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;
    if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 0))
        goto err;
    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_accept_connection with no net_bio and the
 * SSL_ACCEPT_CONNECTION_NO_BLOCK flag, so that the caller is not asking to
 * wait. The function must return NULL immediately without raising an error,
 * the absence of a BIO being indistinguishable from having nothing queued.
 */
static int test_dtls_accept_connection_no_bio_no_block(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    SSL *conn = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    /* No BIO has been set on the listener */

    ERR_clear_error();
    conn = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);

    /* Must return NULL - no connection available, no blocking */
    if (!TEST_ptr_null(conn))
        goto err;

    /*
     * With NO_BLOCK, returning NULL without an error is correct behavior.
     * it means "no connection available, try again later".
     * This is not an error condition, just an indication to poll/retry.
     */
    if (!TEST_int_eq((int)ERR_peek_error(), 0))
        goto err;

    success = 1;
err:
    SSL_free(conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_accept_connection with no net_bio and without the
 * SSL_ACCEPT_CONNECTION_NO_BLOCK flag, so that the caller is asking to wait.
 * When there is no BIO the function must return NULL and raise
 * SSL_R_BIO_NOT_SET rather than waiting, since nothing could ever arrive.
 */
static int test_dtls_accept_connection_no_bio_block(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    SSL *conn = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    /* No BIO has been set on the listener */

    ERR_clear_error();
    conn = SSL_accept_connection(listener, 0);

    /* Must return NULL */
    if (!TEST_ptr_null(conn))
        goto err;

    /* Must have raised SSL_R_BIO_NOT_SET */
    if (!TEST_int_eq((int)ERR_GET_REASON(ERR_peek_error()), SSL_R_BIO_NOT_SET))
        goto err;

    success = 1;
err:
    ERR_clear_error();
    SSL_free(conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

#ifndef OPENSSL_NO_DTLS1_3
/*
 * Test DTLS 1.3 connection WITH HelloRetryRequest (HRR).
 *
 * This test uses SSL_new_listener API to create a DTLS 1.3 server that
 * performs a HelloRetryRequest cookie exchange before the handshake completes.
 * The server is configured to always request a cookie via HRR using the
 * stateless cookie callbacks.
 *
 * Flow:
 *   1. Create SSL contexts for DTLS 1.3 only
 *   2. Create listener (address validation is on by default) and client using helper
 *   3. Drive connection loop: client SSL_connect() + poll listener for IC event
 *   4. SSL_accept_connection() returns server SSL after HRR cookie validation
 *   5. Complete handshake with create_ssl_connection()
 *   6. Verify DTLS 1.3 is negotiated
 *   7. Exchange bidirectional application data
 */
static int test_dtls13_connection_with_hrr(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    const char msg[] = "Hello DTLS 1.3 with HRR";
    const char reply[] = "Reply from server";
    char buf[64];
    size_t written, readbytes;
    int testresult = 0;
    int retc = -1, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    /* Both server and client restricted to DTLS 1.3 only */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* Create listener and client using memory BIO helper */
    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    /*
     * Drive the connection until SSL_accept_connection returns a server SSL.
     * We need to interleave client SSL_connect() calls with polling the listener
     * since both sides need to make progress for the HRR exchange to complete.
     */
    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("HRR cookie exchange loop did not converge");
            goto end;
        }

        /* Advance the client state machine */
        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        /* Poll the listener for incoming connection */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /*
     * SSL_accept_connection() returns after cookie validation but before the
     * handshake is complete. We need to finish the handshake ourselves.
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Confirm DTLS 1.3 was negotiated */
    if (!TEST_int_eq(SSL_version(serverssl), DTLS1_3_VERSION)
        || !TEST_int_eq(SSL_version(clientssl), DTLS1_3_VERSION))
        goto end;

    /* Exchange application data to verify the connection works */
    if (!TEST_true(SSL_write_ex(clientssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto end;

    /* Verify bidirectional: server sends, client receives */
    if (!TEST_true(SSL_write_ex(serverssl, reply, sizeof(reply), &written))
        || !TEST_size_t_eq(written, sizeof(reply)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(reply))
        || !TEST_mem_eq(buf, readbytes, reply, sizeof(reply)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test DTLS 1.3 connection WITHOUT HelloRetryRequest (no HRR).
 *
 * This test uses SSL_new_listener API with the SSL_LISTENER_FLAG_NO_VALIDATE
 * flag to skip the HRR cookie exchange. The connection is added to the accept
 * queue immediately after receiving the first ClientHello.
 *
 * Flow:
 *   1. Create SSL contexts for DTLS 1.3 only
 *   2. Create listener (with NO_VALIDATE flag) and client using helper
 *   3. Drive connection loop: client SSL_connect() + poll listener for IC event
 *   4. SSL_accept_connection() returns server SSL immediately after ClientHello
 *   5. Complete handshake with create_ssl_connection()
 *   6. Verify DTLS 1.3 is negotiated
 *   7. Exchange bidirectional application data
 */
static int test_dtls13_connection_without_hrr(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    const char msg[] = "Hello DTLS 1.3 without HRR";
    const char reply[] = "Reply from server";
    char buf[64];
    size_t written, readbytes;
    int testresult = 0;
    int retc = -1, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    /* Both server and client restricted to DTLS 1.3 only */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * Create listener and client using memory BIO helper.
     * Use NO_VALIDATE flag to skip HRR - server won't send HelloRetryRequest.
     */
    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    /*
     * Drive the connection until SSL_accept_connection returns a server SSL.
     * Without HRR (using SSL_LISTENER_FLAG_NO_VALIDATE), SSL_accept_connection
     * returns immediately after receiving the first ClientHello, but BEFORE the
     * handshake is complete. The application must finish the handshake.
     */
    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }

        /* Advance the client state machine */
        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        /* Poll the listener for incoming connection */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /*
     * SSL_accept_connection() returns after receiving ClientHello but before the
     * handshake is complete. We need to finish the handshake ourselves.
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Confirm DTLS 1.3 was negotiated */
    if (!TEST_int_eq(SSL_version(serverssl), DTLS1_3_VERSION)
        || !TEST_int_eq(SSL_version(clientssl), DTLS1_3_VERSION))
        goto end;

    /* Exchange application data to verify the connection works */
    if (!TEST_true(SSL_write_ex(clientssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto end;

    /* Verify bidirectional: server sends, client receives */
    if (!TEST_true(SSL_write_ex(serverssl, reply, sizeof(reply), &written))
        || !TEST_size_t_eq(written, sizeof(reply)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(reply))
        || !TEST_mem_eq(buf, readbytes, reply, sizeof(reply)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Unauthenticated epoch-0 application data received before ClientHello must
 * not survive the handshake and be delivered by SSL_read(). At this point
 * the connection's maximum version is DTLS 1.3, but its read record layer
 * still uses DTLS_ANY_VERSION with no cryptographic protection.
 */
static int test_dtls13_listener_epoch0_app_data(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *server = NULL, *client = NULL;
    BIO_ADDR *client_addr = NULL;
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
    int ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &client, &client_addr))
        || !TEST_true(SSL_set_blocking_mode(listener, 0)))
        goto end;

    SSL_set_connect_state(client);
    /* Bypass SSL_write(): these bytes have never been authenticated. */
    if (!TEST_int_eq(BIO_write(SSL_get_wbio(client), injected,
                         sizeof(injected)),
            sizeof(injected)))
        goto end;

    /*
     * NO_VALIDATE promotes the connection after driving the first datagram,
     * even if it was not a ClientHello. The datagram pair preserves the source
     * address, so the subsequent real client traffic reaches this same SSL.
     */
    if (!TEST_ptr(server = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_ptr_null(SSL_get_rbio(server)))
        goto end;

    /* No ClientHello has been sent yet; this must be an ordinary retry. */
    ret = SSL_accept(server);
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(server), TLS_ST_BEFORE))
        goto end;

    /*
     * Do not use create_ssl_connection(): its intermediate SSL_read() calls
     * could consume the injected bytes and fail before the handshake finishes.
     * Disabling those reads leaves the delivery assertion to this test.
     */
    if (!TEST_true(create_bare_ssl_connection(server, client,
            SSL_ERROR_NONE, 0, 0))
        || !TEST_true(SSL_is_init_finished(server))
        || !TEST_true(SSL_is_init_finished(client))
        || !TEST_int_eq(SSL_version(server), DTLS1_3_VERSION)
        || !TEST_int_eq(SSL_version(client), DTLS1_3_VERSION))
        goto end;

    /* Verify authenticated traffic in the other direction before the oracle. */
    if (!TEST_int_eq(SSL_write(server, reply, sizeof(reply)), sizeof(reply))
        || !TEST_int_eq(SSL_read(client, buf, sizeof(buf)), sizeof(reply))
        || !TEST_mem_eq(buf, sizeof(reply), reply, sizeof(reply)))
        goto end;

    /*
     * Both payloads have four bytes: accepting the injection fails the content
     * comparison (EVIL instead of GOOD), after a successful real handshake.
     */
    if (!TEST_int_eq(SSL_write(client, msg, sizeof(msg)), sizeof(msg))
        || !TEST_int_eq(SSL_read(server, buf, sizeof(buf)), sizeof(msg))
        || !TEST_mem_eq(buf, sizeof(msg), msg, sizeof(msg)))
        goto end;

    /* No injected bytes may remain queued behind the authenticated record. */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A connection accepted by a DTLS listener has no read BIO of its own --
 * dtls_listener_create_conn_ssl() (ssl/d1_lib.c) calls SSL_set0_rbio(ssl,
 * NULL), since such connections receive through the listener's shared demux
 * queue instead. This exercises the same KeyUpdate/buffered-application-data
 * race as test_dtls13_reciprocal_keyupdate_app_data_classification in
 * dtls13_internal_test.c, but over a listener-accepted connection: one
 * application datagram is queued immediately behind a KeyUpdate that
 * requests a response, and the accepted connection must classify that as an
 * ordinary SSL_ERROR_WANT_READ retry condition -- the same outcome as the
 * ordinary BIO-pair case -- even with no rbio of its own.
 *
 * Since the accepted connection has no rbio, the held datagram can't be
 * reinjected with a plain BIO_write() the way the ordinary test does: the
 * demux has no per-datagram address to route it by. It's drained from the
 * listener's shared rbio as raw bytes and reinjected via
 * ossl_dgram_demux_inject() instead, tagged with the client's address, after
 * first pumping the KeyUpdate itself into the connection's own queue so the
 * two land in the right order.
 */
static int test_dtls13_listener_keyupdate_app_data_classification(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *server = NULL, *client = NULL;
    SSL_CONNECTION *sc;
    BIO_ADDR *client_addr = NULL;
    unsigned char buf[2048], held[2048];
    int ret, held_len, testresult = 0;
    int retc, err_code, abortctr = 0;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set_num_tickets(sctx, 0)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &client, &client_addr)))
        goto end;

    /* Drive the connection until SSL_accept_connection returns the accepted server SSL. */
    SSL_set_connect_state(client);
    while (server == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }
        retc = SSL_connect(client);
        err_code = SSL_get_error(client, retc);
        if (retc <= 0 && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;
        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;
        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            server = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }
    if (!TEST_ptr(server)
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(server);

    /* The accepted connection receives through the listener's queue, not a BIO of its own. */
    if (!TEST_ptr_null(SSL_get_rbio(server)))
        goto end;

    /*
     * The client writes application data under the current epoch, then
     * requests a reciprocal KeyUpdate. Hold the application datagram back
     * so it can be delivered right after the KeyUpdate -- both sit in the
     * listener's shared rbio before the accepted connection reads either.
     */
    if (!TEST_int_eq(SSL_write(client, "ABCD", 4), 4))
        goto end;
    held_len = BIO_read(SSL_get_rbio(listener), held, sizeof(held));
    if (!TEST_int_gt(held_len, 0))
        goto end;

    if (!TEST_true(SSL_key_update(client, SSL_KEY_UPDATE_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(client);
    if (!TEST_int_eq(SSL_get_error(client, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The listener's rbio already has the KeyUpdate, still unpumped. Pump it
     * into the accepted connection's own queue first -- otherwise injecting
     * ABCD (below) would land ahead of it, since injection dispatches
     * synchronously instead of waiting its turn behind whatever is still
     * sitting in the raw network BIO.
     */
    if (!TEST_int_eq(ossl_dgram_demux_pump(sc->d1->rx->demux), DGRAM_DEMUX_PUMP_RES_OK))
        goto end;

    /*
     * Inject ABCD directly into the accepted connection's demux queue, tagged
     * with the client's address: a raw BIO_write on the listener's shared
     * rbio carries no per-datagram source-address metadata, so the demux has
     * no way to route it to this specific connection (it gets silently
     * dropped instead of landing in this connection's queue).
     */
    if (!TEST_true(ossl_dgram_demux_inject(sc->d1->rx->demux, held, held_len,
            client_addr, NULL)))
        goto end;

    /*
     * The call under test: it processes the KeyUpdate -- scheduling the
     * accepted connection's own reciprocal response -- then buffers the
     * application record that follows while the connection's rbio is NULL,
     * and sends the response before returning. This must report
     * SSL_ERROR_WANT_READ, same as the ordinary BIO-pair case.
     */
    ret = SSL_read(server, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(server, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(sc->d1->key_update_write_pending)
        || !TEST_false(SSL_is_init_finished(server)))
        goto end;

    testresult = 1;
end:
    SSL_free(server);
    SSL_free(client);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_2
/*
 * Test mixed DTLS versions: DTLS 1.2 with HVR and DTLS 1.3 with HRR.
 *
 * This test demonstrates that a single listener can handle both DTLS 1.2
 * and DTLS 1.3 clients, each using their appropriate cookie exchange mechanism:
 * - DTLS 1.2 clients use HelloVerifyRequest (HVR)
 * - DTLS 1.3 clients use HelloRetryRequest (HRR)
 *
 * The test:
 *   1. Creates a listener that supports both DTLS 1.2 and DTLS 1.3
 *   2. Connects a DTLS 1.2-only client with HVR exchange
 *   3. Connects a DTLS 1.3-only client with HRR exchange
 *   4. Verifies both connections negotiate the expected version
 *   5. Verifies data can be exchanged on both connections
 */
static int test_dtls_mixed_12_hvr_and_13_hrr(void)
{
    SSL_CTX *sctx = NULL;
    SSL_CTX *cctx_12 = NULL, *cctx_13 = NULL;
    SSL *listener = NULL;
    SSL *server_12 = NULL, *client_12 = NULL;
    SSL *server_13 = NULL, *client_13 = NULL;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1;
    int client_12_fd = -1, client_13_fd = -1;
    const char msg_12[] = "Hello DTLS 1.2";
    const char msg_13[] = "Hello DTLS 1.3";
    char buf[32];
    size_t written, readbytes;
    int testresult = 0;
    int retc, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr;

    /*
     * Create server context that supports both DTLS 1.2 and DTLS 1.3.
     * Note: We need to create separate client contexts for version pinning.
     */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_2_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx_12, cert, privkey)))
        goto end;

    /* Pin the first client context to DTLS 1.2 only */
    if (!TEST_true(SSL_CTX_set_max_proto_version(cctx_12, DTLS1_2_VERSION)))
        goto end;

    /* Create a second client context for DTLS 1.3 only */
    cctx_13 = SSL_CTX_new(DTLS_client_method());
    if (!TEST_ptr(cctx_13))
        goto end;
    if (!TEST_true(SSL_CTX_set_min_proto_version(cctx_13, DTLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_max_proto_version(cctx_13, DTLS1_3_VERSION)))
        goto end;

    /*
     * Create a DTLS listener with both HVR and HRR requirements.
     * This ensures DTLS 1.2 clients go through HVR and DTLS 1.3 clients
     * go through HRR cookie validation.
     */
    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /*
     * --- Phase 1: Connect DTLS 1.2 client with HVR ---
     */

    /* Create DTLS 1.2 client */
    if (!TEST_true(create_dtls_client_for_addr(cctx_12, server_addr,
            &client_12, &client_12_fd)))
        goto end;

    /* Drive the DTLS 1.2 connection with HVR exchange */
    retc = -1;
    abortctr = 0;
    SSL_set_connect_state(client_12);
    while (server_12 == NULL) {
        if (++abortctr > 100) {
            TEST_error("DTLS 1.2 HVR exchange loop did not converge");
            goto end;
        }

        retc = SSL_connect(client_12);
        err_code = SSL_get_error(client_12, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect (DTLS 1.2) failed (err %d)", err_code);
            goto end;
        }

        /* Poll the listener for incoming connection with short timeout */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 100000;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            server_12 = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(server_12))
        goto end;

    /*
     * SSL_accept_connection() returns after cookie validation but before the
     * handshake is complete. We need to finish the handshake ourselves.
     */
    if (!TEST_true(create_ssl_connection(server_12, client_12, SSL_ERROR_NONE)))
        goto end;

    /* Verify DTLS 1.2 was negotiated */
    if (!TEST_int_eq(SSL_version(server_12), DTLS1_2_VERSION)
        || !TEST_int_eq(SSL_version(client_12), DTLS1_2_VERSION))
        goto end;

    /*
     * --- Phase 2: Connect DTLS 1.3 client with HRR ---
     */

    /* Create DTLS 1.3 client */
    if (!TEST_true(create_dtls_client_for_addr(cctx_13, server_addr,
            &client_13, &client_13_fd)))
        goto end;

    /* Drive the DTLS 1.3 connection with HRR exchange */
    retc = -1;
    abortctr = 0;
    SSL_set_connect_state(client_13);
    while (server_13 == NULL) {
        if (++abortctr > 100) {
            TEST_error("DTLS 1.3 HRR exchange loop did not converge");
            goto end;
        }

        retc = SSL_connect(client_13);
        err_code = SSL_get_error(client_13, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect (DTLS 1.3) failed (err %d)", err_code);
            goto end;
        }

        /* Poll the listener for incoming connection with short timeout */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 100000;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            server_13 = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(server_13))
        goto end;

    /*
     * SSL_accept_connection() returns after cookie validation but before the
     * handshake is complete. We need to finish the handshake ourselves.
     */
    if (!TEST_true(create_ssl_connection(server_13, client_13, SSL_ERROR_NONE)))
        goto end;

    /* Verify DTLS 1.3 was negotiated */
    if (!TEST_int_eq(SSL_version(server_13), DTLS1_3_VERSION)
        || !TEST_int_eq(SSL_version(client_13), DTLS1_3_VERSION))
        goto end;

    /*
     * --- Phase 3: Verify both connections can exchange data ---
     */

    /* Exchange data on DTLS 1.2 connection */
    if (!TEST_true(SSL_write_ex(client_12, msg_12, sizeof(msg_12), &written))
        || !TEST_size_t_eq(written, sizeof(msg_12)))
        goto end;
    memset(buf, 0, sizeof(buf));
    if (!TEST_true(dtls_read_with_retry(server_12, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg_12))
        || !TEST_mem_eq(buf, readbytes, msg_12, sizeof(msg_12)))
        goto end;

    /* Exchange data on DTLS 1.3 connection */
    if (!TEST_true(SSL_write_ex(client_13, msg_13, sizeof(msg_13), &written))
        || !TEST_size_t_eq(written, sizeof(msg_13)))
        goto end;
    memset(buf, 0, sizeof(buf));
    if (!TEST_true(dtls_read_with_retry(server_13, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg_13))
        || !TEST_mem_eq(buf, readbytes, msg_13, sizeof(msg_13)))
        goto end;

    testresult = 1;
end:
    SSL_free(server_12);
    SSL_free(client_12);
    SSL_free(server_13);
    SSL_free(client_13);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client_12_fd >= 0)
        BIO_closesocket(client_12_fd);
    if (client_13_fd >= 0)
        BIO_closesocket(client_13_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx_12);
    SSL_CTX_free(cctx_13);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_2 */

/*
 * Test true concurrent multi-client with real UDP sockets (shared socket).
 *
 * This test verifies that:
 *   1. A DTLS listener can accept multiple concurrent clients using real sockets
 *   2. All connections share the listener's socket via the demux
 *   3. All connections can exchange data simultaneously
 *   4. The listener continues to accept new connections while others are active
 */
static int test_dtls_concurrent_clients_real_sockets(void)
{
    SSL_CTX *sctx = NULL;
    SSL_CTX *cctx = NULL;
    SSL *listener = NULL;
    SSL *server1 = NULL, *client1 = NULL;
    SSL *server2 = NULL, *client2 = NULL;
    SSL *accepted1 = NULL, *accepted2 = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO_ADDR *client1_local_addr = NULL;
    BIO_ADDR *client2_local_addr = NULL;
    BIO_ADDR *server_peer_addr = NULL;
    int server_fd = -1;
    int client1_fd = -1, client2_fd = -1;
    const char msg1[] = "Hello from client 1";
    const char msg2[] = "Hello from client 2";
    const char reply1[] = "Reply to client 1";
    const char reply2[] = "Reply to client 2";
    char buf[64];
    size_t written, readbytes;
    int testresult = 0;
    int ret, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr;

    /* Create server and client contexts */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * Create DTLS listener with both HVR and HRR requirements.
     * This ensures address validation for both DTLS 1.2 and 1.3 clients.
     */
    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    if (!TEST_int_gt(BIO_ADDR_rawport(server_addr), 0))
        goto end;

    /*
     * Allocate BIO_ADDRs for tracking client local addresses
     */
    client1_local_addr = BIO_ADDR_new();
    client2_local_addr = BIO_ADDR_new();
    server_peer_addr = BIO_ADDR_new();
    if (!TEST_ptr(client1_local_addr) || !TEST_ptr(client2_local_addr)
        || !TEST_ptr(server_peer_addr))
        goto end;

    /*
     * --- Create Client 1 ---
     */
    if (!TEST_true(create_dtls_client_bound(cctx, server_addr,
            &client1, &client1_fd, client1_local_addr)))
        goto end;

    /*
     * --- Create Client 2 ---
     */
    if (!TEST_true(create_dtls_client_bound(cctx, server_addr,
            &client2, &client2_fd, client2_local_addr)))
        goto end;

    /*
     * --- Drive both clients concurrently through handshake ---
     *
     * We alternate between driving client1 and client2, while also
     * accepting connections on the listener. This simulates true
     * concurrent operation.
     */
    SSL_set_connect_state(client1);
    SSL_set_connect_state(client2);
    abortctr = 0;
    while (accepted1 == NULL || accepted2 == NULL) {
        if (++abortctr > 500) {
            TEST_error("Concurrent handshake loop did not converge");
            goto end;
        }

        /* Drive client 1 if not yet connected */
        if (accepted1 == NULL || accepted2 == NULL) {
            ret = SSL_connect(client1);
            err_code = SSL_get_error(client1, ret);
            if (ret <= 0
                && err_code != SSL_ERROR_WANT_READ
                && err_code != SSL_ERROR_WANT_WRITE) {
                TEST_error("SSL_connect (client1) failed: err=%d", err_code);
                goto end;
            }
        }

        /* Drive client 2 if not yet connected */
        if (accepted1 == NULL || accepted2 == NULL) {
            ret = SSL_connect(client2);
            err_code = SSL_get_error(client2, ret);
            if (ret <= 0
                && err_code != SSL_ERROR_WANT_READ
                && err_code != SSL_ERROR_WANT_WRITE) {
                TEST_error("SSL_connect (client2) failed: err=%d", err_code);
                goto end;
            }
        }

        /* Poll the listener for incoming connection with short timeout */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 100000;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        /* Accept connections from listener if poll indicates availability */
        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0) {
            if (accepted1 == NULL)
                accepted1 = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
            else if (accepted2 == NULL)
                accepted2 = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        }
    }

    if (!TEST_ptr(accepted1) || !TEST_ptr(accepted2))
        goto end;

    /*
     * Match accepted connections to clients based on peer address.
     * The server's peer address should match the client's local address.
     */
    if (!TEST_true(SSL_get_peer_addr(accepted1, server_peer_addr))) {
        TEST_error("Could not get peer addr from accepted1");
        goto end;
    }

    /* Check if accepted1's peer matches client1's local address */
    if (BIO_ADDR_rawport(server_peer_addr) == BIO_ADDR_rawport(client1_local_addr)) {
        server1 = accepted1;
        server2 = accepted2;
    } else {
        /* accepted1's peer should match client2 */
        server1 = accepted2;
        server2 = accepted1;
    }

    /* Finish the handshakes for both connections */
    if (!TEST_true(create_ssl_connection(server1, client1, SSL_ERROR_NONE))) {
        TEST_error("server1/client1 handshake failed");
        goto end;
    }

    if (!TEST_true(create_ssl_connection(server2, client2, SSL_ERROR_NONE))) {
        TEST_error("server2/client2 handshake failed");
        goto end;
    }

    /* Client 1 sends to server 1 */
    if (!TEST_true(SSL_write_ex(client1, msg1, sizeof(msg1), &written))
        || !TEST_size_t_eq(written, sizeof(msg1))) {
        TEST_error("client1 write failed");
        goto end;
    }

    /* Client 2 sends to server 2 */
    if (!TEST_true(SSL_write_ex(client2, msg2, sizeof(msg2), &written))
        || !TEST_size_t_eq(written, sizeof(msg2))) {
        TEST_error("client2 write failed");
        goto end;
    }

    /* Server 1 reads from client 1 */
    memset(buf, 0, sizeof(buf));
    if (!TEST_true(dtls_read_with_retry(server1, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg1))
        || !TEST_mem_eq(buf, readbytes, msg1, sizeof(msg1))) {
        TEST_error("server1 read failed or data mismatch");
        goto end;
    }

    /* Server 2 reads from client 2 */
    memset(buf, 0, sizeof(buf));
    if (!TEST_true(dtls_read_with_retry(server2, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg2))
        || !TEST_mem_eq(buf, readbytes, msg2, sizeof(msg2))) {
        TEST_error("server2 read failed or data mismatch");
        goto end;
    }

    /* Server 1 replies to client 1 */
    if (!TEST_true(SSL_write_ex(server1, reply1, sizeof(reply1), &written))
        || !TEST_size_t_eq(written, sizeof(reply1))) {
        TEST_error("server1 reply failed");
        goto end;
    }

    /* Server 2 replies to client 2 */
    if (!TEST_true(SSL_write_ex(server2, reply2, sizeof(reply2), &written))
        || !TEST_size_t_eq(written, sizeof(reply2))) {
        TEST_error("server2 reply failed");
        goto end;
    }

    /* Client 1 receives reply using dtls_read_with_retry */
    memset(buf, 0, sizeof(buf));
    if (!TEST_true(dtls_read_with_retry(client1, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(reply1))
        || !TEST_mem_eq(buf, readbytes, reply1, sizeof(reply1))) {
        TEST_error("client1 read reply failed or data mismatch");
        goto end;
    }

    /* Client 2 receives reply using dtls_read_with_retry */
    memset(buf, 0, sizeof(buf));
    if (!TEST_true(dtls_read_with_retry(client2, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(reply2))
        || !TEST_mem_eq(buf, readbytes, reply2, sizeof(reply2))) {
        TEST_error("client2 read reply failed or data mismatch");
        goto end;
    }

    testresult = 1;

end:
    /*
     * Note: server1/server2 are aliases to accepted1/accepted2 (just reordered),
     * so only free accepted1/accepted2 to avoid double-free.
     */
    SSL_free(accepted1);
    SSL_free(accepted2);
    SSL_free(client1);
    SSL_free(client2);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    BIO_ADDR_free(client1_local_addr);
    BIO_ADDR_free(client2_local_addr);
    BIO_ADDR_free(server_peer_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client1_fd >= 0)
        BIO_closesocket(client1_fd);
    if (client2_fd >= 0)
        BIO_closesocket(client2_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

#ifndef OPENSSL_NO_DTLS1_2
/*
 * Test DTLS 1.2 connection WITH HelloVerifyRequest (HVR).
 *
 * This test uses SSL_new_listener API to create a DTLS 1.2 server that
 * performs a HelloVerifyRequest cookie exchange. The connection is added
 * to the accept queue after cookie validation but before handshake completion.
 *
 * Flow:
 *   1. Create SSL contexts for DTLS 1.2 only
 *   2. Create listener (address validation is on by default) and client using helper
 *   3. Drive connection loop: client SSL_connect() + poll listener for IC event
 *   4. SSL_accept_connection() returns server SSL after HVR cookie validation
 *   5. Complete handshake with create_ssl_connection()
 *   6. Verify DTLS 1.2 is negotiated
 *   7. Exchange bidirectional application data (client->server, server->client)
 */
static int test_dtls12_connection_with_hvr(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    const char msg[] = "Hello DTLS 1.2 with HVR";
    const char reply[] = "Reply from server";
    char buf[64];
    size_t written, readbytes;
    int testresult = 0;
    int retc = -1, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    /* Both server and client restricted to DTLS 1.2 only */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* Create listener and client using memory BIO helper */
    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    /*
     * Drive the connection until SSL_accept_connection returns a server SSL.
     * For DTLS 1.2 with HVR, SSL_accept_connection returns AFTER cookie validation
     * (i.e., after receiving the second ClientHello with valid cookie), but BEFORE
     * the handshake is complete. The application must finish the handshake.
     */
    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("HVR cookie exchange loop did not converge");
            goto end;
        }

        /* Advance the client state machine */
        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        /* Poll the listener for incoming connection */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /*
     * SSL_accept_connection() returns after cookie validation but before the
     * handshake is complete. We need to finish the handshake ourselves.
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Confirm DTLS 1.2 was negotiated */
    if (!TEST_int_eq(SSL_version(serverssl), DTLS1_2_VERSION)
        || !TEST_int_eq(SSL_version(clientssl), DTLS1_2_VERSION))
        goto end;

    /* Exchange application data to verify the connection works */
    if (!TEST_true(SSL_write_ex(clientssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto end;

    /* Verify bidirectional: server sends, client receives */
    if (!TEST_true(SSL_write_ex(serverssl, reply, sizeof(reply), &written))
        || !TEST_size_t_eq(written, sizeof(reply)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(reply))
        || !TEST_mem_eq(buf, readbytes, reply, sizeof(reply)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test DTLS 1.2 connection WITHOUT HelloVerifyRequest (no HVR).
 *
 * This test uses SSL_new_listener API with the SSL_LISTENER_FLAG_NO_VALIDATE
 * flag to skip the cookie validation/HVR exchange. The connection is added
 * to the accept queue immediately after receiving the first ClientHello.
 *
 * Flow:
 *   1. Create SSL contexts for DTLS 1.2 only
 *   2. Create listener (with NO_VALIDATE flag) and client using helper
 *   3. Drive connection loop: client SSL_connect() + poll listener for IC event
 *   4. SSL_accept_connection() returns server SSL immediately after ClientHello
 *   5. Complete handshake with create_ssl_connection()
 *   6. Verify DTLS 1.2 is negotiated
 *   7. Exchange bidirectional application data (client->server, server->client)
 */
static int test_dtls12_connection_without_hvr(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    const char msg[] = "Hello DTLS 1.2 without HVR";
    const char reply[] = "Reply from server";
    char buf[64];
    size_t written, readbytes;
    int testresult = 0;
    int retc = -1, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    /* Both server and client restricted to DTLS 1.2 only */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * Create listener and client using memory BIO helper.
     * Use NO_VALIDATE flag to skip HVR - server won't send HelloVerifyRequest.
     */
    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    /*
     * Drive the connection until SSL_accept_connection returns a server SSL.
     * Without HVR (using SSL_LISTENER_FLAG_NO_VALIDATE), SSL_accept_connection
     * returns immediately after receiving the first ClientHello, but BEFORE the
     * handshake is complete. The application must finish the handshake.
     */
    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }

        /* Advance the client state machine */
        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        /* Poll the listener for incoming connection */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /*
     * SSL_accept_connection() returns after receiving ClientHello but before the
     * handshake is complete. We need to finish the handshake ourselves.
     */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Confirm DTLS 1.2 was negotiated */
    if (!TEST_int_eq(SSL_version(serverssl), DTLS1_2_VERSION)
        || !TEST_int_eq(SSL_version(clientssl), DTLS1_2_VERSION))
        goto end;

    /* Exchange application data to verify the connection works */
    if (!TEST_true(SSL_write_ex(clientssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto end;

    /* Verify bidirectional: server sends, client receives */
    if (!TEST_true(SSL_write_ex(serverssl, reply, sizeof(reply), &written))
        || !TEST_size_t_eq(written, sizeof(reply)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(reply))
        || !TEST_mem_eq(buf, readbytes, reply, sizeof(reply)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_2 */

/*
 * Test SSL_get_peer_addr on a fresh SSL object with no peer.
 * A connection that has not completed handshake should return 0.
 */
static int test_dtls_get_peer_addr_no_peer(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    BIO_ADDR *peer_addr = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    peer_addr = BIO_ADDR_new();
    if (!TEST_ptr(peer_addr))
        goto err;

    /* Fresh SSL has no peer, should return 0 */
    if (!TEST_int_eq(SSL_get_peer_addr(ssl, peer_addr), 0))
        goto err;

    success = 1;
err:
    BIO_ADDR_free(peer_addr);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_get_peer_addr on a listener object.
 * A listener doesn't have a peer address, should return 0.
 */
static int test_dtls_get_peer_addr_listener(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    BIO_ADDR *peer_addr = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    peer_addr = BIO_ADDR_new();
    if (!TEST_ptr(peer_addr))
        goto err;

    /* Listener has no peer, should return 0 */
    if (!TEST_int_eq(SSL_get_peer_addr(listener, peer_addr), 0))
        goto err;

    success = 1;
err:
    BIO_ADDR_free(peer_addr);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

#if !defined(OPENSSL_NO_UNIX_SOCK) && !defined(OPENSSL_NO_DTLS1_3)
/*
 * dtls_listener_cookie_hmac() used to size its address scratch buffers with
 * a hardcoded 64 bytes instead of sizeof(BIO_ADDR). An AF_UNIX peer address,
 * whose sun_path can be much longer than 64 bytes, overflowed those stack
 * buffers. Exercise it with a peer_addr set to a long AF_UNIX path.
 */
static int test_dtls_listener_cookie_hmac_long_addr(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_CONNECTION *sc = NULL;
    /* One byte short of sun_path's capacity: longer than the old 64-byte
     * addr_buf/data buffers in dtls_listener_cookie_hmac(). */
    char long_path[UNIX_PATH_MAX - 1];
    unsigned char hmac_out[EVP_MAX_MD_SIZE];
    int testresult = 0;

    memset(long_path, 'a', sizeof(long_path) - 1);
    long_path[sizeof(long_path) - 1] = '\0';

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(serverssl)))
        goto end;

    if (!TEST_true(BIO_ADDR_rawmake(&sc->d1->peer_addr, AF_UNIX,
            long_path, strlen(long_path), 0)))
        goto end;

    if (!TEST_true(dtls_listener_cookie_hmac(serverssl, 0, hmac_out)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* !OPENSSL_NO_UNIX_SOCK && !OPENSSL_NO_DTLS1_3 */

/*
 * Test SSL_new_listener with NULL context.
 * Should return NULL and not crash.
 */
static int test_dtls_new_listener_null_ctx(void)
{
    SSL *listener = NULL;
    int success = 0;

    /* SSL_new_listener with NULL ctx should return NULL */
    listener = SSL_new_listener(NULL, 0);
    if (!TEST_ptr_null(listener))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    return success;
}

/*
 * Test SSL_new_listener with a TLS (non-DTLS) context.
 * Should return NULL because listeners are only for DTLS/QUIC.
 */
static int test_tls_new_listener_fails(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    int success = 0;

    /* Create a TLS context (not DTLS) */
    if (!TEST_ptr(ctx = SSL_CTX_new(TLS_server_method())))
        goto err;

    /* SSL_new_listener should fail for TLS contexts */
    listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD);
    if (!TEST_ptr_null(listener))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_new_listener_from for DTLS.
 * Currently SSL_new_listener_from is QUIC-only, so it should return NULL for DTLS.
 */
static int test_dtls_new_listener_from_returns_null(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL *listener = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    /* SSL_new_listener_from should return NULL for DTLS */
    listener = SSL_new_listener_from(ssl, 0);
    if (!TEST_ptr_null(listener))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_listen_ex for DTLS.
 * SSL_listen_ex is QUIC-only, so it should reject DTLS objects.
 */
static int test_dtls_listen_ex_returns_error(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    SSL *new_conn = NULL;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    if (!TEST_ptr(new_conn = SSL_new(ctx)))
        goto err;

    if (!TEST_int_eq(SSL_listen_ex(listener, new_conn), -1)
        || !TEST_int_eq(ERR_GET_REASON(ERR_get_error()),
            ERR_R_PASSED_INVALID_ARGUMENT))
        goto err;

    success = 1;
err:
    SSL_free(new_conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Counter to track how many times the test time callback is invoked.
 */
static int test_now_cb_call_count = 0;

/*
 * Test time callback that returns a fixed time and tracks invocation count.
 */
static OSSL_TIME test_fake_now_cb(void *arg)
{
    uint64_t *fake_time_secs = (uint64_t *)arg;

    test_now_cb_call_count++;
    return ossl_seconds2time(*fake_time_secs);
}

/*
 * Test ossl_dtls_listener_set_override_now_cb basic functionality.
 *
 * This test verifies that:
 * 1. The time callback can be set on a DTLS listener
 * 2. Setting a NULL callback is allowed (resets to default behavior)
 * 3. The function returns success/failure appropriately
 */
static int test_dtls_listener_time_callback_basic(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    uint64_t fake_time = 1700000000;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    /* Setting the time callback should succeed */
    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(listener,
            test_fake_now_cb,
            &fake_time)))
        goto err;

    /* Setting callback to NULL should also succeed (resets to default) */
    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(listener, NULL, NULL)))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test ossl_dtls_listener_set_override_now_cb with invalid arguments.
 *
 * This test verifies that the function handles invalid arguments gracefully:
 * 1. NULL SSL pointer should return 0
 * 2. Non-listener SSL should return 0
 */
static int test_dtls_listener_time_callback_invalid(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL *listener = NULL;
    uint64_t fake_time = 1700000000;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    /* Create a regular SSL connection (not a listener) */
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    /* Setting time callback on NULL should fail */
    if (!TEST_false(ossl_dtls_listener_set_override_now_cb(NULL,
            test_fake_now_cb,
            &fake_time)))
        goto err;

    /* Setting time callback on a non-listener SSL should fail */
    if (!TEST_false(ossl_dtls_listener_set_override_now_cb(ssl,
            test_fake_now_cb,
            &fake_time)))
        goto err;

    /* Verify that a listener succeeds for contrast */
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(listener,
            test_fake_now_cb,
            &fake_time)))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT basic functionality.
 *
 * This test verifies that:
 * 1. The pending timeout can be set and retrieved on a DTLS listener via
 *    SSL_set_value_uint() / SSL_get_value_uint()
 * 2. Different timeout values can be set
 * 3. UINT64_MAX can be used to disable timeout
 */
static int test_dtls_listener_pending_timeout_basic(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    uint64_t timeout, retrieved;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    /* Default timeout should be 30 seconds (30000 ms) */
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, &retrieved)))
        goto err;
    if (!TEST_uint64_t_eq(retrieved, 30000))
        goto err;

    /* Set a custom timeout of 60 seconds (60000 ms) */
    timeout = 60000;
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, timeout)))
        goto err;

    /* Verify the timeout was set */
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, &retrieved)))
        goto err;
    if (!TEST_uint64_t_eq(retrieved, timeout))
        goto err;

    /* Set timeout to UINT64_MAX (disable) */
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, UINT64_MAX)))
        goto err;

    /* Verify infinite timeout */
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, &retrieved)))
        goto err;
    if (!TEST_uint64_t_eq(retrieved, UINT64_MAX))
        goto err;

    /* Set a very short timeout (1 second = 1000 ms) */
    timeout = 1000;
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, timeout)))
        goto err;

    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, &retrieved)))
        goto err;
    if (!TEST_uint64_t_eq(retrieved, timeout))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT with invalid arguments.
 *
 * This test verifies that the underlying dispatch handles invalid arguments
 * gracefully:
 * 1. Non-listener SSL should fail
 * 2. Get on non-listener should fail
 */
static int test_dtls_listener_pending_timeout_invalid(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL *listener = NULL;
    uint64_t timeout;
    uint64_t retrieved;
    int success = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto err;

    /* Create a regular SSL connection (not a listener) */
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto err;

    timeout = 60000;

    /* Setting timeout on a non-listener SSL should fail */
    if (!TEST_false(SSL_set_generic_value_uint(ssl,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, timeout)))
        goto err;

    /* Get on non-listener should fail */
    if (!TEST_false(SSL_get_generic_value_uint(ssl,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, &retrieved)))
        goto err;

    /* Verify that a listener succeeds for contrast */
    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto err;

    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, timeout)))
        goto err;

    if (!TEST_false(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, 0)))
        goto err;

    success = 1;
err:
    SSL_free(listener);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return success;
}

/*
 * Test: Free listener with connection in pending_conns only.
 *
 * This test creates a listener and starts a client handshake but does NOT
 * complete it. The connection will be in pending_conns when the listener
 * is freed. The listener should properly free the SSL object.
 */
static int test_ssl_ownership_pending_conn_leak(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int ret, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    ret = SSL_connect(clientssl);
    err_code = SSL_get_error(clientssl, ret);
    if (!TEST_int_le(ret, 0)
        || !TEST_true(err_code == SSL_ERROR_WANT_READ
            || err_code == SSL_ERROR_WANT_WRITE))
        goto end;

    /*
     * Listener processes the ClientHello.
     * This creates a pending connection in pending_conns and sends HVR.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /*
     * The connection is pending so it is not yet queued in
     * incoming_connections: no readiness event should be reported.
     */
    if (!TEST_size_t_eq(poll_result, 0)
        || !TEST_true((poll_item.revents & SSL_POLL_EVENT_IC) == 0))
        goto end;

    /*
     * Now the pending connection is in pending_conns and if we have a
     * leak the ASAN tests will detect it
     */
    testresult = 1;

end:
    /* Clean up - listener should free pending_conns SSL objects */
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: Free listener with connection in incoming_connections.
 *
 * This test creates a listener, completes a handshake so the connection
 * moves to incoming_connections, but does NOT call SSL_accept_connection().
 * This means the connection will be in the incoming_connections queue.
 * The listener should properly free the SSL object when destroyed.
 */
static int test_ssl_ownership_incoming_conn_leak(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int ret, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;
    int conn_ready = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (!conn_ready) {
        if (++abortctr > 100) {
            TEST_error("Handshake did not converge");
            goto end;
        }

        /* Drive the client side */
        ret = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, ret);
        if (ret <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            /* Only fail if we haven't seen the connection ready yet */
            if (!conn_ready) {
                TEST_error("SSL_connect failed (err %d)", err_code);
                goto end;
            }
        }

        /* Poll the listener to drive server-side handshake */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        /*
         * Check if a connection is ready (in incoming_connections).
         * Do NOT call SSL_accept_connection() - we want to leave it there.
         */
        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            conn_ready = 1;
    }

    /*
     * When we free the listener, it should free the SSL in incoming_connections.
     * If there's a leak, ASAN will detect it.
     */
    testresult = 1;

end:
    /*
     * We do NOT free any serverssl here because we never called accept.
     * The listener owns the connection and should free it.
     */
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_3
/*
 * Test: Three connections with different ownership states.
 *
 * This test creates three connections:
 *   1. One accepted by user (user owns)
 *   2. One in incoming_connections (complete, not accepted, listener owns)
 *   3. One in pending_conns (handshake in progress, listener owns)
 *
 * When the listener is freed:
 *   - Connection 1 should NOT be freed by listener (user frees it)
 *   - Connection 2 should be freed by listener
 *   - Connection 3 should be freed by listener
 */
static int test_ssl_ownership_three_conn_states(void)
{
    SSL_CTX *sctx = NULL;
    SSL_CTX *cctx = NULL;
    SSL *listener = NULL;
    SSL *client1 = NULL, *client2 = NULL, *client3 = NULL;
    SSL *accepted1 = NULL;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1;
    int client1_fd = -1, client2_fd = -1, client3_fd = -1;
    int testresult = 0;
    int ret, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr;
    int conn2_ready = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /*
     * --- Connection 1: Complete handshake AND accept (user owns) ---
     */
    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &client1, &client1_fd)))
        goto end;

    SSL_set_connect_state(client1);
    abortctr = 0;
    while (accepted1 == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection 1 handshake did not converge");
            goto end;
        }

        ret = SSL_connect(client1);
        err_code = SSL_get_error(client1, ret);
        if (ret <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE)
            break;

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 100000;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            accepted1 = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(accepted1))
        goto end;

    if (!TEST_true(create_ssl_connection(accepted1, client1, SSL_ERROR_NONE)))
        goto end;

    /*
     * --- Connection 2: Complete handshake but don't accept (listener owns) ---
     *
     * Drive handshake to completion via listener tick, but do NOT call
     * SSL_accept_connection(). The connection will be in incoming_connections.
     */
    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &client2, &client2_fd)))
        goto end;

    SSL_set_connect_state(client2);
    abortctr = 0;
    while (!conn2_ready) {
        if (++abortctr > 100) {
            TEST_error("Connection 2 handshake did not converge");
            goto end;
        }

        ret = SSL_connect(client2);
        err_code = SSL_get_error(client2, ret);
        if (ret <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE
            && !conn2_ready) {
            TEST_error("Connection 2 handshake failed unexpectedly");
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 100000;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        /*
         * Check if connection is ready. Do NOT call SSL_accept_connection()
         * - we want it to stay in incoming_connections.
         */
        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            conn2_ready = 1;
    }

    /*
     * --- Connection 3: Start handshake but don't complete (listener owns) ---
     */
    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &client3, &client3_fd)))
        goto end;

    SSL_set_connect_state(client3);
    ret = SSL_connect(client3);
    err_code = SSL_get_error(client3, ret);
    if (!TEST_int_le(ret, 0)
        || !TEST_true(err_code == SSL_ERROR_WANT_READ
            || err_code == SSL_ERROR_WANT_WRITE))
        goto end;

    /* Listener processes the ClientHello - creates SSL in pending_conns */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 100000;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /*
     * The tick consumed the ClientHello and the connection is now pending in
     * pending_conns; no data remains buffered on the listener's read BIO, so
     * no readable event should be reported.
     */
    if (!TEST_size_t_eq(poll_result, 0)
        || !TEST_true((poll_item.revents & SSL_POLL_EVENT_R) == 0))
        goto end;

    /*
     * Now we have:
     *   - Connection 1 (accepted1): accepted by user (user owns)
     *   - Connection 2: in incoming_connections (listener owns)
     *   - Connection 3: in pending_conns (listener owns)
     *
     * When we free the listener, it should:
     *   - NOT double-free accepted1 (we free it ourselves)
     *   - Free the incoming connection for client2
     *   - Free the pending connection for client3
     */
    testresult = 1;

end:
    /* User-owned connection - we free it */
    SSL_free(accepted1);

    /* Client SSLs - we always own these */
    SSL_free(client1);
    SSL_free(client2);
    SSL_free(client3);

    /* Listener frees pending_conns and incoming_connections */
    SSL_free(listener);

    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client1_fd >= 0)
        BIO_closesocket(client1_fd);
    if (client2_fd >= 0)
        BIO_closesocket(client2_fd);
    if (client3_fd >= 0)
        BIO_closesocket(client3_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

/*
 * Test: SSL_set0_rbio with pending connections causes leak.
 *
 * This test verifies that when SSL_set0_rbio is called on a listener
 * with connections in pending_conns, those connections are properly freed.
 */
static int test_ssl_ownership_set_rbio_pending_leak(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO *new_server_bio = NULL;
    int testresult = 0;
    int ret, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    /*
     * Client sends initial ClientHello.
     */
    SSL_set_connect_state(clientssl);
    ret = SSL_connect(clientssl);
    err_code = SSL_get_error(clientssl, ret);
    if (!TEST_int_le(ret, 0)
        || !TEST_true(err_code == SSL_ERROR_WANT_READ
            || err_code == SSL_ERROR_WANT_WRITE))
        goto end;

    /*
     * Listener processes the ClientHello.
     * This creates a pending connection in pending_conns and sends HVR.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /*
     * The connection is pending so it is not yet queued in
     * incoming_connections: no readiness event should be reported.
     */
    if (!TEST_size_t_eq(poll_result, 0)
        || !TEST_true((poll_item.revents & SSL_POLL_EVENT_IC) == 0))
        goto end;

    /*
     * The pending connection is still in pending_conns, NOT in incoming_connections.
     * Now we call SSL_set0_rbio which should free the pending connections.
     * If there's a leak, ASAN will detect it.
     */

    /* Create a new dgram mem BIO for the replacement */
    if (!TEST_ptr(new_server_bio = BIO_new(BIO_s_dgram_mem())))
        goto end;

    /*
     * Replace the BIO - this should trigger cleanup of pending_conns.
     * If there's a leak, ASAN will detect it.
     */
    SSL_set0_rbio(listener, new_server_bio);
    new_server_bio = NULL;

    testresult = 1;

end:
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_free(new_server_bio);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: SSL_set0_rbio with completed connection in incoming_connections.
 *
 * This test verifies that when SSL_set0_rbio is called on a listener
 * with connections in incoming_connections (completed but not accepted),
 * those connections are properly freed.
 */
static int test_ssl_ownership_set_rbio_incoming_leak(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO *new_server_bio = NULL;
    int testresult = 0;
    int ret, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;
    int conn_ready = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (!conn_ready) {
        if (++abortctr > 100) {
            TEST_error("Handshake did not converge");
            goto end;
        }

        /* Drive the client side */
        ret = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, ret);
        if (ret <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            /* Only fail if we haven't seen the connection ready yet */
            if (!conn_ready) {
                TEST_error("SSL_connect failed with error %d", err_code);
                goto end;
            }
        }

        /* Poll the listener to drive server-side handshake */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        /*
         * Check if a connection is ready (in incoming_connections).
         * Do NOT call SSL_accept_connection() - we want to leave it there.
         */
        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            conn_ready = 1;
    }

    /*
     * Now call SSL_set0_rbio which should free the incoming connections.
     * If there's a leak, ASAN will detect it.
     */

    /* Create a new dgram mem BIO for the replacement */
    if (!TEST_ptr(new_server_bio = BIO_new(BIO_s_dgram_mem())))
        goto end;

    SSL_set0_rbio(listener, new_server_bio);
    new_server_bio = NULL;

    testresult = 1;

end:
    /* Do NOT free serverssl - we never called SSL_accept_connection() */
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_free(new_server_bio);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: User accepts connection and frees it - no double-free.
 *
 * This test verifies that when a user accepts a connection and frees it,
 * the listener does not double-free when it is destroyed.
 */
static int test_ssl_ownership_accept_free_no_double_free(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clientssl = NULL;
    SSL *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int ret, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Handshake did not converge");
            goto end;
        }

        ret = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, ret);

        if (ret <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed with error %d", err_code);
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * User owns serverssl now. Free it before freeing the listener.
     * The listener should NOT try to free it again.
     */
    SSL_free(serverssl);
    serverssl = NULL;

    /*
     * Now free the listener. If there's a double-free bug, ASAN will catch it.
     */
    SSL_free(listener);
    listener = NULL;

    testresult = 1;

end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: Multiple pending connections, free listener mid-handshake.
 *
 * This test creates multiple clients that start handshakes but don't
 * complete them. All pending connections should be freed when the
 * listener is destroyed.
 */
static int test_ssl_ownership_multiple_pending_leak(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[3] = { NULL, NULL, NULL };
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1;
    int client_fds[3] = { -1, -1, -1 };
    int testresult = 0;
    int ret, err_code;
    int i;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    for (i = 0; i < 3; i++) {
        /* Create client */
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &clients[i], &client_fds[i])))
            goto end;

        /* Client sends initial ClientHello */
        SSL_set_connect_state(clients[i]);
        ret = SSL_connect(clients[i]);
        err_code = SSL_get_error(clients[i], ret);
        if (!TEST_int_le(ret, 0)
            || !TEST_true(err_code == SSL_ERROR_WANT_READ
                || err_code == SSL_ERROR_WANT_WRITE))
            goto end;

        /* Listener processes the ClientHello - creates SSL in pending_conns */
        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        /*
         * The connection is pending (HVR in flight), so it is not yet queued
         * in incoming_connections: no readiness event should be reported.
         */
        if (!TEST_size_t_eq(poll_result, 0)
            || !TEST_true((poll_item.revents & SSL_POLL_EVENT_IC) == 0))
            goto end;
    }

    /*
     * Now we have 3 connections in pending_conns.
     * Free the listener - it should free all pending SSL objects.
     * If there's a leak, ASAN will detect it.
     */
    testresult = 1;

end:
    for (i = 0; i < 3; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_ssl_ownership_pending_timeout_cleanup(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int ret, err_code;
    int count_after_hello;
    uint64_t fake_now_secs = 1700000000;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, 1000)))
        goto end;

    /*
     * Setting test_now_cb_call_count to 0 before the test.
     */
    test_now_cb_call_count = 0;
    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(listener,
            test_fake_now_cb, &fake_now_secs)))
        goto end;

    /*
     * Client sends initial ClientHello.
     */
    SSL_set_connect_state(clientssl);
    ret = SSL_connect(clientssl);
    err_code = SSL_get_error(clientssl, ret);
    if (!TEST_int_le(ret, 0)
        || !TEST_true(err_code == SSL_ERROR_WANT_READ
            || err_code == SSL_ERROR_WANT_WRITE))
        goto end;

    /*
     * Listener processes the ClientHello.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /*
     * The connection is pending (HVR in flight), so it is not yet queued in
     * incoming_connections: no readiness event should be reported.
     */
    if (!TEST_size_t_eq(poll_result, 0)
        || !TEST_true((poll_item.revents & SSL_POLL_EVENT_IC) == 0))
        goto end;

    /*
     * Processing the ClientHello (creating the pending connection and
     * generating the HelloVerifyRequest cookie) must have consulted the
     * listener's time override, so the callback should have been invoked at
     * least once by now.
     */
    if (!TEST_int_gt(test_now_cb_call_count, 0))
        goto end;
    count_after_hello = test_now_cb_call_count;

    /*
     * Advance the fake time past the timeout (more than 1 second).
     * The next tick should detect the timeout and free the pending connection.
     */
    fake_now_secs += 5;

    /* Trigger a tick to process the timeout */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /*
     * The timed-out pending connection was cleaned up, so nothing is queued in
     * incoming_connections: no readiness event should be reported.
     */
    if (!TEST_size_t_eq(poll_result, 0)
        || !TEST_true((poll_item.revents & SSL_POLL_EVENT_IC) == 0))
        goto end;

    /*
     * The timeout check during the tick reads the (now advanced) time through
     * the override as well, so the callback must have been invoked again.
     */
    if (!TEST_int_gt(test_now_cb_call_count, count_after_hello))
        goto end;

    /*
     * The pending connection should have been timed out and freed by the listener.
     * If there's a leak (timeout didn't free the SSL), ASAN will detect it.
     *
     * Now free the listener - it should have nothing left in pending_conns
     * since the timeout already cleaned it up.
     */
    testresult = 1;

end:
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: SSL_poll() with SSL_POLL_EVENT_W on established connection.
 *
 * This test verifies that SSL_POLL_EVENT_W (writable) always returns
 * true on an established DTLS connection, since DTLS connections are
 * always ready for writing.
 */
static int test_dtls_poll_conn_event_w(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int retc, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }

        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /* Complete the handshake */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * Now poll the established server connection for SSL_POLL_EVENT_W.
     * This should always return true since DTLS connections are always writable.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = serverssl;
    poll_item.events = SSL_POLL_EVENT_W;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* Verify SSL_POLL_EVENT_W is returned */
    if (!TEST_size_t_gt(poll_result, 0))
        goto end;
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_W) != 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: SSL_poll() with SSL_POLL_EVENT_R on dgram pair BIO connection.
 *
 * This test validates the fix to ossl_dtls_conn_poll_events() that allows
 * polling for readable data on connections using dgram pair BIOs.
 */
static int test_dtls_poll_conn_dgram_pair_readable(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    const char msg[] = "Test data for poll readable";
    char buf[64];
    unsigned char drain[256];
    size_t written, readbytes, drain_len = 0;
    int testresult = 0;
    int retc, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }

        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /* Complete the handshake */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * Drain any pending post-handshake records (e.g., DTLS 1.3 ACKs for
     * NewSessionTicket). These are not application data but appear as readable.
     * Expect SSL_read_ex to return 0 (no app data) with zero bytes read.
     */
    if (!TEST_false(SSL_read_ex(serverssl, drain, sizeof(drain), &drain_len))
        || !TEST_size_t_eq(drain_len, 0))
        goto end;

    /*
     * Poll server connection for SSL_POLL_EVENT_R BEFORE any data is sent.
     * This should return revents=0 since no data is pending.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = serverssl;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* No data pending, so revents should be 0 */
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_R) == 0))
        goto end;

    /* Now have the client send data */
    if (!TEST_true(SSL_write_ex(clientssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg)))
        goto end;

    /*
     * Poll server connection for SSL_POLL_EVENT_R AFTER data is sent.
     * This should return SSL_POLL_EVENT_R since data is now pending.
     * This is the key test for the dgram pair BIO fix - it uses BIO_pending()
     * instead of BIO_get_fd() + BIO_socket_ready().
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = serverssl;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* Data is pending, so SSL_POLL_EVENT_R should be set */
    if (!TEST_size_t_gt(poll_result, 0))
        goto end;
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_R) != 0))
        goto end;

    /* Verify we can actually read the data */
    if (!TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: SSL_poll() returns no events when no data is pending.
 *
 * This test verifies that polling a connection for SSL_POLL_EVENT_R
 * returns revents=0 and result_count=0 when no data is available.
 */
static int test_dtls_poll_conn_no_events_before_data(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    unsigned char drain[256];
    size_t drain_len = 0;
    int testresult = 0;
    int retc, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }

        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /* Complete the handshake */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * Drain any pending post-handshake records (e.g., DTLS 1.3 ACKs for
     * NewSessionTicket). These are not application data but appear as readable.
     * Expect SSL_read_ex to return 0 (no app data) with zero bytes read.
     */
    if (!TEST_false(SSL_read_ex(serverssl, drain, sizeof(drain), &drain_len))
        || !TEST_size_t_eq(drain_len, 0))
        goto end;

    /*
     * Poll server connection for SSL_POLL_EVENT_R with no data pending.
     * Use zero timeout for non-blocking behavior.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = serverssl;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* No data pending - verify revents has no SSL_POLL_EVENT_R */
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_R) == 0))
        goto end;

    /* poll_result should be 0 since no events fired */
    if (!TEST_size_t_eq(poll_result, 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_3
static int poll_conn_readable(SSL *s, int *readable)
{
    SSL_POLL_ITEM item;
    struct timeval timeout = { 0, 0 };
    size_t count;

    item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    item.desc.value.ssl = s;
    item.events = SSL_POLL_EVENT_R;
    item.revents = 0;

    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout, 0, &count)))
        return 0;
    *readable = (item.revents & SSL_POLL_EVENT_R) != 0;
    return 1;
}

/*
 * Test: SSL_poll() does not report SSL_POLL_EVENT_R for application data that
 * cannot be read until a handshake in progress completes.
 *
 * In DTLS 1.3 the sender of a KeyUpdate stays in init until it is ACKed, and
 * application data arriving meanwhile is held back until then. If SSL_poll()
 * reports that data as readable, an event loop spins: every SSL_read() returns
 * SSL_ERROR_WANT_READ and every SSL_poll() returns immediately, until the peer
 * sends its ACK or the retransmissions run out.
 *
 * idx 0: the server (a listener connection) sends the KeyUpdate
 * idx 1: the client (a standalone connection) sends the KeyUpdate
 */
static int test_dtls13_poll_conn_held_app_data(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL *updater, *peer;
    BIO_ADDR *client_addr = NULL;
    unsigned char buf[16];
    size_t n;
    int ret, readable = 0;
    int testresult = 0;
    int abortctr = 0;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }

        ret = SSL_connect(clientssl);
        if (ret <= 0 && SSL_get_error(clientssl, ret) != SSL_ERROR_WANT_READ) {
            TEST_error("SSL_connect failed");
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl)
        || !TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /* Consume the tickets and their ACKs so that nothing is left to read. */
    ret = SSL_read(clientssl, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_read(serverssl, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ))
        goto end;

    updater = idx == 0 ? serverssl : clientssl;
    peer = idx == 0 ? clientssl : serverssl;

    if (!TEST_true(SSL_key_update(updater, SSL_KEY_UPDATE_NOT_REQUESTED)))
        goto end;
    ret = SSL_do_handshake(updater);
    if (!TEST_int_eq(SSL_get_error(updater, ret), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_state(updater),
            idx == 0 ? TLS_ST_SW_KEY_UPDATE : TLS_ST_CW_KEY_UPDATE))
        goto end;

    /* The peer sends data before it has read, and so ACKed, the KeyUpdate. */
    if (!TEST_true(SSL_write_ex(peer, "x", 1, &n)))
        goto end;

    /* The updater reads that record but must hold it back until the ACK. */
    ret = SSL_read(updater, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(updater, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_in_init(updater))
        || !TEST_true(SSL_has_pending(updater)))
        goto end;

    if (!poll_conn_readable(updater, &readable)
        || !TEST_false(readable))
        goto end;

    /* The peer reads the KeyUpdate and ACKs it. */
    ret = SSL_read(peer, buf, sizeof(buf));
    if (!TEST_int_eq(SSL_get_error(peer, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The waiting ACK makes the updater readable. SSL_poll() does not process
     * it, SSL_read() does: that completes the KeyUpdate and releases the held
     * record.
     */
    if (!poll_conn_readable(updater, &readable)
        || !TEST_true(readable)
        || !TEST_true(SSL_in_init(updater))
        || !TEST_true(SSL_read_ex(updater, buf, sizeof(buf), &n))
        || !TEST_mem_eq(buf, n, "x", 1)
        || !TEST_false(SSL_in_init(updater)))
        goto end;

    if (!poll_conn_readable(updater, &readable)
        || !TEST_false(readable))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

/*
 * Test: SSL_poll() on listener with multiple event types.
 *
 * This test verifies that polling a listener with both SSL_POLL_EVENT_IC
 * and SSL_POLL_EVENT_R works correctly.
 */
static int test_dtls_poll_listener_multiple_events(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int retc, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * This test drives a single ClientHello and expects the listener to
     * report the incoming connection immediately, so disable address
     * validation (otherwise the connection is not ready until the HVR/HRR
     * cookie round-trip completes).
     */
    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    /*
     * Poll listener with multiple events BEFORE client sends anything.
     * Should return revents=0 since no incoming connection yet.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC | SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* No incoming connection yet */
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_IC) == 0))
        goto end;

    /* Have client initiate the handshake (send ClientHello) */
    SSL_set_connect_state(clientssl);
    retc = SSL_connect(clientssl);
    err_code = SSL_get_error(clientssl, retc);
    if (!TEST_int_le(retc, 0)
        || !TEST_true(err_code == SSL_ERROR_WANT_READ
            || err_code == SSL_ERROR_WANT_WRITE))
        goto end;

    /*
     * Poll listener with multiple events AFTER client sends ClientHello.
     * Should return SSL_POLL_EVENT_R since data is available on the BIO.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC | SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* Should have at least one event */
    if (!TEST_size_t_gt(poll_result, 0))
        goto end;

    /*
     * The listener should report SSL_POLL_EVENT_R since there's data
     * on the underlying BIO (the ClientHello).
     */
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_IC) != 0))
        goto end;

    testresult = 1;
end:
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: SSL_poll() with SSL_POLL_EVENT_EC after shutdown.
 *
 * This test verifies that SSL_POLL_EVENT_EC (exception condition) is
 * returned after SSL_shutdown() is called on the connection.
 */
static int test_dtls_poll_conn_event_ec(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int retc, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 100) {
            TEST_error("Connection loop did not converge");
            goto end;
        }

        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /* Complete the handshake */
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * Poll server connection for SSL_POLL_EVENT_EC before shutdown.
     * Should return revents=0 since no error/shutdown condition.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = serverssl;
    poll_item.events = SSL_POLL_EVENT_EC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* No error condition yet */
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_EC) == 0))
        goto end;

    /* Initiate shutdown on the server connection */
    SSL_shutdown(serverssl);

    /*
     * Poll server connection for SSL_POLL_EVENT_EC after shutdown.
     * Should return SSL_POLL_EVENT_EC since shutdown is in progress.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = serverssl;
    poll_item.events = SSL_POLL_EVENT_EC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)))
        goto end;

    /* Shutdown is in progress, so SSL_POLL_EVENT_EC should be set */
    if (!TEST_size_t_gt(poll_result, 0))
        goto end;
    if (!TEST_true((poll_item.revents & SSL_POLL_EVENT_EC) != 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test: SSL_poll() with NULL SSL in descriptor.
 *
 * This test verifies that SSL_poll() handles a NULL SSL pointer in the
 * poll descriptor gracefully.
 */
static int test_dtls_poll_null_item(void)
{
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int testresult = 0;

    /* Create a poll item with NULL SSL */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = NULL;
    poll_item.events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_W;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    /*
     * Call SSL_poll with a NULL SSL descriptor.
     * Expected behavior: Should either return success with revents=0 (no-op),
     * or return failure. Either way, it should not crash.
     */
    if (SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0, &poll_result)) {
        /* If it succeeds, revents should be 0 (no events for NULL) */
        if (!TEST_true(poll_item.revents == 0))
            goto end;
    }
    /* If SSL_poll returns 0 (failure), that's also acceptable behavior */

    testresult = 1;
end:
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_3
/*
 * Test DTLS 1.3 SSL Listener handshake message buffering.
 *
 * When a DTLS 1.3 SSL Listener sends handshake messages, multiple records
 * are buffered into a single datagram: at least one datagram must contain
 * multiple DTLS records.
 */
static int test_dtls13_listener_msg_buffering(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    int retc, rets, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;
    unsigned char buf[16384];
    size_t datagram_len;
    BIO_MSG msg;
    size_t msgs_processed;
    int record_count, max_records_in_datagram = 0;
    BIO *client_rbio;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /*
     * Set NO_QUERY_MTU on the context so connections inherit it.
     * This prevents the MTU from being queried before we can set it.
     */
    SSL_CTX_set_options(sctx, SSL_OP_NO_QUERY_MTU);

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);

    retc = SSL_connect(clientssl);
    err_code = SSL_get_error(clientssl, retc);
    if (!TEST_true(retc <= 0
            && (err_code == SSL_ERROR_WANT_READ
                || err_code == SSL_ERROR_WANT_WRITE)))
        goto end;

    while (serverssl == NULL) {
        if (!TEST_int_le(++abortctr, 100))
            goto end;

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
                &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener,
                SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    /* Set a large MTU to prevent message fragmentation */
    SSL_set_mtu(serverssl, 1500);

    abortctr = 0;
    while (1) {
        if (!TEST_int_le(++abortctr, 100))
            goto end;

        rets = SSL_do_handshake(serverssl);
        err_code = SSL_get_error(serverssl, rets);

        if (rets > 0)
            break;

        if (err_code == SSL_ERROR_WANT_READ)
            break;

        if (!TEST_int_eq(err_code, SSL_ERROR_WANT_WRITE))
            goto end;
    }

    /*
     * The server has sent its flight, which should be buffered into one or
     * more datagrams. We read each datagram and count the DTLS records
     * within it. With proper buffering, at least one datagram should
     * contain multiple records.
     */
    client_rbio = SSL_get_rbio(clientssl);
    if (!TEST_ptr(client_rbio))
        goto end;

    /* Read all available datagrams */
    while (1) {
        memset(&msg, 0, sizeof(msg));
        msg.data = buf;
        msg.data_len = sizeof(buf);

        if (!BIO_recvmmsg(client_rbio, &msg, sizeof(msg), 1, 0, &msgs_processed)
            || msgs_processed == 0)
            break;

        datagram_len = msg.data_len;

        /* Count DTLS records in this datagram */
        record_count = 0;
        {
            size_t offset = 0;

            while (offset < datagram_len) {
                unsigned char hdr = buf[offset];
                size_t rec_len, hdr_len;

                /*
                 * Check that the first three bits are set to 001 to verify
                 * that the DTLS 1.3 Unified Header is present. Otherwise,
                 * assume DTLS 1.2 record format.
                 */
                if ((hdr & 0xE0) == 0x20) {
                    /* DTLS 1.3 unified header */
                    if (offset + 4 > datagram_len)
                        break;

                    if (hdr & 0x04) {
                        /* Length field present */
                        hdr_len = 1 + ((hdr & 0x08) ? 2 : 1);
                        if (offset + hdr_len + 2 > datagram_len)
                            break;
                        rec_len = (buf[offset + hdr_len] << 8)
                            | buf[offset + hdr_len + 1];
                        hdr_len += 2;
                    } else {
                        /* No length field - record extends to end of datagram */
                        rec_len = datagram_len - offset - 1
                            - ((hdr & 0x08) ? 2 : 1);
                        hdr_len = 1 + ((hdr & 0x08) ? 2 : 1);
                    }

                    offset += hdr_len + rec_len;
                } else if (hdr >= 20 && hdr <= 25) {
                    /* DTLS 1.2 style record header (13 bytes) */
                    if (offset + 13 > datagram_len)
                        break;
                    rec_len = (buf[offset + 11] << 8) | buf[offset + 12];
                    offset += 13 + rec_len;
                } else {
                    break;
                }

                record_count++;
            }
        }

        if (record_count > max_records_in_datagram)
            max_records_in_datagram = record_count;
    }

    /*
     * The key assertion: with buffering enabled, at least one datagram should
     * contain multiple records.
     */
    if (!TEST_int_gt(max_records_in_datagram, 1))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

static int test_dtls_listener_max_pending_conns_api(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    uint64_t max_conns, retrieved_max_conns;
    int testresult = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto end;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto end;

    /* Retrieve default maximum pending connections (256) */
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &retrieved_max_conns)))
        goto end;

    if (!TEST_uint64_t_eq(retrieved_max_conns, 256))
        goto end;

    max_conns = 10;
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, max_conns)))
        goto end;

    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &retrieved_max_conns)))
        goto end;
    if (!TEST_uint64_t_eq(retrieved_max_conns, max_conns))
        goto end;

    if (!TEST_false(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, 0)))
        goto end;

    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &retrieved_max_conns)))
        goto end;
    if (!TEST_uint64_t_eq(retrieved_max_conns, max_conns))
        goto end;

    testresult = 1;

end:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return testresult;
}

static int test_dtls_listener_max_dgram_size_api(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    uint64_t size, retrieved_size;
    int testresult = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto end;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto end;

    /* Retrieve default maximum datagram size (2000) */
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, &retrieved_size)))
        goto end;
    if (!TEST_uint64_t_eq(retrieved_size, 2000))
        goto end;

    /* Set and read back a larger value */
    size = 9000;
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, size)))
        goto end;
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, &retrieved_size)))
        goto end;
    if (!TEST_uint64_t_eq(retrieved_size, size))
        goto end;

    /* Values above the maximum UDP payload are clamped to 65535 */
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, 100000)))
        goto end;
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, &retrieved_size)))
        goto end;
    if (!TEST_uint64_t_eq(retrieved_size, 65535))
        goto end;

    /* Values below the minimum receive size are rejected... */
    if (!TEST_false(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, 100)))
        goto end;
    /* ...and leave the previous value unchanged. */
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, &retrieved_size)))
        goto end;
    if (!TEST_uint64_t_eq(retrieved_size, 65535))
        goto end;

    testresult = 1;

end:
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return testresult;
}

/*
 * A large dummy ClientHello extension used to inflate the ClientHello beyond
 * the default receive-buffer size, so the functional test below only succeeds
 * once SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE has been raised. The server has no
 * callback registered for this extension type, so per TLS 1.3 rules it simply
 * ignores it.
 */
#define BIG_CH_EXT_TYPE 65280 /* IANA "Reserved for Private Use" range */
#define BIG_CH_EXT_LEN 2500 /* pushes the ClientHello over the 2000 default */

static int big_ch_ext_add_cb(SSL *s, unsigned int ext_type,
    unsigned int context, const unsigned char **out, size_t *outlen,
    X509 *x, size_t chainidx, int *al, void *add_arg)
{
    static const unsigned char padding[BIG_CH_EXT_LEN]; /* zero-filled */

    *out = padding;
    *outlen = sizeof(padding);
    return 1;
}

/*
 * Helper to create a DTLS client on a connected UDP socket. A connected socket
 * lets DTLS discover the large loopback path MTU and send the whole
 * ClientHello in a single datagram, which exercises the listener demux
 * receive-buffer sizing; on an unconnected socket DTLS fragments it into
 * sub-MTU datagrams.
 */
static int create_dtls_client_connected(SSL_CTX *cctx,
    const BIO_ADDR *server_addr, SSL **clientssl, int *client_fd)
{
    BIO *c_bio = NULL;
    int ret = 0;

    *clientssl = NULL;
    *client_fd = -1;

    *client_fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(*client_fd, 0))
        goto err;

    if (!TEST_true(BIO_connect(*client_fd, server_addr, 0)))
        goto err;

    if (!TEST_true(BIO_socket_nbio(*client_fd, 1)))
        goto err;

    c_bio = BIO_new_dgram(*client_fd, BIO_NOCLOSE);
    if (!TEST_ptr(c_bio))
        goto err;

    if (!TEST_ptr(*clientssl = SSL_new(cctx)))
        goto err;

    SSL_set_bio(*clientssl, c_bio, c_bio);
    c_bio = NULL;

    ret = 1;

err:
    BIO_free(c_bio);
    if (ret == 0) {
        SSL_free(*clientssl);
        if (*client_fd >= 0)
            BIO_closesocket(*client_fd);
        *clientssl = NULL;
        *client_fd = -1;
    }
    return ret;
}

/*
 * Functional test for SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE.
 *
 * A connected client sends a ClientHello inflated (via a large custom
 * extension) past the default 2000-byte receive buffer, as a single datagram.
 * With the listener's max datagram size raised above the ClientHello size, the
 * demux receives it whole and the HRR handshake completes. With the default
 * size the oversized ClientHello would be truncated and the handshake would
 * stall - so this test passing demonstrates the tunable takes effect. (The
 * other listener tests avoid the issue only because they use unconnected
 * clients that fragment the ClientHello.)
 */
static int test_dtls_listener_max_dgram_size_functional(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1, client_fd = -1;
    const char msg[] = "Hello large ClientHello";
    char buf[64];
    size_t written, readbytes;
    int testresult = 0;
    int retc, err_code;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int abortctr = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* Inflate the ClientHello past the 2000-byte default receive buffer. */
    if (!TEST_true(SSL_CTX_add_custom_ext(cctx, BIG_CH_EXT_TYPE,
            SSL_EXT_CLIENT_HELLO, big_ch_ext_add_cb, NULL, NULL, NULL, NULL)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /* Raise the receive size above the inflated ClientHello. */
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_DGRAM_SIZE, 9000)))
        goto end;

    if (!TEST_true(create_dtls_client_connected(cctx, server_addr,
            &clientssl, &client_fd)))
        goto end;

    SSL_set_connect_state(clientssl);
    while (serverssl == NULL) {
        if (++abortctr > 200) {
            TEST_error("connection did not converge (oversized ClientHello)");
            goto end;
        }

        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
                &poll_timeout, 0, &poll_result)))
            goto end;

        if (poll_result > 0 && (poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            serverssl = SSL_accept_connection(listener,
                SSL_ACCEPT_CONNECTION_NO_BLOCK);

        /* Loopback delivery can lag and a lost datagram needs a retransmit */
        OSSL_sleep(10);
    }

    if (!TEST_ptr(serverssl))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (!TEST_true(SSL_write_ex(clientssl, msg, sizeof(msg), &written))
        || !TEST_size_t_eq(written, sizeof(msg)))
        goto end;

    if (!TEST_true(dtls_read_with_retry(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_size_t_eq(readbytes, sizeof(msg))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_dtls_listener_max_pending_conns_invalid(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL *listener = NULL;
    uint64_t retrieved_max_conns;
    int testresult = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto end;

    if (!TEST_ptr(listener = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto end;

    /* Retrieve default maximum pending connections (256) */
    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &retrieved_max_conns)))
        goto end;

    if (!TEST_uint64_t_eq(retrieved_max_conns, 256))
        goto end;

    /* Setting the cap to 0 must fail - the cap cannot be disabled */
    if (!TEST_false(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, 0)))
        goto end;

    if (!TEST_true(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &retrieved_max_conns)))
        goto end;
    if (!TEST_uint64_t_eq(retrieved_max_conns, 256))
        goto end;

    /* Setting on a non-listener SSL should fail */
    if (!TEST_ptr(ssl = SSL_new(ctx)))
        goto end;
    if (!TEST_false(SSL_set_generic_value_uint(ssl,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, 100)))
        goto end;

    /* Get on non-listener should fail */
    if (!TEST_false(SSL_get_generic_value_uint(ssl,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &retrieved_max_conns)))
        goto end;

    /* Get with a NULL out-value must fail */
    if (!TEST_false(SSL_get_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, NULL)))
        goto end;

    /*
     * A non-GENERIC value class must be rejected: these tunables are local
     * configuration and do not participate in feature negotiation.
     */
    if (!TEST_false(SSL_set_value_uint(listener, SSL_VALUE_CLASS_FEATURE_REQUEST,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, 100)))
        goto end;
    if (!TEST_false(SSL_get_value_uint(listener, SSL_VALUE_CLASS_FEATURE_REQUEST,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &retrieved_max_conns)))
        goto end;

    testresult = 1;

end:
    SSL_free(ssl);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return testresult;
}

#define PENDING_CAP_TEST_LIMIT 3
#define PENDING_CAP_TEST_CLIENTS 5

/*
 * Helper for the pending-connection cap tests.
 *
 * Creates a single DTLS client, sends its initial ClientHello
 * then drives the listener once via SSL_poll() so it processes the ClientHello
 * - either admitting a pending connection (and sending an HVR/HRR) or rejecting
 * it once the cap has been reached.
 *
 * On success the new client SSL and its socket fd are returned via *client and
 * *client_fd for the caller to clean up.
 *
 * Returns 1 on success, 0 on failure.
 */
static int cap_test_send_clienthello(SSL_CTX *cctx, const BIO_ADDR *server_addr,
    SSL *listener, SSL **client, int *client_fd)
{
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int ret, err_code;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, client, client_fd)))
        return 0;

    /* Client sends initial ClientHello */
    SSL_set_connect_state(*client);
    ret = SSL_connect(*client);
    err_code = SSL_get_error(*client, ret);

    /* The ClientHello should be sent but the handshake should not complete */
    if (!TEST_int_le(ret, 0))
        return 0;
    if (!TEST_true(err_code == SSL_ERROR_WANT_READ || err_code == SSL_ERROR_WANT_WRITE))
        return 0;

    /*
     * Drive the listener so it processes the ClientHello. Depending on the
     * current pending count it either creates a pending connection and sends
     * an HRR/HVR, or rejects the connection and releases the packet once the
     * cap has been reached.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 100000;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
            &poll_timeout, 0, &poll_result)))
        return 0;

    return 1;
}

/*
 * Test that pending connection cap is enforced.
 *
 * This test:
 *   1. Creates a listener with max_pending_conns = 3
 *   2. Starts 5 clients that send ClientHello but don't complete handshake
 *   3. Verifies only 3 pending connections are created
 *   4. The 4th and 5th clients should be rejected (their packets released)
 */
static int test_pending_conn_cap_enforcement(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[PENDING_CAP_TEST_CLIENTS] = { NULL };
    int client_fds[PENDING_CAP_TEST_CLIENTS] = { -1, -1, -1, -1, -1 };
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1;
    int testresult = 0;
    int i;

    /* Create SSL contexts */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto err;

    /* Create listener with HVR required (so connections stay pending) */
    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;

    /* Set the pending connection cap to 3 */
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, PENDING_CAP_TEST_LIMIT)))
        goto err;

    /* Verify the cap was set */
    {
        uint64_t v;
        if (!TEST_true(SSL_get_generic_value_uint(listener,
                SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &v)))
            goto err;
        if (!TEST_uint64_t_eq(v, PENDING_CAP_TEST_LIMIT))
            goto err;
    }

    /*
     * Create 5 clients and have each send their ClientHello.
     * The first three should end up in the pending connections.
     * The 4th and 5th clients should be rejected due to the cap.
     */
    for (i = 0; i < PENDING_CAP_TEST_CLIENTS; i++)
        if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
                &clients[i], &client_fds[i])))
            goto err;

    /*
     * Only PENDING_CAP_TEST_LIMIT connections should have been admitted to
     * pending_conns; the remaining clients were rejected once the cap was
     * reached. Read the count directly from the listener's pending lookup
     * table (there is no public accessor by design - the cap is silent).
     */
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                            ((DTLS_LISTENER *)listener)->pending_conns),
            PENDING_CAP_TEST_LIMIT))
        goto err;

    testresult = 1;

err:
    for (i = 0; i < PENDING_CAP_TEST_CLIENTS; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }

    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that pending connection cap and timeout interaction.
 *
 * This test:
 *   1. Creates a listener with max_pending_conns = 3
 *   2. Starts 5 clients that send ClientHello but don't complete handshake
 *   3. Verifies there are 3 pending connections
 *   4. Waits for the pending connections to timeout and be released
 *   5. Add the last two clients
 *   6. Verifies there are 2 pending connections
 */
static int test_pending_cap_with_timeout(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[PENDING_CAP_TEST_CLIENTS] = { NULL };
    int client_fds[PENDING_CAP_TEST_CLIENTS] = { -1, -1, -1, -1, -1 };
    BIO_ADDR *server_addr = NULL;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int server_fd = -1;
    int testresult = 0;
    int i;

    /* Create SSL contexts */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto err;

    /* Create listener with HVR required (so connections stay pending) */
    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;

    /* Set the pending connection cap to 3 */
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, PENDING_CAP_TEST_LIMIT)))
        goto err;

    /* Verify the cap was set */
    {
        uint64_t v;
        if (!TEST_true(SSL_get_generic_value_uint(listener,
                SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, &v)))
            goto err;
        if (!TEST_uint64_t_eq(v, PENDING_CAP_TEST_LIMIT))
            goto err;
    }

    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, 1000)))
        goto err;

    timeout_test_fake_time = ossl_time_from_time_t(1700000000);
    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(listener,
            /* Use a callback that returns timeout_test_fake_time */
            timeout_test_now_cb, NULL)))
        goto err;

    /*
     * Create 5 clients and have each send their ClientHello.
     * The first three should end up in the pending connections.
     * The 4th and 5th clients should be rejected due to the cap.
     */
    for (i = 0; i < PENDING_CAP_TEST_LIMIT; i++)
        if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
                &clients[i], &client_fds[i])))
            goto err;

    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                            ((DTLS_LISTENER *)listener)->pending_conns),
            PENDING_CAP_TEST_LIMIT))
        goto err;

    /* Advance time past timeout (5 seconds > 1 second timeout) */
    timeout_test_fake_time = ossl_time_add(timeout_test_fake_time,
        ossl_seconds2time(5));

    /* Trigger a tick to process timeouts */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
            &poll_timeout, 0, &poll_result)))
        goto err;

    for (i = PENDING_CAP_TEST_LIMIT; i < PENDING_CAP_TEST_CLIENTS; i++)
        if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
                &clients[i], &client_fds[i])))
            goto err;

    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                            ((DTLS_LISTENER *)listener)->pending_conns),
            PENDING_CAP_TEST_CLIENTS - PENDING_CAP_TEST_LIMIT))
        goto err;

    testresult = 1;

err:
    for (i = 0; i < PENDING_CAP_TEST_CLIENTS; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }

    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Pending connections expire oldest first, and only the ones that are due.
 *
 * Three clients send a ClientHello one second apart under a three second
 * pending timeout. A tick half a second after the first one is due must
 * expire it alone; the second and third follow, one per second, in order.
 * Expiry stops at the first connection that is not due, so this would fail
 * if the pending table were not walked in creation order.
 */
#define EXPIRY_ORDER_CLIENTS 3

static int test_pending_timeout_expires_oldest_first(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[EXPIRY_ORDER_CLIENTS] = { NULL };
    int client_fds[EXPIRY_ORDER_CLIENTS] = { -1, -1, -1 };
    BIO_ADDR *server_addr = NULL;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int server_fd = -1;
    int testresult = 0;
    int i;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto err;

    /* HVR is required, so the connections stay pending */
    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;

    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, 3000)))
        goto err;

    timeout_test_fake_time = ossl_time_from_time_t(1700000000);
    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(listener,
            timeout_test_now_cb, NULL)))
        goto err;

    /* One ClientHello per second: created at T, T + 1 and T + 2 */
    for (i = 0; i < EXPIRY_ORDER_CLIENTS; i++) {
        if (i > 0)
            timeout_test_fake_time = ossl_time_add(timeout_test_fake_time,
                ossl_seconds2time(1));
        if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
                &clients[i], &client_fds[i])))
            goto err;
    }
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                            ((DTLS_LISTENER *)listener)->pending_conns),
            EXPIRY_ORDER_CLIENTS))
        goto err;

    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    /* T + 3.5: the first is due, the second (2.5 s old) is not */
    timeout_test_fake_time = ossl_time_add(timeout_test_fake_time,
        ossl_ms2time(1500));
    for (i = EXPIRY_ORDER_CLIENTS - 1; i >= 0; i--) {
        poll_item.revents = 0;
        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
                &poll_timeout, 0, &poll_result))
            || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                                   ((DTLS_LISTENER *)listener)->pending_conns),
                (size_t)i))
            goto err;
        /* A second later the next one is due */
        timeout_test_fake_time = ossl_time_add(timeout_test_fake_time,
            ossl_seconds2time(1));
    }

    testresult = 1;

err:
    for (i = 0; i < EXPIRY_ORDER_CLIENTS; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }

    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * The hashing keys of the lookups below. A lookup takes its key from the
 * caller and draws none itself; the listener draws its key with
 * RAND_priv_bytes_ex(), and any fixed key does for these tests.
 */
static const OSSL_HTABLE_KEY lookup_key = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const OSSL_HTABLE_KEY lookup_other_key = {
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
    0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f
};

/*
 * A peer address hashed by one lookup probes and registers in the lookups
 * created with the same hashing key, through a key or hashed afresh. A
 * lookup created with another key hashes the address differently.
 */
static int test_dgram_conn_lookup_shared_key(void)
{
    SSL_CTX *sctx = NULL;
    SSL *ssl = NULL;
    DGRAM_CONN_LOOKUP *a = NULL, *b = NULL, *c = NULL;
    DGRAM_CONN_KEY key, bkey, ckey;
    DGRAM_URXE urxe;
    BIO_ADDR *peer = NULL;
    unsigned char raw[4] = { 192, 0, 2, 1 };
    int testresult = 0;

    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_ptr(ssl = SSL_new(sctx))
        || !TEST_ptr(peer = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(peer, AF_INET, raw, sizeof(raw),
            htons(4433)))
        || !TEST_ptr_null(ossl_dgram_conn_lookup_new_addr(NULL, 0))
        || !TEST_ptr(a = ossl_dgram_conn_lookup_new_addr(lookup_key, 0))
        || !TEST_ptr(b = ossl_dgram_conn_lookup_new_addr(lookup_key, 0))
        || !TEST_ptr(c = ossl_dgram_conn_lookup_new_addr(lookup_other_key, 0)))
        goto end;

    /* Hashed by |a|, the key registers in and finds through |b| alone */
    if (!TEST_true(ossl_dgram_conn_lookup_hash(a, peer, &key))
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find_key(a, &key))
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find_key(b, &key))
        || !TEST_true(ossl_dgram_conn_lookup_register_key(b, &key, peer, ssl))
        || !TEST_ptr_eq(ossl_dgram_conn_lookup_find_key(b, &key), ssl)
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find_key(a, &key))
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(b), 1)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(a), 0))
        goto end;

    /* Hashed afresh by |b|, and by a datagram's peer address, it is found */
    memset(&urxe, 0, sizeof(urxe));
    BIO_ADDR_copy(&urxe.peer, peer);
    if (!TEST_true(ossl_dgram_conn_lookup_hash(b, peer, &bkey))
        || !TEST_uint64_t_eq(bkey.hash, key.hash)
        || !TEST_size_t_eq(bkey.len, key.len)
        || !TEST_mem_eq(bkey.buf, bkey.len, key.buf, key.len)
        || !TEST_ptr_eq(ossl_dgram_conn_lookup_find_key(b, &bkey), ssl)
        || !TEST_ptr_eq(ossl_dgram_conn_lookup_find(b, &urxe), ssl)
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find(a, &urxe)))
        goto end;

    /* The same bytes under another key: the key is what the hash depends on */
    if (!TEST_true(ossl_dgram_conn_lookup_hash(c, peer, &ckey))
        || !TEST_mem_eq(ckey.buf, ckey.len, key.buf, key.len)
        || !TEST_uint64_t_ne(ckey.hash, key.hash)
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find(c, &urxe)))
        goto end;

    /* Unregistered through its own link, it is gone from |b| */
    if (!TEST_true(ossl_dgram_conn_lookup_unregister(ssl))
        || !TEST_false(ossl_dgram_conn_lookup_unregister(ssl))
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(b), 0)
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find_key(b, &key)))
        goto end;

    testresult = 1;
end:
    /* The lookups unlink what is still registered; the SSL is freed last */
    ossl_dgram_conn_lookup_free(c);
    ossl_dgram_conn_lookup_free(b);
    ossl_dgram_conn_lookup_free(a);
    BIO_ADDR_free(peer);
    SSL_free(ssl);
    SSL_CTX_free(sctx);
    return testresult;
}

/*
 * A lookup created for a few entries grows under many: every entry stays
 * found through the growth, and so does every one left after unregistering.
 */
#define LOOKUP_GROW_CONNS 300

/*
 * Search |lookup| for every connection of the test, with its lock and, if
 * it has readers without it (|rcu|), as they do. Unregistered are those
 * with an even index if |odd_only|.
 */
static int lookup_grows_check(DGRAM_CONN_LOOKUP *lookup,
    OSSL_RCU_LOCK_FAST *rcu, SSL **ssl, int odd_only)
{
    DGRAM_URXE urxe;
    DGRAM_CONN_KEY key;
    unsigned char raw[4] = { 192, 0, 2, 1 };
    unsigned int token;
    SSL *want, *found;
    int i;

    memset(&urxe, 0, sizeof(urxe));
    for (i = 0; i < LOOKUP_GROW_CONNS; i++) {
        want = odd_only && i % 2 == 0 ? NULL : ssl[i];
        if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_INET, raw, sizeof(raw),
                htons(1024 + i)))
            || !TEST_ptr_eq(ossl_dgram_conn_lookup_find(lookup, &urxe), want))
            return 0;
        if (rcu == NULL)
            continue;
        if (!TEST_true(ossl_dgram_conn_lookup_hash(lookup, &urxe.peer, &key)))
            return 0;
        ossl_rcu_read_lock_fast(rcu, &token);
        found = ossl_dgram_conn_lookup_find_key_rcu(lookup, &key);
        ossl_rcu_read_unlock_fast(rcu, token);
        if (!TEST_ptr_eq(found, want))
            return 0;
    }
    return 1;
}

/*
 * The same with readers without the lookup's lock (idx 1): the table grows
 * with them kept out, after which they find the buckets again. Their lock
 * is given to a lookup once, while it is empty. Unregistering without
 * waiting for them leaves the wait to the caller, and only if the lookup
 * has such readers.
 */
static int test_dgram_conn_lookup_grows(int idx)
{
    SSL_CTX *sctx = NULL;
    SSL *ssl[LOOKUP_GROW_CONNS] = { NULL };
    DGRAM_CONN_LOOKUP *lookup = NULL;
    DGRAM_URXE urxe;
    OSSL_RCU_LOCK_FAST rcu_lock, *rcu = NULL;
    unsigned char raw[4] = { 192, 0, 2, 1 };
    int i, owed, testresult = 0;

    memset(&urxe, 0, sizeof(urxe));
    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method()))
        /* 64 buckets to start with, doubled at 65, 129 and 257 entries */
        || !TEST_ptr(lookup = ossl_dgram_conn_lookup_new_addr(lookup_key, 4)))
        goto end;
    if (idx == 1) {
        if (!ossl_rcu_lock_init_fast(&rcu_lock)) {
            /* A lookup takes no lock in a build that has none */
            if (TEST_false(ossl_dgram_conn_lookup_set_rcu(lookup, &rcu_lock,
                    NULL)))
                testresult = TEST_skip("no OSSL_RCU_LOCK_FAST in this build");
            goto end;
        }
        rcu = &rcu_lock;
        if (!TEST_false(ossl_dgram_conn_lookup_set_rcu(lookup, NULL, NULL))
            || !TEST_true(ossl_dgram_conn_lookup_set_rcu(lookup, rcu, NULL))
            || !TEST_false(ossl_dgram_conn_lookup_set_rcu(lookup, rcu, NULL)))
            goto end;
    }

    for (i = 0; i < LOOKUP_GROW_CONNS; i++)
        if (!TEST_ptr(ssl[i] = SSL_new(sctx))
            || !TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_INET, raw,
                sizeof(raw), htons(1024 + i)))
            || !TEST_true(ossl_dgram_conn_lookup_register_addr(lookup,
                &urxe.peer, ssl[i])))
            goto end;
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(lookup),
            LOOKUP_GROW_CONNS)
        || !lookup_grows_check(lookup, rcu, ssl, 0)
        /* Not empty any more */
        || (rcu != NULL
            && !TEST_false(ossl_dgram_conn_lookup_set_rcu(lookup, rcu, NULL))))
        goto end;

    /* Every other one of them without waiting for the readers */
    for (i = 0; i < LOOKUP_GROW_CONNS; i += 2) {
        if (i % 4 != 0) {
            if (!TEST_true(ossl_dgram_conn_lookup_unregister(ssl[i])))
                goto end;
            continue;
        }
        owed = -1;
        if (!TEST_true(ossl_dgram_conn_lookup_unregister_nowait(ssl[i], &owed))
            || !TEST_int_eq(owed, rcu != NULL))
            goto end;
        if (owed)
            ossl_synchronize_rcu_fast(rcu);
        /* Not registered any more: nothing to unlink or to wait for */
        owed = -1;
        if (!TEST_false(ossl_dgram_conn_lookup_unregister_nowait(ssl[i],
                &owed))
            || !TEST_int_eq(owed, 0))
            goto end;
    }
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(lookup),
            LOOKUP_GROW_CONNS / 2)
        || !lookup_grows_check(lookup, rcu, ssl, 1))
        goto end;

    /* An unregistered connection registers again, under another address */
    if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_INET, raw, sizeof(raw),
            htons(1024 + LOOKUP_GROW_CONNS)))
        || !TEST_true(ossl_dgram_conn_lookup_register_addr(lookup, &urxe.peer,
            ssl[0]))
        || !TEST_ptr_eq(ossl_dgram_conn_lookup_find(lookup, &urxe), ssl[0]))
        goto end;

    testresult = 1;
end:
    /* Freeing the lookup unlinks what is still registered */
    ossl_dgram_conn_lookup_free(lookup);
    for (i = 0; i < LOOKUP_GROW_CONNS; i++)
        SSL_free(ssl[i]);
    SSL_CTX_free(sctx);
    return testresult;
}

#if defined(OPENSSL_THREADS)
/*
 * Readers search a lookup without its lock, on the read side of its RCU
 * lock, while the one writer registers connections, so that the table grows
 * under them, and then takes connections out and puts them back. A reader
 * must never find a connection under another's key, nor one that the writer
 * has marked as gone: unregistering waits for the readers that may have
 * found the connection, and the writer marks it after that. In every other
 * round the writer unregisters without waiting and waits by itself, as an
 * owner does that releases its lock in between, with the mutex the lookup
 * was given for its own waits. A reader looks at the mark many times while
 * it holds the connection, so that a writer which does not wait has the time
 * to mark it.
 */
#define LOOKUP_RCU_READERS 3
#define LOOKUP_RCU_CONNS 300 /* grows at 65, 129 and 257 */
#define LOOKUP_RCU_ROUNDS 20000
#define LOOKUP_RCU_MAX_ROUNDS 5000000
#define LOOKUP_RCU_REREADS 64
/* The searches each reader makes while the writer works, at least */
#define LOOKUP_RCU_MIN_SEARCHES 4096

static struct {
    DGRAM_CONN_LOOKUP *lookup;
    OSSL_RCU_LOCK_FAST rcu;
    CRYPTO_MUTEX *sync; /* serialises the waits on |rcu| */
    CRYPTO_RWLOCK *lock; /* for the CRYPTO_atomic_ fallbacks */
    SSL *ssl[LOOKUP_RCU_CONNS];
    BIO_ADDR peer[LOOKUP_RCU_CONNS];
    DGRAM_CONN_KEY key[LOOKUP_RCU_CONNS];
    int gone[LOOKUP_RCU_CONNS];
    int stop;
    int failed;
    int progress[LOOKUP_RCU_READERS]; /* searches so far, now and then */
    int searches; /* written by the readers when they end */
    int hits;
} lookup_rcu;

static int lookup_rcu_get(int *p)
{
    int v = 1;

    return CRYPTO_atomic_load_int(p, &v, lookup_rcu.lock) ? v : 1;
}

static void lookup_rcu_set(int *p, int v)
{
    if (!CRYPTO_atomic_store_int(p, v, lookup_rcu.lock))
        (void)CRYPTO_atomic_store_int(&lookup_rcu.failed, 1, lookup_rcu.lock);
}

static unsigned int lookup_rcu_reader(void *arg)
{
    size_t me = (size_t)arg;
    unsigned int seed = (unsigned int)me * 2654435761U + 1;
    unsigned int token;
    int searches = 0, hits = 0, i, r, failed = 0, ret;
    SSL *found;

    while (!failed && !lookup_rcu_get(&lookup_rcu.stop)) {
        seed = seed * 1103515245U + 12345U;
        i = (int)((seed >> 8) % LOOKUP_RCU_CONNS);
        ossl_rcu_read_lock_fast(&lookup_rcu.rcu, &token);
        found = ossl_dgram_conn_lookup_find_key_rcu(lookup_rcu.lookup,
            &lookup_rcu.key[i]);
        if (found != NULL) {
            hits++;
            if (found != lookup_rcu.ssl[i])
                failed = 1;
            for (r = 0; r < LOOKUP_RCU_REREADS; r++)
                if (lookup_rcu_get(&lookup_rcu.gone[i]))
                    failed = 1;
        }
        ossl_rcu_read_unlock_fast(&lookup_rcu.rcu, token);
        if (++searches % 256 == 0)
            lookup_rcu_set(&lookup_rcu.progress[me], searches);
    }
    if (failed)
        lookup_rcu_set(&lookup_rcu.failed, 1);
    (void)CRYPTO_atomic_add(&lookup_rcu.searches, searches, &ret,
        lookup_rcu.lock);
    (void)CRYPTO_atomic_add(&lookup_rcu.hits, hits, &ret, lookup_rcu.lock);
    return 1;
}

/*
 * With |since| >= 0: has every reader made LOOKUP_RCU_MIN_SEARCHES more than
 * |since|, or with 0 any search at all? With -1: the most any one has made.
 */
static int lookup_rcu_readers_at(int since)
{
    int r, n, most = 0;

    for (r = 0; r < LOOKUP_RCU_READERS; r++) {
        n = lookup_rcu_get(&lookup_rcu.progress[r]);
        if (since < 0) {
            most = n > most ? n : most;
            continue;
        }
        if (n == 0 || n - since < (since == 0 ? 1 : LOOKUP_RCU_MIN_SEARCHES))
            return 0;
    }
    return since < 0 ? most : 1;
}

static int test_dgram_conn_lookup_rcu_threads(void)
{
    SSL_CTX *sctx = NULL;
    CRYPTO_THREAD *threads[LOOKUP_RCU_READERS];
    unsigned char raw[4] = { 192, 0, 2, 1 };
    int i, prev, base, owed, started = 0, testresult = 0;

    memset(&lookup_rcu, 0, sizeof(lookup_rcu));
    if (!ossl_rcu_lock_init_fast(&lookup_rcu.rcu))
        return TEST_skip("no OSSL_RCU_LOCK_FAST in this build");
    if (!TEST_ptr(lookup_rcu.lock = CRYPTO_THREAD_lock_new())
        || !TEST_ptr(lookup_rcu.sync = ossl_crypto_mutex_new())
        || !TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_ptr(lookup_rcu.lookup = ossl_dgram_conn_lookup_new_addr(
                         lookup_key, 0))
        || !TEST_true(ossl_dgram_conn_lookup_set_rcu(lookup_rcu.lookup,
            &lookup_rcu.rcu, lookup_rcu.sync)))
        goto end;
    for (i = 0; i < LOOKUP_RCU_CONNS; i++)
        if (!TEST_ptr(lookup_rcu.ssl[i] = SSL_new(sctx))
            || !TEST_true(BIO_ADDR_rawmake(&lookup_rcu.peer[i], AF_INET, raw,
                sizeof(raw), htons(1024 + i)))
            || !TEST_true(ossl_dgram_conn_lookup_hash(lookup_rcu.lookup,
                &lookup_rcu.peer[i], &lookup_rcu.key[i])))
            goto end;

    for (i = 0; i < LOOKUP_RCU_READERS; i++) {
        threads[i] = ossl_crypto_thread_native_start(lookup_rcu_reader,
            (void *)(size_t)i, 1);
        if (!TEST_ptr(threads[i]))
            break;
        started++;
    }

    /*
     * The writer is quick, and the readers must search while it works, also
     * on a loaded machine: it waits for them to start, and works until each
     * has searched enough.
     */
    while (started == LOOKUP_RCU_READERS && !lookup_rcu_readers_at(0)
        && !lookup_rcu_get(&lookup_rcu.failed))
        OSSL_sleep(0);

    /* The table grows with the readers searching it */
    for (i = 0; i < LOOKUP_RCU_CONNS; i++)
        if (!TEST_true(ossl_dgram_conn_lookup_register_key(lookup_rcu.lookup,
                &lookup_rcu.key[i], &lookup_rcu.peer[i], lookup_rcu.ssl[i])))
            goto stop;

    /*
     * Each round takes a connection out and marks it, and puts back the one
     * the round before took out, so that a mark stays for a round.
     */
    base = lookup_rcu_readers_at(-1);
    for (i = 0, prev = -1; (i < LOOKUP_RCU_ROUNDS
                               || !lookup_rcu_readers_at(base))
        && i < LOOKUP_RCU_MAX_ROUNDS
        && !lookup_rcu_get(&lookup_rcu.failed);
        i++) {
        int c = (i * 7) % LOOKUP_RCU_CONNS;

        if (i % 2 == 0) {
            if (!TEST_true(ossl_dgram_conn_lookup_unregister(
                    lookup_rcu.ssl[c])))
                break;
        } else {
            if (!TEST_true(ossl_dgram_conn_lookup_unregister_nowait(
                    lookup_rcu.ssl[c], &owed))
                || !TEST_true(owed))
                break;
            ossl_crypto_mutex_lock(lookup_rcu.sync);
            ossl_synchronize_rcu_fast(&lookup_rcu.rcu);
            ossl_crypto_mutex_unlock(lookup_rcu.sync);
        }
        /* No reader can find it any more, and none still holds it */
        lookup_rcu_set(&lookup_rcu.gone[c], 1);
        if (prev >= 0) {
            lookup_rcu_set(&lookup_rcu.gone[prev], 0);
            if (!TEST_true(ossl_dgram_conn_lookup_register_key(
                    lookup_rcu.lookup, &lookup_rcu.key[prev],
                    &lookup_rcu.peer[prev], lookup_rcu.ssl[prev])))
                break;
        }
        prev = c;
    }
    if (TEST_int_ge(i, LOOKUP_RCU_ROUNDS)
        && TEST_int_lt(i, LOOKUP_RCU_MAX_ROUNDS))
        testresult = 1;

stop:
    lookup_rcu_set(&lookup_rcu.stop, 1);
    for (i = 0; i < started; i++) {
        ossl_crypto_thread_native_join(threads[i], NULL);
        ossl_crypto_thread_native_clean(threads[i]);
    }
    if (!TEST_int_eq(started, LOOKUP_RCU_READERS)
        || !TEST_false(lookup_rcu.failed)
        /* The readers did find connections */
        || !TEST_int_gt(lookup_rcu.hits, 0))
        testresult = 0;
    TEST_info("%d searches, %d hits", lookup_rcu.searches, lookup_rcu.hits);
end:
    ossl_dgram_conn_lookup_free(lookup_rcu.lookup);
    for (i = 0; i < LOOKUP_RCU_CONNS; i++)
        SSL_free(lookup_rcu.ssl[i]);
    SSL_CTX_free(sctx);
    ossl_crypto_mutex_free(&lookup_rcu.sync);
    CRYPTO_THREAD_lock_free(lookup_rcu.lock);
    return testresult;
}
#endif /* OPENSSL_THREADS */

#ifndef OPENSSL_NO_UNIX_SOCK
/*
 * A link keeps the key bytes of its address where they fit, and a probe
 * compares them in place. The key of a long AF_UNIX address does not fit, and
 * a probe builds it from the address instead. Addresses of both kinds are
 * registered in one table, found, and told apart from an address that differs
 * from theirs in its last byte.
 */
static int test_dgram_conn_lookup_key_len(void)
{
    /* A key is the family (int), the port (16 bits) and the path */
    static const char *const paths[] = {
        "/tmp/dtls-short-a", /* 17 bytes: the longest key a link keeps */
        "/tmp/dtls-short-b",
        "/tmp/dtls-longer-a", /* 18 bytes: one more than fits */
        "/tmp/dtls-longer-b",
        "/tmp/dtls-listener-test/a-much-longer-socket-path/a",
        "/tmp/dtls-listener-test/a-much-longer-socket-path/b"
    };
    SSL_CTX *sctx = NULL;
    SSL *ssl[OSSL_NELEM(paths)] = { NULL };
    DGRAM_CONN_LOOKUP *lookup = NULL;
    DGRAM_CONN_KEY key;
    DGRAM_URXE urxe;
    size_t i;
    int testresult = 0;

    memset(&urxe, 0, sizeof(urxe));
    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_ptr(lookup = ossl_dgram_conn_lookup_new_addr(lookup_key, 0)))
        goto end;
    for (i = 0; i < OSSL_NELEM(paths); i++)
        if (!TEST_ptr(ssl[i] = SSL_new(sctx)))
            goto end;

    /* The paths are of the lengths this test is about */
    if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[0],
            strlen(paths[0]), 0))
        || !TEST_true(ossl_dgram_conn_lookup_hash(lookup, &urxe.peer, &key))
        || !TEST_size_t_eq(key.len, DGRAM_CONN_LINK_KEY_LEN)
        || !TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[2],
            strlen(paths[2]), 0))
        || !TEST_true(ossl_dgram_conn_lookup_hash(lookup, &urxe.peer, &key))
        || !TEST_size_t_eq(key.len, DGRAM_CONN_LINK_KEY_LEN + 1))
        goto end;

    /* With the "a" of each pair registered, its "b" is not found */
    for (i = 0; i < OSSL_NELEM(paths); i += 2)
        if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[i],
                strlen(paths[i]), 0))
            || !TEST_true(ossl_dgram_conn_lookup_register_addr(lookup,
                &urxe.peer, ssl[i])))
            goto end;
    for (i = 0; i < OSSL_NELEM(paths); i++)
        if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[i],
                strlen(paths[i]), 0))
            || !TEST_ptr_eq(ossl_dgram_conn_lookup_find(lookup, &urxe),
                i % 2 == 0 ? ssl[i] : NULL))
            goto end;

    /* Registered twice, an address of either kind is refused */
    for (i = 0; i < OSSL_NELEM(paths); i += 2)
        if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[i],
                strlen(paths[i]), 0))
            || !TEST_false(ossl_dgram_conn_lookup_register_addr(lookup,
                &urxe.peer, ssl[i + 1])))
            goto end;

    /* With every one registered, each finds its own connection */
    for (i = 1; i < OSSL_NELEM(paths); i += 2)
        if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[i],
                strlen(paths[i]), 0))
            || !TEST_true(ossl_dgram_conn_lookup_register_addr(lookup,
                &urxe.peer, ssl[i])))
            goto end;
    for (i = 0; i < OSSL_NELEM(paths); i++)
        if (!TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[i],
                strlen(paths[i]), 0))
            || !TEST_ptr_eq(ossl_dgram_conn_lookup_find(lookup, &urxe), ssl[i]))
            goto end;

    /*
     * A connection that had a long key registers again under a short one,
     * and the other way round: the link keeps nothing of the key before.
     */
    if (!TEST_true(ossl_dgram_conn_lookup_unregister(ssl[0]))
        || !TEST_true(ossl_dgram_conn_lookup_unregister(ssl[4]))
        || !TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[0],
            strlen(paths[0]), 0))
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find(lookup, &urxe))
        || !TEST_true(ossl_dgram_conn_lookup_register_addr(lookup, &urxe.peer,
            ssl[4]))
        || !TEST_ptr_eq(ossl_dgram_conn_lookup_find(lookup, &urxe), ssl[4])
        || !TEST_true(BIO_ADDR_rawmake(&urxe.peer, AF_UNIX, paths[4],
            strlen(paths[4]), 0))
        || !TEST_ptr_null(ossl_dgram_conn_lookup_find(lookup, &urxe))
        || !TEST_true(ossl_dgram_conn_lookup_register_addr(lookup, &urxe.peer,
            ssl[0]))
        || !TEST_ptr_eq(ossl_dgram_conn_lookup_find(lookup, &urxe), ssl[0])
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(lookup),
            OSSL_NELEM(paths)))
        goto end;

    testresult = 1;
end:
    /* Freeing the lookup unlinks what is still registered */
    ossl_dgram_conn_lookup_free(lookup);
    for (i = 0; i < OSSL_NELEM(paths); i++)
        SSL_free(ssl[i]);
    SSL_CTX_free(sctx);
    return testresult;
}
#endif /* !OPENSSL_NO_UNIX_SOCK */

/*
 * A backward step of the listener's clock must not stop pending connections
 * from expiring.
 *
 * The first connection is created before the step, so it carries a stamp
 * ahead of the clock. Expiry walks the connections in creation order and
 * stops at the first one that is not due, so if that stamp were left alone
 * nothing would expire until the clock had made up the whole step, an hour
 * here. The stale stamp is replaced by the first tick after the step
 * instead, and every connection expires one pending timeout after that tick,
 * or after its own creation if that is later.
 */
static int test_pending_timeout_clock_step_back(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[EXPIRY_ORDER_CLIENTS] = { NULL };
    int client_fds[EXPIRY_ORDER_CLIENTS] = { -1, -1, -1 };
    BIO_ADDR *server_addr = NULL;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    OSSL_TIME step;
    int server_fd = -1;
    int testresult = 0;
    int i;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto err;

    /* HVR is required, so the connections stay pending */
    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;

    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, 3000)))
        goto err;

    timeout_test_fake_time = ossl_time_from_time_t(1700000000);
    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(listener,
            timeout_test_now_cb, NULL)))
        goto err;

    /* Created at T, before the step */
    if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
            &clients[0], &client_fds[0])))
        goto err;

    /*
     * The clock steps back an hour, to S. The second is created at S, by a
     * tick that also finds the first stamped ahead of the clock, and the
     * third at S + 1.
     */
    step = ossl_time_subtract(timeout_test_fake_time, ossl_seconds2time(3600));
    timeout_test_fake_time = step;
    if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
            &clients[1], &client_fds[1])))
        goto err;
    timeout_test_fake_time = ossl_time_add(step, ossl_seconds2time(1));
    if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
            &clients[2], &client_fds[2])))
        goto err;
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                            ((DTLS_LISTENER *)listener)->pending_conns),
            EXPIRY_ORDER_CLIENTS))
        goto err;

    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    /*
     * S + 3.5: the first two are due, the first one aged from the step and
     * not from a stamp that is still almost an hour away; the third is not.
     */
    timeout_test_fake_time = ossl_time_add(step, ossl_ms2time(3500));
    poll_item.revents = 0;
    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
            &poll_timeout, 0, &poll_result))
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               ((DTLS_LISTENER *)listener)->pending_conns),
            1))
        goto err;

    /* S + 4.5: so is the third */
    timeout_test_fake_time = ossl_time_add(step, ossl_ms2time(4500));
    poll_item.revents = 0;
    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
            &poll_timeout, 0, &poll_result))
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               ((DTLS_LISTENER *)listener)->pending_conns),
            0))
        goto err;

    testresult = 1;

err:
    for (i = 0; i < EXPIRY_ORDER_CLIENTS; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }

    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A connection is promoted under the peer address it has by then, which a
 * new_pending_conn_cb() may have set. Two connections given the same address
 * cannot both be registered in established_conns: the second one is refused
 * and dropped, the first one stays, and nothing asserts.
 */
static BIO_ADDR duplicate_peer_addr;

static int duplicate_peer_pending_cb(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    return SSL_set1_initial_peer_addr(new_ssl, &duplicate_peer_addr);
}

static int test_dtls_listener_duplicate_peer_addr_refused(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *first = NULL;
    SSL *clients[2] = { NULL, NULL };
    int client_fds[2] = { -1, -1 };
    BIO_ADDR *server_addr = NULL;
    DTLS_LISTENER *dl;
    DGRAM_URXE probe;
    struct in_addr ina;
    int server_fd = -1, i, testresult = 0;

    memset(&probe, 0, sizeof(probe));
    ina.s_addr = htonl(INADDR_LOOPBACK);
    if (!TEST_true(BIO_ADDR_rawmake(&duplicate_peer_addr, AF_INET, &ina,
            sizeof(ina), htons(9999)))
        || !TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey)))
        goto err;

    SSL_CTX_set_new_pending_conn_cb(sctx, duplicate_peer_pending_cb, NULL);

    /* Not validated, so a connection is promoted by its first ClientHello */
    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;
    BIO_ADDR_copy(&probe.peer, &duplicate_peer_addr);

    for (i = 0; i < 2; i++) {
        if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
                &clients[i], &client_fds[i]))
            || !TEST_size_t_eq(
                ossl_dgram_conn_lookup_num_items(dl->pending_conns), 0)
            || !TEST_size_t_eq(
                ossl_dgram_conn_lookup_num_items(dl->established_conns), 1)
            || !TEST_int_eq(sk_SSL_num(dl->incoming_connections), 1))
            goto err;
        /* The one registered is the first, whoever came after it */
        if (i == 0)
            first = ossl_dtls_listener_find_established_conn(dl, &probe);
        if (!TEST_ptr(first)
            || !TEST_ptr_eq(ossl_dtls_listener_find_established_conn(dl,
                                &probe),
                first)
            || !TEST_ptr_eq(sk_SSL_value(dl->incoming_connections, 0), first))
            goto err;
    }

    testresult = 1;
err:
    for (i = 0; i < 2; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static size_t listener_run_queue_len(DTLS_LISTENER *dl)
{
    OSSL_QNODE *it;
    size_t n = 0;

    OSSL_QUEUE_WALK (it, &dl->run_queue)
        n++;
    return n;
}

static int run_queue_test_tick(SSL *listener)
{
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;

    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    return SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0,
        &poll_result);
}

/*
 * A pending connection that waits for its peer is on the listener's run
 * queue neither after a HelloVerifyRequest (idx 0, DTLS 1.2) nor after a
 * HelloRetryRequest (idx 1, DTLS 1.3), so a tick does not look at it. A
 * datagram routed to a connection puts that one, and no other, on the run
 * queue, and the tick that drives it takes it off.
 */
#define RUN_QUEUE_CLIENTS 4

static int test_dtls_listener_run_queue(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[RUN_QUEUE_CLIENTS] = { NULL };
    int client_fds[RUN_QUEUE_CLIENTS] = { -1, -1, -1, -1 };
    BIO_ADDR *server_addr = NULL;
    DTLS_LISTENER *dl;
    int ver = idx == 0 ? DTLS1_2_VERSION : DTLS1_3_VERSION;
    int server_fd = -1, i, routed = 0, testresult = 0;

#ifdef OPENSSL_NO_DTLS1_2
    if (idx == 0)
        return TEST_skip("DTLS 1.2 is disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_3
    if (idx == 1)
        return TEST_skip("DTLS 1.3 is disabled");
#endif

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), ver, ver, &sctx, &cctx, cert, privkey))
        /* A cookie exchange is required, so the connections stay pending */
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;

    for (i = 0; i < RUN_QUEUE_CLIENTS; i++)
        if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
                &clients[i], &client_fds[i])))
            goto err;

    /* All of them wait for their peer: none is on the run queue */
    if (!TEST_true(run_queue_test_tick(listener))
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            RUN_QUEUE_CLIENTS)
        || !TEST_size_t_eq(listener_run_queue_len(dl), 0))
        goto err;

    /*
     * The first client answers the cookie request. Routing its ClientHello,
     * without driving anything yet, queues its connection alone.
     */
    for (i = 0; i < 100 && !routed; i++) {
        if (!TEST_int_le(SSL_connect(clients[0]), 0))
            goto err;
        routed = ossl_dgram_demux_pump(dl->demux) == DGRAM_DEMUX_PUMP_RES_OK;
        if (!routed)
            OSSL_sleep(10);
    }
    if (!TEST_true(routed)
        || !TEST_size_t_eq(listener_run_queue_len(dl), 1))
        goto err;

    /* The tick drives and promotes it, which takes it off the queue */
    if (!TEST_true(run_queue_test_tick(listener))
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            RUN_QUEUE_CLIENTS - 1)
        || !TEST_int_eq(sk_SSL_num(dl->incoming_connections), 1)
        || !TEST_size_t_eq(listener_run_queue_len(dl), 0))
        goto err;

    testresult = 1;
err:
    for (i = 0; i < RUN_QUEUE_CLIENTS; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Groups with a key share that leaves the ClientHello in one datagram, given an
 * MTU to match. The first one that the build has is used.
 */
#define ONE_DATAGRAM_GROUPS "?P-256:?ffdhe2048"

#ifndef OPENSSL_NO_DTLS1_3
/*
 * A HelloRetryRequest that asks for a cookie goes to an address that is not
 * validated, and is sent once: neither a tick nor a blocking wait repeats it
 * on a timer, which would multiply what a forged source address brings about.
 */
static unsigned int hrr_test_timer_cb_count;

static unsigned int hrr_test_timer_cb(SSL *s, unsigned int timer_us)
{
    hrr_test_timer_cb_count++;
    return 50000; /* 50 ms, whatever the retransmission */
}

static int hrr_test_pending_cb(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    DTLS_set_timer_cb(new_ssl, hrr_test_timer_cb);
    return 1;
}

static void hrr_test_get_conn_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    *(SSL **)arg = ssl;
}

/* Take the datagrams that wait on a client's socket, and return how many. */
static int hrr_test_drop_answers(int fd)
{
    char buf[2048];
    int n = 0;

    while (recv(fd, buf, sizeof(buf), 0) > 0)
        n++;
    return n;
}

static int test_dtls13_listener_hrr_not_on_timer(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *pending = NULL;
    BIO_ADDR *server_addr = NULL;
    DTLS_LISTENER *dl;
    SSL_CONNECTION *sc;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result = 0;
    int server_fd = -1, client_fd = -1, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto err;

    SSL_CTX_set_new_pending_conn_cb(sctx, hrr_test_pending_cb, NULL);
    hrr_test_timer_cb_count = 0;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd))
        || !TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
            &client, &client_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;

    /* The HelloRetryRequest is out, and nothing is left to do */
    ossl_dgram_conn_lookup_foreach(dl->pending_conns, hrr_test_get_conn_cb,
        &pending);
    if (!TEST_ptr(pending)
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(pending))
        || !TEST_int_eq(sc->hello_retry_request, SSL_HRR_PENDING)
        || !TEST_true(sc->listener_idle)
        || !TEST_true(ossl_time_is_zero(sc->d1->next_timeout))
        || !TEST_size_t_eq(listener_run_queue_len(dl), 0))
        goto err;

    /* The client is not stepped again, so the wait runs to its deadline */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 300000;
    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0,
            &poll_result))
        || !TEST_size_t_eq(poll_result, 0)
        || !TEST_true(run_queue_test_tick(listener))
        || !TEST_uint_eq(hrr_test_timer_cb_count, 0)
        || !TEST_int_eq(hrr_test_drop_answers(client_fd), 1))
        goto err;

    testresult = 1;
err:
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A handshake completes although its first HelloRetryRequests are lost: the
 * client repeats its ClientHello, and each repetition is answered. The
 * ClientHello is one datagram (idx 0) or, with the key share of a post-quantum
 * group, several fragments that are answered once between them (idx 1).
 */
static int test_dtls13_listener_hrr_lost(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *conn = NULL;
    BIO_ADDR *server_addr = NULL;
    struct timeval left;
    int server_fd = -1, client_fd = -1, i, lost, testresult = 0;

#ifdef OPENSSL_NO_ML_KEM
    if (idx == 1)
        return TEST_skip("ML-KEM is disabled");
#endif
#ifdef OPENSSL_NO_ECX
    if (idx == 1)
        return TEST_skip("X25519 is disabled");
#endif

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set1_groups_list(cctx,
            idx == 0 ? ONE_DATAGRAM_GROUPS : "X25519MLKEM768"))
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd))
        || !TEST_true(create_dtls_client_for_addr(cctx, server_addr, &client,
            &client_fd)))
        goto err;
    SSL_set_options(client, SSL_OP_NO_QUERY_MTU);
    if (!TEST_true(SSL_set_mtu(client, 1200)))
        goto err;
    DTLS_set_timer_cb(client, hrr_test_timer_cb);

    if (!TEST_int_le(SSL_connect(client), 0))
        goto err;
    for (lost = 0; lost < 3; lost++) {
        if (lost > 0) {
            for (i = 0; i < 100; i++) {
                if (!TEST_true(DTLSv1_get_timeout(client, &left)))
                    goto err;
                if (left.tv_sec == 0 && left.tv_usec == 0)
                    break;
                OSSL_sleep(10);
            }
            if (!TEST_int_gt(DTLSv1_handle_timeout(client), 0))
                goto err;
        }
        /* Loopback delivers at once, but leave a slow system some time */
        OSSL_sleep(20);
        if (!TEST_true(run_queue_test_tick(listener))
            || !TEST_true(run_queue_test_tick(listener)))
            goto err;
        OSSL_sleep(20);
        if (!TEST_int_eq(hrr_test_drop_answers(client_fd), 1))
            goto err;
    }

    for (i = 0; i < 500 && conn == NULL; i++) {
        if (!TEST_int_le(SSL_connect(client), 0)
            || !TEST_int_eq(SSL_get_error(client, -1), SSL_ERROR_WANT_READ))
            goto err;
        conn = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        if (conn == NULL)
            OSSL_sleep(10);
    }
    if (!TEST_ptr(conn)
        || !TEST_true(create_ssl_connection(conn, client, SSL_ERROR_NONE)))
        goto err;

    testresult = 1;
err:
    SSL_free(conn);
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#define HRR_TEST_COOKIE "listener test cookie"

static int hrr_test_gen_cookie_cb(SSL *ssl, unsigned char *cookie, size_t *len)
{
    *len = sizeof(HRR_TEST_COOKIE) - 1;
    memcpy(cookie, HRR_TEST_COOKIE, *len);
    return 1;
}

static int hrr_test_verify_cookie_cb(SSL *ssl, const unsigned char *cookie,
    size_t len)
{
    return len == sizeof(HRR_TEST_COOKIE) - 1
        && memcmp(cookie, HRR_TEST_COOKIE, len) == 0;
}

/*
 * A listener that does not validate addresses hands a connection over after
 * the first ClientHello, even if SSL_OP_COOKIE_EXCHANGE has it wait for a
 * cookie. The listener does not expire it any more, so its timer has to limit
 * the wait. It fails the handshake of a client that stays silent, without
 * sending it anything, in non-blocking mode (idx 0) and in blocking mode
 * (idx 1), and lets that of a client that answers complete (idx 2).
 */
static int test_dtls13_listener_no_validate_hrr_deadline(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *conn = NULL;
    BIO_ADDR *server_addr = NULL;
    struct timeval left;
    int server_fd = -1, client_fd = -1, i, ret = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set1_groups_list(cctx, ONE_DATAGRAM_GROUPS)))
        goto err;

    SSL_CTX_set_options(sctx, SSL_OP_COOKIE_EXCHANGE);
    SSL_CTX_set_stateless_cookie_generate_cb(sctx, hrr_test_gen_cookie_cb);
    SSL_CTX_set_stateless_cookie_verify_cb(sctx, hrr_test_verify_cookie_cb);
    SSL_CTX_set_new_pending_conn_cb(sctx, hrr_test_pending_cb, NULL);

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd))
        || !TEST_true(create_dtls_client_for_addr(cctx, server_addr, &client,
            &client_fd)))
        goto err;
    SSL_set_options(client, SSL_OP_NO_QUERY_MTU);
    if (!TEST_true(SSL_set_mtu(client, 1200))
        || !TEST_int_le(SSL_connect(client), 0))
        goto err;

    for (i = 0; i < 500 && conn == NULL; i++) {
        conn = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        if (conn == NULL)
            OSSL_sleep(10);
    }
    /* It is out of the listener's hands, and there is a limit to its wait */
    if (!TEST_ptr(conn)
        || !TEST_int_eq(SSL_CONNECTION_FROM_SSL_ONLY(conn)->hello_retry_request,
            SSL_HRR_PENDING)
        || !TEST_true(DTLSv1_get_timeout(conn, &left)))
        goto err;

    if (idx == 2) {
        if (!TEST_true(SSL_set_blocking_mode(conn, 0))
            || !TEST_true(create_ssl_connection(conn, client, SSL_ERROR_NONE)))
            goto err;
        testresult = 1;
        goto err;
    }

    /* The client is not stepped again */
    if (idx == 0) {
        if (!TEST_true(SSL_set_blocking_mode(conn, 0)))
            goto err;
        for (i = 0; ret >= 0 && i < 500; i++) {
            if (!TEST_true(DTLSv1_get_timeout(conn, &left)))
                goto err;
            OSSL_sleep(10);
            ret = DTLSv1_handle_timeout(conn);
        }
    } else {
        /* Had it no limit, it would have failed above rather than hang here */
        if (!TEST_true(SSL_set_blocking_mode(conn, 1)))
            goto err;
        ret = SSL_accept(conn);
        if (!TEST_int_eq(SSL_get_error(conn, ret), SSL_ERROR_SSL))
            goto err;
    }
    if (!TEST_int_lt(ret, 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_READ_TIMEOUT_EXPIRED)
        /* The one HelloRetryRequest, and no other */
        || !TEST_int_eq(hrr_test_drop_answers(client_fd), 1))
        goto err;
    ERR_clear_error();

    testresult = 1;
err:
    SSL_free(conn);
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

/*
 * The number of URXEs on the free list of a demux that no other thread is
 * using. ossl_dgram_demux_get_free_list_len() reports the limit at most, as
 * a thread returning a URXE counts it in before it finds the list full, so
 * the limit is lifted while it is asked: a list that outgrew it shows.
 */
static size_t demux_free_len(DGRAM_DEMUX *demux, size_t max_free)
{
    size_t n;

    ossl_dgram_demux_set_max_free_urxe(demux, 0);
    n = ossl_dgram_demux_get_free_list_len(demux);
    ossl_dgram_demux_set_max_free_urxe(demux, max_free);
    return n;
}

/*
 * A route handler may decline a datagram. The demux then takes the URXE back
 * itself, without the handler releasing it, caches it on the free list and
 * receives the next datagram into it. One the handler takes stays out until
 * it is released, and the free list keeps to its limit either way. idx 0 is
 * a demux without locking, idx 1 a thread-safe one.
 */
#define ROUTE_TEST_MAX_FREE 2
#define ROUTE_TEST_TAKEN 4

typedef struct {
    DGRAM_URXE *last;
    int calls;
    int bad;
    int take;
} ROUTE_TEST;

static int route_test_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch, void *arg)
{
    ROUTE_TEST *rt = arg;

    /* Handed over issued, on no list, with the datagram in it */
    if (e->demux_state != URXE_DEMUX_STATE_ISSUED
        || ossl_list_urxe_prev(e) != NULL
        || ossl_list_urxe_next(e) != NULL
        || e->data_len != 3
        || memcmp(ossl_dgram_urxe_data(e), "abc", 3) != 0)
        rt->bad = 1;
    rt->last = e;
    rt->calls++;
    return rt->take;
}

static int test_dgram_demux_route_decline(int idx)
{
    DGRAM_DEMUX *demux = NULL;
    DGRAM_URXE *declined, *taken[ROUTE_TEST_TAKEN] = { NULL };
    ROUTE_TEST rt = { NULL, 0, 0, 0 };
    static const unsigned char dgram[] = { 'a', 'b', 'c' };
    int i, ntaken = 0, testresult = 0;

    if (!TEST_ptr(demux = ossl_dgram_demux_new(NULL, idx, NULL, NULL)))
        goto end;
    ossl_dgram_demux_set_max_free_urxe(demux, ROUTE_TEST_MAX_FREE);
    ossl_dgram_demux_set_route_handler(demux, route_test_cb, &rt);

    /* Declined: back on the free list without a release */
    if (!TEST_true(ossl_dgram_demux_inject(demux, dgram, sizeof(dgram), NULL,
            NULL))
        || !TEST_int_eq(rt.calls, 1)
        || !TEST_ptr(declined = rt.last)
        || !TEST_size_t_eq(demux_free_len(demux, ROUTE_TEST_MAX_FREE), 1))
        goto end;

    /* The next datagram is received into the same URXE, declined again */
    if (!TEST_true(ossl_dgram_demux_inject(demux, dgram, sizeof(dgram), NULL,
            NULL))
        || !TEST_int_eq(rt.calls, 2)
        || !TEST_ptr_eq(rt.last, declined)
        || !TEST_size_t_eq(demux_free_len(demux, ROUTE_TEST_MAX_FREE), 1))
        goto end;

    /* Taken: the first is that URXE again, and nothing comes back by itself */
    rt.take = 1;
    for (i = 0; i < ROUTE_TEST_TAKEN; i++) {
        if (!TEST_true(ossl_dgram_demux_inject(demux, dgram, sizeof(dgram),
                NULL, NULL))
            || !TEST_int_eq(rt.calls, 3 + i)
            || !TEST_size_t_eq(demux_free_len(demux, ROUTE_TEST_MAX_FREE), 0))
            goto end;
        taken[ntaken++] = rt.last;
    }
    if (!TEST_ptr_eq(taken[0], declined)
        || !TEST_ptr_ne(taken[1], declined))
        goto end;

    /* Released, they are cached up to the limit and freed beyond it */
    while (ntaken > 0) {
        ossl_dgram_demux_release_urxe(demux, taken[--ntaken]);
        if (!TEST_size_t_le(demux_free_len(demux, ROUTE_TEST_MAX_FREE),
                ROUTE_TEST_MAX_FREE))
            goto end;
    }
    if (!TEST_size_t_eq(demux_free_len(demux, ROUTE_TEST_MAX_FREE),
            ROUTE_TEST_MAX_FREE))
        goto end;

    /* With no handler at all the demux keeps the URXE too */
    ossl_dgram_demux_set_route_handler(demux, NULL, NULL);
    if (!TEST_true(ossl_dgram_demux_inject(demux, dgram, sizeof(dgram), NULL,
            NULL))
        || !TEST_int_eq(rt.calls, 2 + ROUTE_TEST_TAKEN)
        || !TEST_size_t_eq(demux_free_len(demux, ROUTE_TEST_MAX_FREE),
            ROUTE_TEST_MAX_FREE))
        goto end;

    if (!TEST_false(rt.bad))
        goto end;

    testresult = 1;
end:
    while (ntaken > 0)
        ossl_dgram_demux_release_urxe(demux, taken[--ntaken]);
    ossl_dgram_demux_free(demux);
    return testresult;
}

/*
 * A thread-safe demux reads a whole batch of datagrams from the network and
 * hands them to the route handler in the order received. The ones it
 * declines are returned to the free list together, which keeps to its limit;
 * the ones it takes come back when they are released. A pump that finds
 * nothing to read says so.
 */
#define BATCH_TEST_DGRAMS (DEMUX_MAX_MSGS_PER_CALL + 8)
#define BATCH_TEST_MAX_FREE 4

typedef struct {
    DGRAM_URXE *taken[BATCH_TEST_DGRAMS];
    int ntaken;
    int calls;
    int bad;
} BATCH_TEST;

static int batch_test_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch, void *arg)
{
    BATCH_TEST *bt = arg;
    unsigned char seq;

    if (bt->calls >= BATCH_TEST_DGRAMS
        || e->demux_state != URXE_DEMUX_STATE_ISSUED
        || e->data_len != 1) {
        bt->bad = 1;
        return 0;
    }
    /* In the order sent */
    seq = *ossl_dgram_urxe_data(e);
    if (seq != bt->calls)
        bt->bad = 1;
    bt->calls++;

    /* Decline every other one */
    if ((seq & 1) != 0)
        return 0;
    bt->taken[bt->ntaken++] = e;
    return 1;
}

static int test_dgram_demux_batch_pump(void)
{
    DGRAM_DEMUX *demux = NULL;
    BIO *net = NULL, *peer = NULL;
    BATCH_TEST bt;
    unsigned char seq;
    int i, testresult = 0;

    memset(&bt, 0, sizeof(bt));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(demux = ossl_dgram_demux_new(net, 1, NULL, NULL)))
        goto end;
    ossl_dgram_demux_set_max_free_urxe(demux, BATCH_TEST_MAX_FREE);
    ossl_dgram_demux_set_route_handler(demux, batch_test_cb, &bt);

    for (i = 0; i < BATCH_TEST_DGRAMS; i++) {
        seq = (unsigned char)i;
        if (!TEST_int_eq(BIO_write(peer, &seq, 1), 1))
            goto end;
    }

    /*
     * The first pump routes one full batch. Half of it is declined, more
     * than the free list may hold: it is cut to the limit.
     */
    if (!TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(bt.calls, DEMUX_MAX_MSGS_PER_CALL)
        || !TEST_int_eq(bt.ntaken, DEMUX_MAX_MSGS_PER_CALL / 2)
        || !TEST_size_t_eq(demux_free_len(demux, BATCH_TEST_MAX_FREE),
            BATCH_TEST_MAX_FREE))
        goto end;

    /* The second routes the rest, and the third finds nothing to read */
    if (!TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(bt.calls, BATCH_TEST_DGRAMS)
        || !TEST_int_eq(bt.ntaken, BATCH_TEST_DGRAMS / 2)
        || !TEST_int_eq(ossl_dgram_demux_pump(demux),
            DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL)
        || !TEST_int_eq(bt.calls, BATCH_TEST_DGRAMS)
        || !TEST_size_t_le(demux_free_len(demux, BATCH_TEST_MAX_FREE),
            BATCH_TEST_MAX_FREE))
        goto end;

    /* Released, the taken ones fill the free list up to its limit */
    while (bt.ntaken > 0) {
        ossl_dgram_demux_release_urxe(demux, bt.taken[--bt.ntaken]);
        if (!TEST_size_t_le(demux_free_len(demux, BATCH_TEST_MAX_FREE),
                BATCH_TEST_MAX_FREE))
            goto end;
    }
    if (!TEST_size_t_eq(demux_free_len(demux, BATCH_TEST_MAX_FREE),
            BATCH_TEST_MAX_FREE)
        || !TEST_false(bt.bad))
        goto end;

    testresult = 1;
end:
    while (bt.ntaken > 0)
        ossl_dgram_demux_release_urxe(demux, bt.taken[--bt.ntaken]);
    ossl_dgram_demux_free(demux);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * A URXE is used for one datagram after another, and holds the addresses of
 * the last one until it is made ready for the next. That is done when it
 * enters the receive reserve rather than before each read, so a datagram that
 * comes with no local address must still be handed over with none, whatever
 * its URXE held before, and so must one received into a URXE that an earlier
 * read was offered and left unused. idx 0 is a demux without locking, idx 1 a
 * thread-safe one.
 */
typedef struct {
    DGRAM_URXE *taken;
    int calls;
} ADDR_TEST;

static int addr_test_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch, void *arg)
{
    ADDR_TEST *at = arg;

    at->taken = e;
    at->calls++;
    return 1;
}

static int test_dgram_demux_urxe_addr_reuse(int idx)
{
    DGRAM_DEMUX *demux = NULL;
    DGRAM_URXE *first;
    BIO *net = NULL, *peer = NULL;
    BIO_ADDR *addr = NULL;
    ADDR_TEST at;
    unsigned char raw[4] = { 192, 0, 2, 1 };
    unsigned char dgram = 0x5a;
    int testresult = 0;

    memset(&at, 0, sizeof(at));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(demux = ossl_dgram_demux_new(net, idx, NULL, NULL))
        || !TEST_ptr(addr = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(addr, AF_INET, raw, sizeof(raw),
            htons(4433))))
        goto end;
    ossl_dgram_demux_set_route_handler(demux, addr_test_cb, &at);

    /* A datagram with both addresses leaves them in its URXE */
    if (!TEST_true(ossl_dgram_demux_inject(demux, &dgram, 1, addr, addr))
        || !TEST_int_eq(at.calls, 1)
        || !TEST_ptr(first = at.taken)
        || !TEST_int_eq(BIO_ADDR_family(&first->peer), AF_INET)
        || !TEST_int_eq(BIO_ADDR_family(&first->local), AF_INET))
        goto end;
    at.taken = NULL;
    ossl_dgram_demux_release_urxe(demux, first);

    /*
     * The pair has no addresses to give. The next datagram is received into
     * the URXE just released, the first one the reserve takes back, and has
     * none.
     */
    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1)
        || !TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(at.calls, 2)
        || !TEST_ptr_eq(at.taken, first)
        || !TEST_int_eq(BIO_ADDR_family(&at.taken->peer), AF_UNSPEC)
        || !TEST_int_eq(BIO_ADDR_family(&at.taken->local), AF_UNSPEC))
        goto end;
    ossl_dgram_demux_release_urxe(demux, at.taken);
    at.taken = NULL;

    /*
     * A read that finds nothing leaves the reserve as it was, and the
     * datagram after it has no addresses either.
     */
    if (!TEST_int_eq(ossl_dgram_demux_pump(demux),
            DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL)
        || !TEST_int_eq(BIO_write(peer, &dgram, 1), 1)
        || !TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(at.calls, 3)
        || !TEST_ptr(at.taken)
        || !TEST_int_eq(BIO_ADDR_family(&at.taken->peer), AF_UNSPEC)
        || !TEST_int_eq(BIO_ADDR_family(&at.taken->local), AF_UNSPEC))
        goto end;

    testresult = 1;
end:
    if (at.taken != NULL)
        ossl_dgram_demux_release_urxe(demux, at.taken);
    ossl_dgram_demux_free(demux);
    BIO_free(net);
    BIO_free(peer);
    BIO_ADDR_free(addr);
    return testresult;
}

/*
 * A route handler that is about to take its time gives the rest of its
 * batch back first. On a thread-safe demux the datagrams behind the one it
 * was handed are then pending, in the order received, for the next pump.
 * That may be any thread's, and is made by the handler itself for idx 1:
 * they are all routed before the handler of the first one returns. If no
 * pump is made meanwhile (idx 2), the pump that called the handler routes
 * them once it returns, and leaves none behind. A demux without locking
 * (idx 0) keeps them on the pending list anyway, and hands the handler no
 * batch to yield.
 */
#define YIELD_TEST_DGRAMS 8

typedef struct {
    DGRAM_DEMUX *demux;
    DGRAM_URXE *taken[YIELD_TEST_DGRAMS];
    int threadsafe;
    int pump;
    int ntaken;
    int calls;
    int nested;
    int bad;
} YIELD_TEST;

static int yield_test_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch, void *arg)
{
    YIELD_TEST *yt = arg;
    unsigned char seq;

    if (yt->calls >= YIELD_TEST_DGRAMS
        || e->demux_state != URXE_DEMUX_STATE_ISSUED
        || e->data_len != 1) {
        yt->bad = 1;
        return 0;
    }
    /* In the order sent, yielded or not */
    seq = *ossl_dgram_urxe_data(e);
    if (seq != yt->calls)
        yt->bad = 1;
    yt->calls++;
    yt->taken[yt->ntaken++] = e;

    if (seq != 0)
        return 1;

    if (!yt->threadsafe) {
        if (batch != NULL
            || ossl_dgram_demux_yield_batch(yt->demux, batch) != 0
            || !ossl_dgram_demux_has_pending(yt->demux))
            yt->bad = 1;
        return 1;
    }

    /* The rest of the batch is out of every other thread's reach */
    if (batch == NULL || ossl_dgram_demux_has_pending(yt->demux))
        yt->bad = 1;
    /* Yielded, it is pending, and there is nothing to yield a second time */
    if (ossl_dgram_demux_yield_batch(yt->demux, batch) != YIELD_TEST_DGRAMS - 1
        || !ossl_dgram_demux_has_pending(yt->demux)
        || ossl_dgram_demux_yield_batch(yt->demux, batch) != 0)
        yt->bad = 1;
    if (!yt->pump)
        return 1;
    /* Another pump routes all of it while this handler is still busy */
    if (ossl_dgram_demux_pump(yt->demux) != DGRAM_DEMUX_PUMP_RES_OK
        || ossl_dgram_demux_has_pending(yt->demux))
        yt->bad = 1;
    yt->nested = yt->calls - 1;
    return 1;
}

static int test_dgram_demux_yield_batch(int idx)
{
    DGRAM_DEMUX *demux = NULL;
    BIO *net = NULL, *peer = NULL;
    YIELD_TEST yt;
    unsigned char seq;
    int i, testresult = 0;

    memset(&yt, 0, sizeof(yt));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(demux = ossl_dgram_demux_new(net, idx != 0, NULL, NULL)))
        goto end;
    yt.demux = demux;
    yt.threadsafe = idx != 0;
    yt.pump = idx == 1;
    ossl_dgram_demux_set_route_handler(demux, yield_test_cb, &yt);

    for (i = 0; i < YIELD_TEST_DGRAMS; i++) {
        seq = (unsigned char)i;
        if (!TEST_int_eq(BIO_write(peer, &seq, 1), 1))
            goto end;
    }

    /*
     * One pump routes them all: the yielded ones through the pump inside it
     * if there is one, and by itself if not.
     */
    if (!TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_false(yt.bad)
        || !TEST_int_eq(yt.calls, YIELD_TEST_DGRAMS)
        || !TEST_int_eq(yt.nested, idx == 1 ? YIELD_TEST_DGRAMS - 1 : 0)
        || !TEST_false(ossl_dgram_demux_has_pending(demux))
        || !TEST_int_eq(ossl_dgram_demux_pump(demux),
            DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL)
        || !TEST_int_eq(yt.calls, YIELD_TEST_DGRAMS))
        goto end;

    testresult = 1;
end:
    while (yt.ntaken > 0)
        ossl_dgram_demux_release_urxe(demux, yt.taken[--yt.ntaken]);
    ossl_dgram_demux_free(demux);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * The listener routes a ClientHello from a new peer by calling the
 * application's new_pending_conn_cb, which may take its time. The datagrams
 * the demux received together with that ClientHello must not wait for it in
 * the routing thread's batch: by the time the callback runs they are pending
 * on the demux again, for whichever thread pumps it next.
 *
 * Two clients send their ClientHello before the listener ticks, so that one
 * network read gets both. Should the second be delivered too late for that,
 * which nothing rules out, there is nothing to yield and the round is tried
 * again with two more clients.
 */
#define LISTENER_YIELD_ROUNDS 5
#define LISTENER_YIELD_CLIENTS (2 * LISTENER_YIELD_ROUNDS)

typedef struct {
    DTLS_LISTENER *dl;
    int calls;
    int yielded;
    int noticed;
} LISTENER_YIELD_TEST;

static int listener_yield_pending_cb(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    LISTENER_YIELD_TEST *lt = arg;

    lt->calls++;
    if (ossl_dgram_demux_has_pending(lt->dl->demux)) {
        lt->yielded++;
        /* What a thread about to block on the listener goes by */
        if (ossl_dtls_listener_has_pending_input(&lt->dl->ssl))
            lt->noticed++;
    }
    return 1;
}

/*
 * Whether one BIO_recvmmsg() on a UDP socket BIO can return more than one
 * datagram. Without recvmmsg() (macOS, among others) the datagram BIO reads
 * one per call, so the demux never holds a batch for the listener to yield.
 *
 * Two datagrams are queued on a loopback socket before it is read. A short
 * read could in principle mean the second was not there yet, so a few tries
 * are made before concluding that the platform does not batch.
 */
static int udp_bio_reads_batches(void)
{
    BIO *rbio = NULL, *wbio = NULL;
    BIO_ADDR *addr = NULL;
    union BIO_sock_info_u info;
    struct in_addr ina;
    BIO_MSG msg[2];
    unsigned char buf[2][16], payload = 0x5a;
    size_t rd = 0;
    int rfd = -1, wfd = -1, try, i, ret = 0;

    ERR_set_mark();
    ina.s_addr = htonl(INADDR_LOOPBACK);
    rfd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    wfd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (rfd < 0 || wfd < 0
        || !BIO_socket_nbio(rfd, 1)
        || (addr = BIO_ADDR_new()) == NULL
        || !BIO_ADDR_rawmake(addr, AF_INET, &ina, sizeof(ina), 0)
        || !BIO_bind(rfd, addr, 0))
        goto end;
    info.addr = addr;
    if (!BIO_sock_info(rfd, BIO_SOCK_INFO_ADDRESS, &info)
        || (rbio = BIO_new_dgram(rfd, BIO_NOCLOSE)) == NULL
        || (wbio = BIO_new_dgram(wfd, BIO_NOCLOSE)) == NULL
        || !BIO_dgram_set_peer(wbio, addr))
        goto end;

    for (try = 0; try < 5 && ret == 0; try++) {
        if (BIO_write(wbio, &payload, 1) != 1
            || BIO_write(wbio, &payload, 1) != 1)
            goto end;
        OSSL_sleep(10);

        /* Drain both, in however many reads it takes */
        for (i = 0; i < 2; i += (int)rd) {
            memset(msg, 0, sizeof(msg));
            msg[0].data = buf[0];
            msg[0].data_len = sizeof(buf[0]);
            msg[1].data = buf[1];
            msg[1].data_len = sizeof(buf[1]);
            if (!BIO_recvmmsg(rbio, msg, sizeof(BIO_MSG), 2 - i, 0, &rd)
                || rd == 0)
                goto end;
            if (rd == 2)
                ret = 1;
        }
    }

end:
    ERR_pop_to_mark();
    BIO_free(rbio);
    BIO_free(wbio);
    BIO_ADDR_free(addr);
    if (rfd >= 0)
        BIO_closesocket(rfd);
    if (wfd >= 0)
        BIO_closesocket(wfd);
    return ret;
}

static int test_dtls_listener_yields_batch_to_pending_cb(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[LISTENER_YIELD_CLIENTS] = { NULL };
    int client_fds[LISTENER_YIELD_CLIENTS];
    BIO_ADDR *server_addr = NULL;
    LISTENER_YIELD_TEST lt = { NULL, 0, 0, 0 };
    int server_fd = -1, i, n = 0, tick, testresult = 0;

    if (!udp_bio_reads_batches())
        return TEST_skip("datagram BIO reads one datagram per call here");

    for (i = 0; i < LISTENER_YIELD_CLIENTS; i++)
        client_fds[i] = -1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey)))
        goto err;

    SSL_CTX_set_new_pending_conn_cb(sctx, listener_yield_pending_cb, &lt);

    /* A cookie exchange is required, so the connections stay pending */
    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;
    lt.dl = (DTLS_LISTENER *)listener;

    while (lt.yielded == 0 && n < LISTENER_YIELD_CLIENTS) {
        for (i = 0; i < 2; i++, n++) {
            if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                    &clients[n], &client_fds[n])))
                goto err;
            SSL_set_connect_state(clients[n]);
            if (!TEST_int_le(SSL_connect(clients[n]), 0))
                goto err;
        }

        /* Tick until both are pending: each got its callback once */
        for (tick = 0; tick < 100 && lt.calls < n; tick++) {
            if (!TEST_true(run_queue_test_tick(listener)))
                goto err;
            if (lt.calls < n)
                OSSL_sleep(10);
        }
        if (!TEST_int_eq(lt.calls, n)
            || !TEST_size_t_eq(
                ossl_dgram_conn_lookup_num_items(lt.dl->pending_conns),
                (size_t)n))
            goto err;
    }

    /*
     * The second ClientHello of a round was pending during the first's call,
     * where a thread about to block on the listener would have been told to
     * tick instead: the routing thread is busy and has woken nobody for it.
     */
    if (!TEST_int_gt(lt.yielded, 0)
        || !TEST_int_eq(lt.noticed, lt.yielded)
        || !TEST_false(ossl_dgram_demux_has_pending(lt.dl->demux)))
        goto err;

    testresult = 1;
err:
    for (i = 0; i < LISTENER_YIELD_CLIENTS; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * A demux shows the datagrams of a batch to the batch handler before it hands
 * them to the route handler: what that one takes or declines is gone from the
 * batch, and the rest is routed one by one, in the order received. A single
 * datagram goes to the route handler alone, and setting a route handler unsets
 * the batch handler. The payload says what to do with a datagram.
 */
typedef struct {
    DGRAM_DEMUX *demux;
    int batches;
    char taken[16], routed[16];
    size_t ntaken, nrouted;
} BATCH_CB_TEST;

static void batch_cb_test_batch_cb(DGRAM_DEMUX_BATCH *batch, void *arg)
{
    BATCH_CB_TEST *bt = arg;
    DGRAM_URXE *e, *next;

    bt->batches++;
    for (e = ossl_dgram_demux_batch_first(batch); e != NULL; e = next) {
        char c = (char)*ossl_dgram_urxe_data(e);

        next = ossl_list_urxe_next(e);
        if (c >= 'A' && c <= 'Z') {
            ossl_dgram_demux_batch_take(batch, e);
            if (bt->ntaken < sizeof(bt->taken) - 1)
                bt->taken[bt->ntaken++] = c;
            ossl_dgram_demux_release_urxe(bt->demux, e);
        } else if (c == '-') {
            ossl_dgram_demux_batch_decline(batch, e);
        }
    }
}

static int batch_cb_test_route_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch,
    void *arg)
{
    BATCH_CB_TEST *bt = arg;

    if (bt->nrouted < sizeof(bt->routed) - 1)
        bt->routed[bt->nrouted++] = (char)*ossl_dgram_urxe_data(e);
    return 0;
}

static int test_dgram_demux_batch_handler(void)
{
    static const char sent[] = "aB-cD--e";
    DGRAM_DEMUX *demux = NULL;
    BIO *net = NULL, *peer = NULL;
    BATCH_CB_TEST bt;
    size_t i;
    int testresult = 0;

    memset(&bt, 0, sizeof(bt));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(demux = ossl_dgram_demux_new(net, 1, NULL, NULL)))
        goto end;
    bt.demux = demux;
    ossl_dgram_demux_set_max_free_urxe(demux, 64);
    ossl_dgram_demux_set_route_handler(demux, batch_cb_test_route_cb, &bt);
    ossl_dgram_demux_set_batch_handler(demux, batch_cb_test_batch_cb);

    for (i = 0; i < sizeof(sent) - 1; i++)
        if (!TEST_int_eq(BIO_write(peer, &sent[i], 1), 1))
            goto end;
    if (!TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(bt.batches, 1)
        || !TEST_str_eq(bt.taken, "BD")
        || !TEST_str_eq(bt.routed, "ace")
        /* Taken, declined or neither, each is back on the free list */
        || !TEST_size_t_eq(demux_free_len(demux, 64), sizeof(sent) - 1))
        goto end;

    /* On its own, a datagram is the route handler's */
    if (!TEST_int_eq(BIO_write(peer, "F", 1), 1)
        || !TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(bt.batches, 1)
        || !TEST_str_eq(bt.routed, "aceF"))
        goto end;

    /* And so is everything once a route handler has been set again */
    ossl_dgram_demux_set_route_handler(demux, batch_cb_test_route_cb, &bt);
    if (!TEST_int_eq(BIO_write(peer, "G", 1), 1)
        || !TEST_int_eq(BIO_write(peer, "-", 1), 1)
        || !TEST_int_eq(ossl_dgram_demux_pump(demux), DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(bt.batches, 1)
        || !TEST_str_eq(bt.routed, "aceFG-"))
        goto end;

    testresult = 1;
end:
    ossl_dgram_demux_free(demux);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * Many peers for a listener, without a client for each: one ClientHello is
 * captured and sent to the listener from as many addresses as a test needs,
 * over a datagram BIO pair. The listener's answers are left there, with room
 * for all of them.
 */
#define MANY_PEERS_BUF (4 * 1024 * 1024)
#define MANY_PEERS_PORT 20000
/* Any version will do for most tests; this one's ClientHello is short */
#ifndef OPENSSL_NO_DTLS1_2
#define MANY_PEERS_VERSION DTLS1_2_VERSION
#else
#define MANY_PEERS_VERSION DTLS1_3_VERSION
#endif

typedef struct {
    SSL_CTX *sctx, *cctx;
    SSL *listener;
    DTLS_LISTENER *dl;
    BIO *peer;
    unsigned char ch[4096];
    int ch_len;
} MANY_PEERS_TEST;

static int many_peers_setup(MANY_PEERS_TEST *mt, int ver, uint64_t flags)
{
    int caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR
        | BIO_DGRAM_CAP_PROVIDES_SRC_ADDR | BIO_DGRAM_CAP_PROVIDES_DST_ADDR;
    BIO *net = NULL, *rbio = NULL, *wbio = NULL;
    SSL *client = NULL;
    int ret = 0;

#ifndef OPENSSL_THREADS
    /* The only kind of listener that a build without threads has */
    flags |= SSL_LISTENER_FLAG_SINGLE_THREAD;
#endif

    memset(mt, 0, sizeof(*mt));
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), ver, ver, &mt->sctx, &mt->cctx, cert,
            privkey))
        || !TEST_true(SSL_CTX_set1_groups_list(mt->cctx, ONE_DATAGRAM_GROUPS))
        || !TEST_ptr(client = SSL_new(mt->cctx))
        || !TEST_ptr(rbio = BIO_new(BIO_s_dgram_mem()))
        || !TEST_ptr(wbio = BIO_new(BIO_s_dgram_mem()))
        || !TEST_true(BIO_up_ref(wbio)))
        goto err;
    SSL_set_bio(client, rbio, wbio);
    rbio = NULL;
    /* The ClientHello has to fit in one datagram, whatever the build adds */
    SSL_set_options(client, SSL_OP_NO_QUERY_MTU);
    if (!TEST_true(SSL_set_mtu(client, 1200))
        || !TEST_int_le(SSL_connect(client), 0)
        || !TEST_int_gt(mt->ch_len = BIO_read(wbio, mt->ch, sizeof(mt->ch)), 0)
        || !TEST_size_t_eq(BIO_ctrl_pending(wbio), 0))
        goto err;

    if (!TEST_true(BIO_new_bio_dgram_pair(&net, MANY_PEERS_BUF, &mt->peer,
            MANY_PEERS_BUF))
        || !TEST_true(BIO_dgram_set_caps(net, caps))
        || !TEST_true(BIO_dgram_set_caps(mt->peer, caps))
        || !TEST_int_eq(BIO_dgram_set_local_addr_enable(mt->peer, 1), 1)
        || !TEST_ptr(mt->listener = SSL_new_listener(mt->sctx, flags)))
        goto err;
    SSL_set_bio(mt->listener, net, net);
    net = NULL;
    if (!TEST_true(SSL_listen(mt->listener)))
        goto err;
    mt->dl = (DTLS_LISTENER *)mt->listener;
    ret = 1;
err:
    SSL_free(client);
    BIO_free(rbio);
    BIO_free(wbio);
    BIO_free(net);
    return ret;
}

static void many_peers_cleanup(MANY_PEERS_TEST *mt)
{
    SSL_free(mt->listener);
    BIO_free(mt->peer);
    SSL_CTX_free(mt->sctx);
    SSL_CTX_free(mt->cctx);
}

/* Send the listener a datagram from peer number |n|. */
static int many_peers_send(MANY_PEERS_TEST *mt, int n, const void *data,
    size_t len)
{
    struct in_addr ina;
    BIO_ADDR *addr = BIO_ADDR_new();
    BIO_MSG msg;
    size_t sent = 0;
    int ret;

    ina.s_addr = htonl(INADDR_LOOPBACK);
    memset(&msg, 0, sizeof(msg));
    msg.data = (void *)data;
    msg.data_len = len;
    msg.local = addr;
    ret = TEST_ptr(addr)
        && TEST_true(BIO_ADDR_rawmake(addr, AF_INET, &ina, sizeof(ina),
            htons((unsigned short)(MANY_PEERS_PORT + n))))
        && TEST_true(BIO_sendmmsg(mt->peer, &msg, sizeof(msg), 1, 0, &sent))
        && TEST_size_t_eq(sent, 1);
    BIO_ADDR_free(addr);
    return ret;
}

/* The ClientHellos of |num| peers, routed and not driven yet */
static int many_peers_route_hellos(MANY_PEERS_TEST *mt, int num)
{
    int i;

    for (i = 0; i < num; i++)
        if (!many_peers_send(mt, i, mt->ch, mt->ch_len))
            return 0;
    for (i = 0; i < num; i += DEMUX_MAX_MSGS_PER_CALL)
        if (!TEST_int_eq(ossl_dgram_demux_pump(mt->dl->demux),
                DGRAM_DEMUX_PUMP_RES_OK))
            return 0;
    return TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                              mt->dl->pending_conns),
               (size_t)num)
        && TEST_size_t_eq(listener_run_queue_len(mt->dl), (size_t)num);
}

static void many_peers_count_idle_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);

    if (sc != NULL && sc->listener_idle && !sc->listener_being_driven)
        ++*(size_t *)arg;
}

static size_t many_peers_num_idle(MANY_PEERS_TEST *mt)
{
    size_t n = 0;

    ossl_dgram_conn_lookup_foreach(mt->dl->pending_conns,
        many_peers_count_idle_cb, &n);
    return n;
}

/*
 * A tick lets go of the listener's mutex after a bounded number of
 * connections, and still does all there is to do: it drives every connection
 * that is queued and expires every one that has timed out, however many there
 * are, with DTLS 1.2 (idx 0) and with DTLS 1.3 (idx 1).
 */
#define MANY_PEERS 100

static int test_dtls_listener_tick_many(int idx)
{
    MANY_PEERS_TEST mt;
    int ver = idx == 0 ? DTLS1_2_VERSION : DTLS1_3_VERSION;
    int testresult = 0;

#ifdef OPENSSL_NO_DTLS1_2
    if (idx == 0)
        return TEST_skip("DTLS 1.2 is disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_3
    if (idx == 1)
        return TEST_skip("DTLS 1.3 is disabled");
#endif

    timeout_test_fake_time = ossl_time_from_time_t(1700000000);
    /* A cookie exchange is required, so the connections stay pending */
    if (!TEST_true(many_peers_setup(&mt, ver, 0))
        || !TEST_true(SSL_set_generic_value_uint(mt.listener,
            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, 1000))
        || !TEST_true(ossl_dtls_listener_set_override_now_cb(mt.listener,
            timeout_test_now_cb, NULL))
        || !TEST_true(many_peers_route_hellos(&mt, MANY_PEERS)))
        goto err;

    /* One tick answers all of them */
    if (!TEST_int_eq(ossl_dtls_tick(mt.dl), 0)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               mt.dl->pending_conns),
            MANY_PEERS)
        || !TEST_size_t_eq(many_peers_num_idle(&mt), MANY_PEERS)
        || !TEST_size_t_eq(listener_run_queue_len(mt.dl), 0)
        || !TEST_size_t_eq(mt.dl->num_want_write, 0))
        goto err;

    /* And one tick expires all of them */
    timeout_test_fake_time = ossl_time_add(timeout_test_fake_time,
        ossl_seconds2time(5));
    if (!TEST_int_eq(ossl_dtls_tick(mt.dl), 0)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               mt.dl->pending_conns),
            0)
        || !TEST_true(ossl_queue_empty(&mt.dl->run_queue))
        || !TEST_ptr_null(mt.dl->run_last))
        goto err;

    testresult = 1;
err:
    many_peers_cleanup(&mt);
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_3
/*
 * Send the listener a fragment of the captured ClientHello, |len| bytes of its
 * body from |off|, in a record numbered |seq| of its own. The fragment says
 * that the whole body has |msg_len| bytes.
 */
static int hrr_test_send_fragment(MANY_PEERS_TEST *mt, unsigned int seq,
    size_t msg_len, size_t off, size_t len)
{
    unsigned char rec[sizeof(mt->ch)];
    const size_t hdr = DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH;
    size_t rec_len = DTLS1_HM_HEADER_LENGTH + len;

    if (!TEST_size_t_le(hdr + off + len, (size_t)mt->ch_len))
        return 0;
    memcpy(rec, mt->ch, hdr);
    memcpy(rec + hdr, mt->ch + hdr + off, len);
    rec[9] = (unsigned char)(seq >> 8);
    rec[10] = (unsigned char)seq;
    rec[11] = (unsigned char)(rec_len >> 8);
    rec[12] = (unsigned char)rec_len;
    rec[14] = (unsigned char)(msg_len >> 16);
    rec[15] = (unsigned char)(msg_len >> 8);
    rec[16] = (unsigned char)msg_len;
    rec[19] = (unsigned char)(off >> 16);
    rec[20] = (unsigned char)(off >> 8);
    rec[21] = (unsigned char)off;
    rec[22] = (unsigned char)(len >> 16);
    rec[23] = (unsigned char)(len >> 8);
    rec[24] = (unsigned char)len;
    return many_peers_send(mt, 0, rec, hdr + len);
}

/*
 * Tick, and return how many datagrams the listener has sent, or -1. Their
 * bytes are added to |*len|.
 */
static int hrr_test_tick_answers(MANY_PEERS_TEST *mt, size_t *len)
{
    unsigned char buf[2048];
    int n = 0, ret;

    if (!TEST_int_eq(ossl_dtls_tick(mt->dl), 0))
        return -1;
    while ((ret = BIO_read(mt->peer, buf, sizeof(buf))) > 0) {
        *len += (size_t)ret;
        n++;
    }
    return n;
}

/*
 * What a repeated ClientHello brings about is bounded. A HelloRetryRequest is
 * sent again once the repetitions have taken as many bytes as the whole
 * ClientHello and as the HelloRetryRequest, so not for a fragment of it, and
 * not for a ClientHello of another length. It is sent again
 * DTLS13_MAX_HRR_RESENDS times and no more, and no memory grows with the
 * number of repetitions.
 */
static int test_dtls13_listener_hrr_repeated(void)
{
    const size_t hdr = DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH;
    const size_t frag = 16;
    MANY_PEERS_TEST mt;
    SSL *pending = NULL;
    SSL_CONNECTION *sc;
    pitem *item;
    size_t body, got, need, hrr_len = 0, len = 0;
    unsigned int seq = 1;
    int i, testresult = 0;

    if (!TEST_true(many_peers_setup(&mt, DTLS1_3_VERSION, 0))
        || !TEST_int_gt(mt.ch_len, (int)hdr))
        goto err;
    body = (size_t)mt.ch_len - hdr;

    if (!TEST_true(many_peers_send(&mt, 0, mt.ch, mt.ch_len))
        || !TEST_int_eq(hrr_test_tick_answers(&mt, &hrr_len), 1)
        || !TEST_int_eq(hrr_test_tick_answers(&mt, &hrr_len), 0)
        /* Whole, this ClientHello is worth an answer each time */
        || !TEST_size_t_le(hrr_len, (size_t)mt.ch_len))
        goto err;

    /* All the answers that there are but one */
    for (i = 1; i < DTLS13_MAX_HRR_RESENDS; i++)
        if (!TEST_true(hrr_test_send_fragment(&mt, seq++, body, 0, body))
            || !TEST_int_eq(hrr_test_tick_answers(&mt, &len), 1))
            goto err;

    /* Not the ClientHello that was answered, however much of it comes in */
    for (got = 0; got < 2 * (size_t)mt.ch_len; got += hdr + frag)
        if (!TEST_true(hrr_test_send_fragment(&mt, seq++, frag, 0, frag))
            || !TEST_int_eq(hrr_test_tick_answers(&mt, &len), 0))
            goto err;

    /*
     * The same fragment over and over, a record each time, until they have
     * taken as many bytes as the ClientHello in one fragment, and as the
     * answer.
     */
    need = DTLS1_HM_HEADER_LENGTH + body;
    if (need < hrr_len)
        need = hrr_len;
    for (got = hdr + frag; got < need; got += hdr + frag)
        if (!TEST_true(hrr_test_send_fragment(&mt, seq++, body, 0, frag))
            || !TEST_int_eq(hrr_test_tick_answers(&mt, &len), 0))
            goto err;
    if (!TEST_true(hrr_test_send_fragment(&mt, seq++, body, 0, frag))
        || !TEST_int_eq(hrr_test_tick_answers(&mt, &len), 1))
        goto err;

    /* That was the last one, whatever comes in */
    for (i = 0; i < 3; i++)
        if (!TEST_true(hrr_test_send_fragment(&mt, seq++, body, 0, body))
            || !TEST_int_eq(hrr_test_tick_answers(&mt, &len), 0))
            goto err;

    ossl_dgram_conn_lookup_foreach(mt.dl->pending_conns, hrr_test_get_conn_cb,
        &pending);
    if (!TEST_ptr(pending)
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(pending))
        || !TEST_uint_eq(sc->d1->hrr_resend_count, DTLS13_MAX_HRR_RESENDS)
        || !TEST_size_t_eq(len, DTLS13_MAX_HRR_RESENDS * hrr_len)
        || !TEST_ptr(item = pqueue_peek(&sc->d1->sent_messages))
        || !TEST_size_t_eq(ossl_list_record_number_num(
                               &((dtls_sent_msg *)item->data)->rec_nums),
            1)
        || !TEST_true(sc->listener_idle)
        || !TEST_size_t_eq(listener_run_queue_len(mt.dl), 0))
        goto err;

    testresult = 1;
err:
    many_peers_cleanup(&mt);
    return testresult;
}

/*
 * A ClientHello that a DTLS 1.3 server answers with a HelloRetryRequest, and
 * about as small as one can be: one cipher suite, no key share.
 */
static const unsigned char hrr_test_small_hello[] = {
    /* Record: handshake, epoch 0, sequence number 0, 89 bytes */
    0x16, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x59,
    /* ClientHello, 77 bytes, message 0, in one fragment */
    0x01, 0x00, 0x00, 0x4d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4d,
    /* legacy_version */
    0xfe, 0xfd,
    /* random */
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
    /* No session id, no cookie, TLS_AES_128_GCM_SHA256, no compression */
    0x00, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00,
    /* Extensions, 33 bytes */
    0x00, 0x21,
    /* supported_versions: DTLS 1.3 */
    0x00, 0x2b, 0x00, 0x03, 0x02, 0xfe, 0xfc,
    /* supported_groups: x25519, secp256r1, ffdhe2048 */
    0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x01, 0x00,
    /* signature_algorithms: rsa_pss_rsae_sha256 */
    0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x04,
    /* key_share: none */
    0x00, 0x33, 0x00, 0x02, 0x00, 0x00
};

/* The longest cookie that an application can have in a HelloRetryRequest */
#define HRR_TEST_LONG_COOKIE_LEN 255
/* The smallest MTU that will do whatever the transport takes off it */
#define HRR_TEST_SMALL_MTU 256

static int hrr_test_gen_long_cookie_cb(SSL *ssl, unsigned char *cookie,
    size_t *len)
{
    memset(cookie, 0x5a, HRR_TEST_LONG_COOKIE_LEN);
    *len = HRR_TEST_LONG_COOKIE_LEN;
    return 1;
}

static int hrr_test_verify_long_cookie_cb(SSL *ssl, const unsigned char *cookie,
    size_t len)
{
    return len == HRR_TEST_LONG_COOKIE_LEN;
}

static int hrr_test_small_mtu_cb(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    SSL_set_options(new_ssl, SSL_OP_NO_QUERY_MTU);
    return SSL_set_mtu(new_ssl, HRR_TEST_SMALL_MTU) > 0;
}

/*
 * Repeat the captured ClientHello until the repetitions have taken exactly
 * |total| bytes: whole while there is room for it, and then a fragment of it.
 * Each is a record of its own, and is followed by a tick. The last one has to
 * bring about |want| datagrams and the others none. The bytes of the datagrams
 * are added to |*out|.
 */
static int hrr_test_repeat_bytes(MANY_PEERS_TEST *mt, unsigned int *seq,
    size_t total, int want, size_t *out)
{
    const size_t hdr = DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH;
    const size_t body = (size_t)mt->ch_len - hdr;
    size_t left, rec;

    for (left = total; left > 0; left -= rec) {
        rec = left < (size_t)mt->ch_len ? left : (size_t)mt->ch_len;
        /* What is left must make a record with a fragment in it as well */
        if (left - rec > 0 && left - rec <= hdr)
            rec -= hdr + 1 - (left - rec);
        if (!TEST_size_t_gt(rec, hdr)
            || !TEST_true(hrr_test_send_fragment(mt, (*seq)++, body, 0,
                rec - hdr))
            || !TEST_int_eq(hrr_test_tick_answers(mt, out),
                left == rec ? want : 0))
            return 0;
    }
    return 1;
}

/*
 * Send the listener one record numbered |seq| with two fragments of the
 * captured ClientHello, each the first |len| bytes of its body. Returns how
 * many bytes that takes, or 0.
 */
static size_t hrr_test_send_two_fragments(MANY_PEERS_TEST *mt, unsigned int seq,
    size_t len)
{
    unsigned char rec[sizeof(mt->ch)];
    const size_t hdr = DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH;
    const size_t frag = DTLS1_HM_HEADER_LENGTH + len;
    unsigned char *p = rec + DTLS1_RT_HEADER_LENGTH;

    if (!TEST_size_t_le(hdr + len, (size_t)mt->ch_len)
        || !TEST_size_t_le(DTLS1_RT_HEADER_LENGTH + 2 * frag, sizeof(rec)))
        return 0;
    memcpy(rec, mt->ch, hdr + len);
    rec[9] = (unsigned char)(seq >> 8);
    rec[10] = (unsigned char)seq;
    rec[11] = (unsigned char)((2 * frag) >> 8);
    rec[12] = (unsigned char)(2 * frag);
    /* The length of the fragment: its offset is 0 in what was captured */
    p[9] = (unsigned char)(len >> 16);
    p[10] = (unsigned char)(len >> 8);
    p[11] = (unsigned char)len;
    memcpy(p + frag, p, frag);
    if (!many_peers_send(mt, 0, rec, DTLS1_RT_HEADER_LENGTH + 2 * frag))
        return 0;
    return DTLS1_RT_HEADER_LENGTH + 2 * frag;
}

/*
 * The address that a ClientHello comes from is not validated, so repeating
 * the ClientHello must not have more bytes sent there than it takes. Where the
 * HelloRetryRequest is the larger of the two, it is sent again only each time
 * the repetitions have taken as many bytes as it does: for a ClientHello
 * without a key share and the listener's own cookie (idx 0), and for a
 * ClientHello with one and a long cookie of the application's, which takes
 * the HelloRetryRequest several records (idx 1).
 */
static int test_dtls13_listener_hrr_larger_than_hello(int idx)
{
    const size_t hdr = DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH;
    MANY_PEERS_TEST mt;
    size_t hrr_len = 0, out = 0, len;
    unsigned int seq = 1;
    int hrr_dgrams, testresult = 0;

    if (!TEST_true(many_peers_setup(&mt, DTLS1_3_VERSION, 0)))
        goto err;
    if (idx == 0) {
        memcpy(mt.ch, hrr_test_small_hello, sizeof(hrr_test_small_hello));
        mt.ch_len = (int)sizeof(hrr_test_small_hello);
    } else {
        SSL_CTX_set_stateless_cookie_generate_cb(mt.sctx,
            hrr_test_gen_long_cookie_cb);
        SSL_CTX_set_stateless_cookie_verify_cb(mt.sctx,
            hrr_test_verify_long_cookie_cb);
        SSL_CTX_set_new_pending_conn_cb(mt.sctx, hrr_test_small_mtu_cb, NULL);
    }

    if (!TEST_true(many_peers_send(&mt, 0, mt.ch, mt.ch_len))
        || !TEST_int_gt(hrr_dgrams = hrr_test_tick_answers(&mt, &hrr_len), 0)
        || !TEST_int_eq(hrr_dgrams > 1, idx == 1)
        || !TEST_size_t_gt(hrr_len, (size_t)mt.ch_len))
        goto err;

    /* A byte less than the answer takes brings none about; one more does */
    if (!TEST_true(hrr_test_repeat_bytes(&mt, &seq, hrr_len - 1, 0, &out))
        || !TEST_true(hrr_test_repeat_bytes(&mt, &seq, hdr + 1, hrr_dgrams,
            &out))
        || !TEST_size_t_eq(out, hrr_len))
        goto err;

    /* As many bytes as it takes bring it about, and not before the last */
    if (!TEST_true(hrr_test_repeat_bytes(&mt, &seq, hrr_len, hrr_dgrams, &out))
        || !TEST_size_t_eq(out, 2 * hrr_len))
        goto err;

    /* Fragments that share a record share its header, which counts once */
    if (!TEST_size_t_gt(len = hrr_test_send_two_fragments(&mt, seq++, 16), 0)
        || !TEST_int_eq(hrr_test_tick_answers(&mt, &out), 0)
        || !TEST_true(hrr_test_repeat_bytes(&mt, &seq, hrr_len - 1 - len, 0,
            &out))
        || !TEST_true(hrr_test_repeat_bytes(&mt, &seq, hdr + 1, hrr_dgrams,
            &out))
        || !TEST_size_t_eq(out, 3 * hrr_len))
        goto err;

    testresult = 1;
err:
    many_peers_cleanup(&mt);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

/*
 * A clock that goes forward each time it is read, and notes how often it was
 * read while the newest connection was not in the pending table yet.
 */
typedef struct {
    DTLS_LISTENER *dl;
    size_t reads, early;
} STAMP_ORDER_CLOCK;

static OSSL_TIME stamp_order_now_cb(void *arg)
{
    STAMP_ORDER_CLOCK *clk = arg;

    clk->reads++;
    if (ossl_dgram_conn_lookup_num_items(clk->dl->pending_conns)
        != clk->reads)
        clk->early++;
    return ossl_seconds2time(clk->reads);
}

typedef struct {
    OSSL_TIME last;
    size_t num, misplaced;
} STAMP_ORDER_WALK;

static void stamp_order_walk_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    STAMP_ORDER_WALK *walk = arg;
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);

    walk->num++;
    if (sc == NULL
        || ossl_time_compare(sc->d1->created_at, walk->last) <= 0) {
        walk->misplaced++;
        return;
    }
    walk->last = sc->d1->created_at;
}

/*
 * Pending connections are stamped in the order they are registered in, which
 * is what lets their expiry stop at the first one that is not due. A stamp
 * taken before the connection is registered would be taken without the
 * listener's mutex, and two threads could then register their connections the
 * other way round. So the clock is read once for each connection, and only
 * when it is in the pending table.
 */
static int test_dtls_listener_stamp_order(void)
{
    MANY_PEERS_TEST mt;
    STAMP_ORDER_CLOCK clk;
    STAMP_ORDER_WALK walk;
    int testresult = 0;

    memset(&clk, 0, sizeof(clk));
    memset(&walk, 0, sizeof(walk));

    if (!TEST_true(many_peers_setup(&mt, MANY_PEERS_VERSION, 0)))
        goto err;
    clk.dl = mt.dl;
    if (!TEST_true(ossl_dtls_listener_set_override_now_cb(mt.listener,
            stamp_order_now_cb, &clk))
        /* Routed only: a tick would read the clock as well */
        || !TEST_true(many_peers_route_hellos(&mt, MANY_PEERS))
        || !TEST_size_t_eq(clk.reads, MANY_PEERS)
        || !TEST_size_t_eq(clk.early, 0))
        goto err;

    ossl_dgram_conn_lookup_foreach(mt.dl->pending_conns, stamp_order_walk_cb,
        &walk);
    if (!TEST_size_t_eq(walk.num, MANY_PEERS)
        || !TEST_size_t_eq(walk.misplaced, 0))
        goto err;

    testresult = 1;
err:
    many_peers_cleanup(&mt);
    return testresult;
}

/* Connections that one tick finds acceptable are accepted first come first. */
static int test_dtls_listener_accept_order(void)
{
    MANY_PEERS_TEST mt;
    SSL_CONNECTION *sc;
    int i, testresult = 0;

    /* Without a cookie exchange, a ClientHello is enough */
    if (!TEST_true(many_peers_setup(&mt, MANY_PEERS_VERSION,
            SSL_LISTENER_FLAG_NO_VALIDATE))
        || !TEST_true(many_peers_route_hellos(&mt, MANY_PEERS))
        || !TEST_int_eq(ossl_dtls_tick(mt.dl), 1)
        || !TEST_int_eq(sk_SSL_num(mt.dl->incoming_connections), MANY_PEERS)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               mt.dl->pending_conns),
            0))
        goto err;

    for (i = 0; i < MANY_PEERS; i++) {
        sc = SSL_CONNECTION_FROM_SSL_ONLY(
            sk_SSL_value(mt.dl->incoming_connections, i));
        if (!TEST_ptr(sc)
            || !TEST_int_eq(ntohs(BIO_ADDR_rawport(&sc->d1->peer_addr)),
                MANY_PEERS_PORT + i))
            goto err;
    }

    testresult = 1;
err:
    many_peers_cleanup(&mt);
    return testresult;
}

/*
 * Connections on the run queue that a tick has to pass over, as another
 * thread is still inside the call that cut them off from the listener, do not
 * keep it from the ones behind them, nor from coming to an end, even if there
 * are more of them than it handles at a time.
 */
static void orphans_test_mark_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);

    if (sc != NULL
        && ntohs(BIO_ADDR_rawport(peer)) < MANY_PEERS_PORT + MANY_PEERS - 5)
        sc->listener_orphan_of = arg;
}

static int test_dtls_listener_passes_over_orphans(void)
{
    MANY_PEERS_TEST mt;
    int testresult = 0;

    if (!TEST_true(many_peers_setup(&mt, MANY_PEERS_VERSION, 0))
        || !TEST_true(many_peers_route_hellos(&mt, MANY_PEERS)))
        goto err;

    /* All but the last five, as ossl_dtls_listener_unregister_conn() does */
    ossl_dgram_conn_lookup_foreach(mt.dl->pending_conns, orphans_test_mark_cb,
        mt.listener);
    if (!TEST_int_eq(ossl_dtls_tick(mt.dl), 0)
        || !TEST_size_t_eq(many_peers_num_idle(&mt), 5)
        || !TEST_size_t_eq(listener_run_queue_len(mt.dl), MANY_PEERS - 5))
        goto err;

    /* Handed back, they are next */
    ossl_dgram_conn_lookup_foreach(mt.dl->pending_conns, orphans_test_mark_cb,
        NULL);
    if (!TEST_int_eq(ossl_dtls_tick(mt.dl), 0)
        || !TEST_size_t_eq(many_peers_num_idle(&mt), MANY_PEERS)
        || !TEST_size_t_eq(listener_run_queue_len(mt.dl), 0))
        goto err;

    testresult = 1;
err:
    many_peers_cleanup(&mt);
    return testresult;
}

/*
 * One batch with datagrams for an established connection, a pending one, a new
 * peer the listener has room for and one it has not: each goes where it would
 * go on its own, and those of a peer stay in order.
 */
static int route_batch_queue_is(SSL *ssl, const char *expect)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);
    char got[16];
    size_t n = 0;
    DGRAM_URXE *e;

    if (!TEST_ptr(sc) || !TEST_ptr(sc->listener_rx))
        return 0;
    for (e = ossl_list_urxe_head(&sc->listener_rx->urxe_pending);
        e != NULL && n < sizeof(got) - 1; e = ossl_list_urxe_next(e))
        got[n++] = e->data_len == 1 ? (char)*ossl_dgram_urxe_data(e) : 'H';
    got[n] = '\0';
    return TEST_str_eq(got, expect);
}

typedef struct {
    int peer;
    SSL *ssl;
} ROUTE_BATCH_FIND;

static void route_batch_find_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    ROUTE_BATCH_FIND *f = arg;

    if (ntohs(BIO_ADDR_rawport(peer)) == MANY_PEERS_PORT + f->peer)
        f->ssl = ssl;
}

static SSL *route_batch_find(DGRAM_CONN_LOOKUP *lookup, int peer)
{
    ROUTE_BATCH_FIND f = { 0, NULL };

    f.peer = peer;
    ossl_dgram_conn_lookup_foreach(lookup, route_batch_find_cb, &f);
    return f.ssl;
}

static int route_batch_send(MANY_PEERS_TEST *mt, const char *peers,
    const char *payload)
{
    size_t i;

    for (i = 0; peers[i] != '\0'; i++)
        if (!many_peers_send(mt, peers[i] - '0', &payload[i], 1))
            return 0;
    return TEST_int_eq(ossl_dgram_demux_pump(mt->dl->demux),
        DGRAM_DEMUX_PUMP_RES_OK);
}

static int test_dtls_listener_route_batch(void)
{
    MANY_PEERS_TEST mt;
    SSL *est, *pend, *fresh;
    int testresult = 0;

    if (!TEST_true(many_peers_setup(&mt, MANY_PEERS_VERSION,
            SSL_LISTENER_FLAG_NO_VALIDATE))
        /* Peer 0 is established, and in the accept queue */
        || !TEST_true(many_peers_route_hellos(&mt, 1))
        || !TEST_int_eq(ossl_dtls_tick(mt.dl), 1)
        || !TEST_ptr(est = route_batch_find(mt.dl->established_conns, 0))
        /* Peer 1 is pending, with its ClientHello not driven yet */
        || !TEST_true(many_peers_send(&mt, 1, mt.ch, mt.ch_len))
        || !TEST_int_eq(ossl_dgram_demux_pump(mt.dl->demux),
            DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_ptr(pend = route_batch_find(mt.dl->pending_conns, 1))
        /* Room for one more */
        || !TEST_true(SSL_set_generic_value_uint(mt.listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, 3)))
        goto err;
    mt.dl->pending_input = 0;

    if (!TEST_true(route_batch_send(&mt, "0120132", "abcdefg"))
        || !TEST_ptr(fresh = route_batch_find(mt.dl->pending_conns, 2))
        || !TEST_ptr_null(route_batch_find(mt.dl->pending_conns, 3))
        || !TEST_true(route_batch_queue_is(est, "ad"))
        || !TEST_true(route_batch_queue_is(pend, "Hbe"))
        || !TEST_true(route_batch_queue_is(fresh, "cg"))
        || !TEST_size_t_eq(listener_run_queue_len(mt.dl), 2)
        || !TEST_int_eq(mt.dl->pending_input, 1))
        goto err;

    /* Full now: new peers are refused, and all others are served as before */
    if (!TEST_true(route_batch_send(&mt, "303142", "hijklm"))
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               mt.dl->pending_conns),
            2)
        || !TEST_true(route_batch_queue_is(est, "adi"))
        || !TEST_true(route_batch_queue_is(pend, "Hbek"))
        || !TEST_true(route_batch_queue_is(fresh, "cgm"))
        || !TEST_false(ossl_dgram_demux_has_pending(mt.dl->demux)))
        goto err;

    testresult = 1;
err:
    many_peers_cleanup(&mt);
    return testresult;
}

/*
 * A pending connection belongs to the listener, which frees it. Replacing
 * its method between ticks tears its DTLS state down and takes it out of
 * pending_conns, the only table the listener finds it in, with nobody
 * driving it who would notice. The listener must free it all the same: on
 * its next tick (idx 0), or when the listener itself is freed first (idx 1).
 * The connection carries ex_data whose free callback tells the test.
 */
static int detached_test_ex_idx = -1;

static void detached_test_ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
    int idx, long argl, void *argp)
{
    if (ptr != NULL)
        ++*(int *)ptr;
}

static void detached_test_get_conn_cb(SSL *ssl, const BIO_ADDR *peer,
    void *arg)
{
    *(SSL **)arg = ssl;
}

static int test_dtls_listener_frees_detached_pending(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *pending = NULL;
    BIO_ADDR *server_addr = NULL;
    DTLS_LISTENER *dl;
    SSL_CONNECTION *sc;
    int server_fd = -1, client_fd = -1, freed = 0, testresult = 0;

    if (detached_test_ex_idx < 0
        && !TEST_int_ge(detached_test_ex_idx = SSL_get_ex_new_index(0, NULL,
                            NULL, NULL, detached_test_ex_free),
            0))
        goto err;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey))
        /* A cookie exchange is required, so the connection stays pending */
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd))
        || !TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
            &client, &client_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;

    ossl_dgram_conn_lookup_foreach(dl->pending_conns,
        detached_test_get_conn_cb, &pending);
    if (!TEST_ptr(pending)
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(pending))
        || !TEST_ptr(sc->d1)
        || !TEST_ptr_eq(sc->d1->listener, listener)
        || !TEST_false(sc->listener_being_driven)
        || !TEST_true(SSL_set_ex_data(pending, detached_test_ex_idx, &freed)))
        goto err;

    /* A method of another version replaces the DTLS state */
    if (!TEST_true(SSL_set_ssl_method(pending, TLS_server_method()))
        || !TEST_ptr_null(sc->listener_rx)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            0)
        /* Still alive, and the listener still knows of it */
        || !TEST_int_eq(freed, 0)
        || !TEST_size_t_eq(listener_run_queue_len(dl), 1)
        /* Handed back by the call that cut it off, for the tick to free */
        || !TEST_ptr_null(sc->listener_orphan_of))
        goto err;

    if (idx == 0) {
        if (!TEST_true(run_queue_test_tick(listener))
            || !TEST_size_t_eq(listener_run_queue_len(dl), 0))
            goto err;
    } else {
        SSL_free(listener);
        listener = NULL;
    }

    /* Freed by the listener, once */
    if (!TEST_int_eq(freed, 1))
        goto err;

    testresult = 1;
err:
    /*
     * A connection the listener failed to free is nobody's to free here:
     * the failure above is reported, and the leak left for the leak check.
     */
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_3
/*
 * SSL_set_session() goes back to the connection's default method, and
 * SSL_copy_session_id() sets a session as well, so both cut a pending
 * connection off from its listener like SSL_set_ssl_method() does, and then
 * go on using it. It must not be handed back to the listener, whose tick on
 * another thread could free it, before the whole call is done: here the
 * session that the call replaces is freed after the method was replaced, and
 * its ex_data free callback finds the connection still kept from the
 * listener. Once the call has returned, the next tick frees it.
 *
 * Test 0: SSL_set_session()
 * Test 1: SSL_copy_session_id()
 */
static int orphan_test_sess_ex_idx = -1;

struct orphan_test_seen {
    SSL_CONNECTION *sc;
    int calls;
    int kept;
};

static void orphan_test_sess_ex_free(void *parent, void *ptr,
    CRYPTO_EX_DATA *ad, int idx, long argl, void *argp)
{
    struct orphan_test_seen *seen = ptr;

    if (seen == NULL)
        return;
    seen->calls++;
    seen->kept = seen->sc->listener_orphan_of != NULL;
}

static int test_dtls_listener_keeps_orphan_to_end_of_call(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *pending = NULL, *other = NULL;
    SSL_SESSION *sess = NULL;
    BIO_ADDR *server_addr = NULL;
    DTLS_LISTENER *dl;
    SSL_CONNECTION *sc;
    struct orphan_test_seen seen;
    int server_fd = -1, client_fd = -1, freed = 0, testresult = 0;

    memset(&seen, 0, sizeof(seen));
    if (detached_test_ex_idx < 0
        && !TEST_int_ge(detached_test_ex_idx = SSL_get_ex_new_index(0, NULL,
                            NULL, NULL, detached_test_ex_free),
            0))
        goto err;
    if (orphan_test_sess_ex_idx < 0
        && !TEST_int_ge(orphan_test_sess_ex_idx
            = SSL_SESSION_get_ex_new_index(0, NULL, NULL, NULL,
                orphan_test_sess_ex_free),
            0))
        goto err;

    /*
     * The version is negotiated before the HelloRetryRequest that asks for
     * the cookie, which leaves the pending connection with another method
     * than its default one.
     */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd))
        || !TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
            &client, &client_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;

    ossl_dgram_conn_lookup_foreach(dl->pending_conns,
        detached_test_get_conn_cb, &pending);
    if (!TEST_ptr(pending)
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(pending))
        || !TEST_ptr(sc->d1)
        || !TEST_ptr_eq(sc->d1->listener, listener)
        || !TEST_false(sc->listener_being_driven)
        || !TEST_ptr_ne(pending->method, pending->defltmeth)
        || !TEST_true(SSL_set_ex_data(pending, detached_test_ex_idx, &freed)))
        goto err;

    /* The session that the call replaces, and so frees */
    seen.sc = sc;
    if (!TEST_ptr(sess = SSL_SESSION_new())
        || !TEST_true(SSL_SESSION_set_ex_data(sess, orphan_test_sess_ex_idx,
            &seen)))
        goto err;
    SSL_SESSION_free(sc->session);
    sc->session = sess;
    sess = NULL;

    if (idx == 0) {
        if (!TEST_true(SSL_set_session(pending, NULL)))
            goto err;
    } else {
        if (!TEST_ptr(other = SSL_new(sctx))
            || !TEST_true(ossl_ssl_copy_session_id(pending, other)))
            goto err;
    }

    /* Cut off, and kept from the listener while the call went on using it */
    if (!TEST_ptr_eq(pending->method, pending->defltmeth)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            0)
        || !TEST_int_eq(seen.calls, 1)
        || !TEST_true(seen.kept)
        /* Handed back when it was done, for the tick to free */
        || !TEST_ptr_null(sc->listener_orphan_of)
        || !TEST_int_eq(freed, 0)
        || !TEST_size_t_eq(listener_run_queue_len(dl), 1))
        goto err;

    if (!TEST_true(run_queue_test_tick(listener))
        || !TEST_size_t_eq(listener_run_queue_len(dl), 0)
        || !TEST_int_eq(freed, 1))
        goto err;

    testresult = 1;
err:
    SSL_SESSION_free(sess);
    SSL_free(other);
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

#if defined(OPENSSL_THREADS)
/*
 * The free list of a thread-safe demux takes no lock: any thread returns a
 * URXE to it while another refills the receive reserve from it. Threads that
 * pump datagrams from the network, threads that inject them and threads that
 * release the URXEs the route handler took run against each other here; the
 * handler declines one datagram in three, so URXEs come back one at a time
 * and a batch at a time. Every datagram must be routed exactly once and the
 * free list end up within its limit. Corruption of the list is for the
 * sanitizers to find, a lost URXE for the leak check.
 */
#define FREE_STRESS_MAX_FREE 16
#define FREE_STRESS_HELD 256
#define FREE_STRESS_SENT 20000
#define FREE_STRESS_INJECTED 5000
#define FREE_STRESS_RELEASERS 3
#define FREE_STRESS_INJECTORS 2
#define FREE_STRESS_PUMPERS 2
#define FREE_STRESS_THREADS \
    (FREE_STRESS_RELEASERS + FREE_STRESS_INJECTORS + FREE_STRESS_PUMPERS)

static struct {
    DGRAM_DEMUX *demux;
    CRYPTO_MUTEX *mutex;
    /* The rest is protected by |mutex| */
    DGRAM_URXE *held[FREE_STRESS_HELD];
    int nheld;
    int stop_pumping;
    int stop_releasing;
    int failed;
    unsigned int seq;
    unsigned int routed;
} free_stress;

static int free_stress_route_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch,
    void *arg)
{
    int take = 0;

    ossl_crypto_mutex_lock(free_stress.mutex);
    free_stress.routed++;
    if (free_stress.seq++ % 3 != 0 && free_stress.nheld < FREE_STRESS_HELD) {
        free_stress.held[free_stress.nheld++] = e;
        take = 1;
    }
    ossl_crypto_mutex_unlock(free_stress.mutex);
    return take;
}

static void free_stress_fail(void)
{
    ossl_crypto_mutex_lock(free_stress.mutex);
    free_stress.failed = 1;
    ossl_crypto_mutex_unlock(free_stress.mutex);
}

static unsigned int free_stress_releaser(void *arg)
{
    DGRAM_URXE *e;
    int stop;

    for (;;) {
        e = NULL;
        ossl_crypto_mutex_lock(free_stress.mutex);
        if (free_stress.nheld > 0)
            e = free_stress.held[--free_stress.nheld];
        stop = free_stress.stop_releasing;
        ossl_crypto_mutex_unlock(free_stress.mutex);

        if (e != NULL) {
            ossl_dgram_demux_release_urxe(free_stress.demux, e);
        } else if (stop) {
            break;
        } else {
            OSSL_sleep(0);
        }
    }
    return 1;
}

static unsigned int free_stress_injector(void *arg)
{
    static const unsigned char dgram[64] = { 0 };
    int i;

    for (i = 0; i < FREE_STRESS_INJECTED; i++)
        if (!ossl_dgram_demux_inject(free_stress.demux, dgram, sizeof(dgram),
                NULL, NULL)) {
            free_stress_fail();
            break;
        }
    return 1;
}

static unsigned int free_stress_pumper(void *arg)
{
    int stop, res;

    for (;;) {
        /* Read the flag first: told to stop, one more empty read ends it */
        ossl_crypto_mutex_lock(free_stress.mutex);
        stop = free_stress.stop_pumping;
        ossl_crypto_mutex_unlock(free_stress.mutex);

        res = ossl_dgram_demux_pump(free_stress.demux);
        if (res == DGRAM_DEMUX_PUMP_RES_OK)
            continue;
        if (res != DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL) {
            free_stress_fail();
            break;
        }
        if (stop)
            break;
        OSSL_sleep(0);
    }
    return 1;
}

static int test_dgram_demux_free_list_stress(void)
{
    static const unsigned char dgram[64] = { 0 };
    BIO *net = NULL, *peer = NULL;
    CRYPTO_THREAD *threads[FREE_STRESS_THREADS] = { NULL };
    int i, sent = 0, started = 0, testresult = 0;

    memset(&free_stress, 0, sizeof(free_stress));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(free_stress.mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(free_stress.demux = ossl_dgram_demux_new(net, 1, NULL,
                         NULL)))
        goto end;
    ossl_dgram_demux_set_max_free_urxe(free_stress.demux, FREE_STRESS_MAX_FREE);
    ossl_dgram_demux_set_route_handler(free_stress.demux, free_stress_route_cb,
        NULL);

    /* Releasers first, then injectors, then pumpers */
    for (i = 0; i < FREE_STRESS_THREADS; i++) {
        threads[i] = ossl_crypto_thread_native_start(
            i < FREE_STRESS_RELEASERS ? free_stress_releaser
                : i < FREE_STRESS_RELEASERS + FREE_STRESS_INJECTORS
                ? free_stress_injector
                : free_stress_pumper,
            NULL, 1);
        if (!TEST_ptr(threads[i]))
            break;
        started++;
    }

    /* This thread is the network: datagrams for the pumpers to read */
    while (started == FREE_STRESS_THREADS && sent < FREE_STRESS_SENT) {
        if (BIO_write(peer, dgram, sizeof(dgram)) == (int)sizeof(dgram))
            sent++;
        else
            OSSL_sleep(0);
    }

    /*
     * Wind down in the order the URXEs flow: the injectors end by
     * themselves, the pumpers once the network is drained, and the
     * releasers once nothing can be routed to them any more.
     */
    for (i = FREE_STRESS_RELEASERS; i < started; i++) {
        if (i == FREE_STRESS_RELEASERS + FREE_STRESS_INJECTORS) {
            ossl_crypto_mutex_lock(free_stress.mutex);
            free_stress.stop_pumping = 1;
            ossl_crypto_mutex_unlock(free_stress.mutex);
        }
        ossl_crypto_thread_native_join(threads[i], NULL);
    }
    ossl_crypto_mutex_lock(free_stress.mutex);
    free_stress.stop_pumping = 1;
    free_stress.stop_releasing = 1;
    ossl_crypto_mutex_unlock(free_stress.mutex);
    for (i = 0; i < started && i < FREE_STRESS_RELEASERS; i++)
        ossl_crypto_thread_native_join(threads[i], NULL);
    for (i = 0; i < started; i++)
        ossl_crypto_thread_native_clean(threads[i]);

    if (!TEST_int_eq(started, FREE_STRESS_THREADS)
        || !TEST_false(free_stress.failed)
        || !TEST_int_eq(free_stress.nheld, 0)
        || !TEST_uint_eq(free_stress.routed,
            FREE_STRESS_SENT + FREE_STRESS_INJECTORS * FREE_STRESS_INJECTED)
        || !TEST_size_t_le(demux_free_len(free_stress.demux,
                               FREE_STRESS_MAX_FREE),
            FREE_STRESS_MAX_FREE))
        goto end;

    testresult = 1;
end:
    while (free_stress.nheld > 0)
        ossl_dgram_demux_release_urxe(free_stress.demux,
            free_stress.held[--free_stress.nheld]);
    ossl_dgram_demux_free(free_stress.demux);
    ossl_crypto_mutex_free(&free_stress.mutex);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * A pump that finds the demux's receive lock taken reports that nothing is
 * available only if the holder is reading the network, and so gets the
 * datagrams in its place. Here the holder is a thread injecting a datagram,
 * which never reads: it is kept under the lock, in the demux's clock
 * callback, while this thread pumps for a datagram that waits on the network.
 * The pump must wait for the lock and route that datagram, as no other thread
 * is about to.
 */
#define PUMP_WAIT_HOLD_MS 100

static struct {
    DGRAM_DEMUX *demux;
    CRYPTO_MUTEX *mutex;
    /* The rest is protected by |mutex| */
    int holding;
    int injected;
    int received;
    int failed;
} pump_wait;

static OSSL_TIME pump_wait_now(void *arg)
{
    int first;

    /* The first call is made under the receive lock by the other thread */
    ossl_crypto_mutex_lock(pump_wait.mutex);
    first = !pump_wait.holding;
    pump_wait.holding = 1;
    ossl_crypto_mutex_unlock(pump_wait.mutex);

    if (first)
        OSSL_sleep(PUMP_WAIT_HOLD_MS);
    return ossl_time_zero();
}

static int pump_wait_route_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch,
    void *arg)
{
    ossl_crypto_mutex_lock(pump_wait.mutex);
    if (e->data_len == 1 && *ossl_dgram_urxe_data(e) == 'i')
        pump_wait.injected++;
    else if (e->data_len == 1 && *ossl_dgram_urxe_data(e) == 'n')
        pump_wait.received++;
    else
        pump_wait.failed = 1;
    ossl_crypto_mutex_unlock(pump_wait.mutex);
    return 0;
}

static unsigned int pump_wait_injector(void *arg)
{
    static const unsigned char dgram = 'i';

    if (!ossl_dgram_demux_inject(pump_wait.demux, &dgram, 1, NULL, NULL)) {
        ossl_crypto_mutex_lock(pump_wait.mutex);
        pump_wait.failed = 1;
        /* Not held, or no longer: do not keep the test waiting for it */
        pump_wait.holding = 1;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
    }
    return 1;
}

static int test_dgram_demux_pump_waits_for_non_reader(void)
{
    static const unsigned char dgram = 'n';
    BIO *net = NULL, *peer = NULL;
    CRYPTO_THREAD *thread = NULL;
    int holding, res, testresult = 0;

    memset(&pump_wait, 0, sizeof(pump_wait));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(pump_wait.mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(pump_wait.demux = ossl_dgram_demux_new(net, 1,
                         pump_wait_now, NULL)))
        goto end;
    ossl_dgram_demux_set_route_handler(pump_wait.demux, pump_wait_route_cb,
        NULL);

    /* On the network before the injector takes the lock */
    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1)
        || !TEST_ptr(thread = ossl_crypto_thread_native_start(
                         pump_wait_injector, NULL, 1)))
        goto end;

    do {
        OSSL_sleep(1);
        ossl_crypto_mutex_lock(pump_wait.mutex);
        holding = pump_wait.holding;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
    } while (!holding);

    res = ossl_dgram_demux_pump(pump_wait.demux);
    ossl_crypto_thread_native_join(thread, NULL);

    if (!TEST_int_eq(res, DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_false(pump_wait.failed)
        || !TEST_int_eq(pump_wait.injected, 1)
        || !TEST_int_eq(pump_wait.received, 1))
        goto end;

    testresult = 1;
end:
    if (thread != NULL) {
        ossl_crypto_thread_native_join(thread, NULL);
        ossl_crypto_thread_native_clean(thread);
    }
    ossl_dgram_demux_free(pump_wait.demux);
    ossl_crypto_mutex_free(&pump_wait.mutex);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * A pump that finds the receive lock taken by a thread which is reading the
 * network leaves the network to it. That thread's read may be over by then,
 * so it has to read again for what has come in since, or the datagram stays
 * on the network with no thread about to read it. Here the reader is kept
 * under the lock after its read, in the demux's clock callback, while a
 * second datagram arrives and this thread pumps for it. Whichever of the two
 * threads reads it, it must have been routed once both are done.
 */
static unsigned int pump_wait_pumper(void *arg)
{
    if (ossl_dgram_demux_pump(pump_wait.demux) != DGRAM_DEMUX_PUMP_RES_OK) {
        ossl_crypto_mutex_lock(pump_wait.mutex);
        pump_wait.failed = 1;
        /* Not held, or no longer: do not keep the test waiting for it */
        pump_wait.holding = 1;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
    }
    return 1;
}

static int test_dgram_demux_reader_rereads_after_skip(void)
{
    static const unsigned char dgram = 'n';
    BIO *net = NULL, *peer = NULL;
    CRYPTO_THREAD *thread = NULL;
    int holding, res, testresult = 0;

    memset(&pump_wait, 0, sizeof(pump_wait));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(pump_wait.mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(pump_wait.demux = ossl_dgram_demux_new(net, 1,
                         pump_wait_now, NULL)))
        goto end;
    ossl_dgram_demux_set_route_handler(pump_wait.demux, pump_wait_route_cb,
        NULL);

    /* The first datagram is for the other thread's read */
    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1)
        || !TEST_ptr(thread = ossl_crypto_thread_native_start(
                         pump_wait_pumper, NULL, 1)))
        goto end;

    do {
        OSSL_sleep(1);
        ossl_crypto_mutex_lock(pump_wait.mutex);
        holding = pump_wait.holding;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
    } while (!holding);

    /* The second comes in after that read, with the lock still held */
    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1))
        goto end;
    res = ossl_dgram_demux_pump(pump_wait.demux);
    ossl_crypto_thread_native_join(thread, NULL);

    /* This thread got the lock only if it was kept from running for long */
    if (!TEST_true(res == DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL
            || res == DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_false(pump_wait.failed)
        || !TEST_int_eq(pump_wait.received, 2))
        goto end;

    testresult = 1;
end:
    if (thread != NULL) {
        ossl_crypto_thread_native_join(thread, NULL);
        ossl_crypto_thread_native_clean(thread);
    }
    ossl_dgram_demux_free(pump_wait.demux);
    ossl_crypto_mutex_free(&pump_wait.mutex);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * Such a thread does not read again if another read has begun by the time it
 * has routed what it read: that one was made after the pumps that left the
 * network to it. Otherwise a thread that is slow to route would be kept in
 * the pump for as long as others go on pumping. Here the other read is made
 * from the reader's own route handler, which then has a third datagram arrive:
 * the reader must return without it.
 */
static int pump_wait_reading_route_cb(DGRAM_URXE *e, DGRAM_DEMUX_BATCH *batch,
    void *arg)
{
    static const unsigned char dgram = 'n';
    int first, ok;

    pump_wait_route_cb(e, batch, NULL);
    ossl_crypto_mutex_lock(pump_wait.mutex);
    first = pump_wait.received == 1;
    ossl_crypto_mutex_unlock(pump_wait.mutex);
    if (!first)
        return 0;

    ok = ossl_dgram_demux_pump(pump_wait.demux) == DGRAM_DEMUX_PUMP_RES_OK
        && BIO_write((BIO *)arg, &dgram, 1) == 1;
    if (!ok) {
        ossl_crypto_mutex_lock(pump_wait.mutex);
        pump_wait.failed = 1;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
    }
    return 0;
}

static int test_dgram_demux_reader_leaves_reread(void)
{
    static const unsigned char dgram = 'n';
    BIO *net = NULL, *peer = NULL;
    CRYPTO_THREAD *thread = NULL;
    int holding, res, testresult = 0;

    memset(&pump_wait, 0, sizeof(pump_wait));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(pump_wait.mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(pump_wait.demux = ossl_dgram_demux_new(net, 1,
                         pump_wait_now, NULL)))
        goto end;
    ossl_dgram_demux_set_route_handler(pump_wait.demux,
        pump_wait_reading_route_cb, peer);

    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1)
        || !TEST_ptr(thread = ossl_crypto_thread_native_start(
                         pump_wait_pumper, NULL, 1)))
        goto end;

    do {
        OSSL_sleep(1);
        ossl_crypto_mutex_lock(pump_wait.mutex);
        holding = pump_wait.holding;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
    } while (!holding);

    /* The second comes in after that read, and this pump leaves it there */
    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1))
        goto end;
    res = ossl_dgram_demux_pump(pump_wait.demux);
    ossl_crypto_thread_native_join(thread, NULL);

    if (res != DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL) {
        /* This thread was kept from running until the lock was free again */
        testresult = TEST_skip("the reader was not found reading");
        goto end;
    }
    if (!TEST_false(pump_wait.failed)
        || !TEST_int_eq(pump_wait.received, 2)
        || !TEST_int_eq(ossl_dgram_demux_pump(pump_wait.demux),
            DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_int_eq(pump_wait.received, 3))
        goto end;

    testresult = 1;
end:
    if (thread != NULL) {
        ossl_crypto_thread_native_join(thread, NULL);
        ossl_crypto_thread_native_clean(thread);
    }
    ossl_dgram_demux_free(pump_wait.demux);
    ossl_crypto_mutex_free(&pump_wait.mutex);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * The read that such a thread owes is not made after a read that failed
 * permanently: it could succeed, and the pump would then report success for
 * a BIO that has failed. Here the reader's first receive fails, having kept
 * the lock while this thread pumps and leaves the network to it, and a
 * datagram waits for the receive after that. The reader must report the
 * failure and leave the datagram where it is.
 */
static long pump_wait_fail_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
    BIO *next = BIO_next(bio);

    return next == NULL || cmd == BIO_CTRL_DUP ? 0
                                               : BIO_ctrl(next, cmd, num, ptr);
}

static int pump_wait_fail_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    int first;

    ossl_crypto_mutex_lock(pump_wait.mutex);
    first = !pump_wait.holding;
    pump_wait.holding = 1;
    ossl_crypto_mutex_unlock(pump_wait.mutex);

    if (!first)
        return BIO_recvmmsg(BIO_next(bio), msg, stride, num_msg, flags,
            msgs_processed);

    OSSL_sleep(PUMP_WAIT_HOLD_MS);
    *msgs_processed = 0;
    ERR_raise(ERR_LIB_BIO, BIO_R_UNSUPPORTED_METHOD);
    return 0;
}

#define BIO_TYPE_PUMP_WAIT_FAIL_FILTER (0x86 | BIO_TYPE_FILTER)

static unsigned int pump_wait_failing_pumper(void *arg)
{
    int res = ossl_dgram_demux_pump(pump_wait.demux);

    ossl_crypto_mutex_lock(pump_wait.mutex);
    if (res != DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL)
        pump_wait.failed = 1;
    /* Not held, or no longer: do not keep the test waiting for it */
    pump_wait.holding = 1;
    ossl_crypto_mutex_unlock(pump_wait.mutex);
    ERR_clear_error();
    return 1;
}

static int test_dgram_demux_reader_fails_after_skip(void)
{
    static const unsigned char dgram = 'n';
    BIO_METHOD *meth = NULL;
    BIO *net = NULL, *peer = NULL, *filter = NULL;
    CRYPTO_THREAD *thread = NULL;
    int holding, res, testresult = 0;

    memset(&pump_wait, 0, sizeof(pump_wait));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(meth = BIO_meth_new(BIO_TYPE_PUMP_WAIT_FAIL_FILTER,
                         "Datagram filter failing its first receive"))
        || !TEST_true(BIO_meth_set_ctrl(meth, pump_wait_fail_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(meth, pump_wait_fail_recvmmsg))
        || !TEST_ptr(filter = BIO_new(meth)))
        goto end;
    BIO_set_init(filter, 1);
    BIO_push(filter, net);
    if (!TEST_ptr(pump_wait.mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(pump_wait.demux = ossl_dgram_demux_new(filter, 1, NULL,
                         NULL)))
        goto end;
    ossl_dgram_demux_set_route_handler(pump_wait.demux, pump_wait_route_cb,
        NULL);

    /* On the network for the receive after the one that fails */
    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1)
        || !TEST_ptr(thread = ossl_crypto_thread_native_start(
                         pump_wait_failing_pumper, NULL, 1)))
        goto end;

    do {
        OSSL_sleep(1);
        ossl_crypto_mutex_lock(pump_wait.mutex);
        holding = pump_wait.holding;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
    } while (!holding);

    /* Leaves the network to the reader, which is still in its receive */
    res = ossl_dgram_demux_pump(pump_wait.demux);
    ossl_crypto_thread_native_join(thread, NULL);

    /*
     * This thread got the lock only if it was kept from running for long,
     * and then read the datagram itself.
     */
    if (!TEST_false(pump_wait.failed)
        || !TEST_true((res == DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL
                          && pump_wait.received == 0)
            || (res == DGRAM_DEMUX_PUMP_RES_OK && pump_wait.received == 1)))
        goto end;

    testresult = 1;
end:
    if (thread != NULL) {
        ossl_crypto_thread_native_join(thread, NULL);
        ossl_crypto_thread_native_clean(thread);
    }
    ERR_clear_error();
    ossl_dgram_demux_free(pump_wait.demux);
    ossl_crypto_mutex_free(&pump_wait.mutex);
    BIO_pop(filter);
    BIO_free(filter);
    BIO_meth_free(meth);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}

/*
 * A thread reads the network again for the pumps that left it to that
 * thread, but not for as long as they go on doing so: its caller is waiting.
 * After DEMUX_MAX_REREADS_PER_PUMP of these reads it returns, and no pump may
 * leave the network to the last of them, or a datagram would stay there with
 * no thread about to read it.
 *
 * Here every receive of the reader has a datagram arrive once it has read,
 * and then, still under the lock, has the other thread pump for it. That
 * thread leaves the network to the reader, which has to read again, where
 * the same happens. In the reader's last receive the other thread is blocked
 * on the lock instead, so that receive only waits a while for it, and that
 * thread reads the last datagram itself.
 *
 * The other thread may not get to run in time. The reader then makes fewer
 * reads, never more, and that thread finds the lock free and reads the
 * datagram itself. Either way it pumps after every datagram has arrived, and
 * is told that the reader gets it or gets it itself, so none is left.
 */
#define REREAD_TEST_MAX_ROUNDS (3 * (DEMUX_MAX_REREADS_PER_PUMP + 1))

static struct {
    BIO *peer;
    CRYPTO_THREAD_ID reader;
    /* The rest is protected by pump_wait.mutex */
    int round; /* Receives of the reader, each asking for a pump */
    int pumped; /* The round of the last pump the other thread is back from */
    int written;
    int stop; /* The reader is done: receives ask for nothing any more */
} reread_test;

static int reread_test_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    static const unsigned char dgram = 'n';
    int ret, round, pumped, i;

    ret = BIO_recvmmsg(BIO_next(bio), msg, stride, num_msg, flags,
        msgs_processed);
    if (!CRYPTO_THREAD_compare_id(CRYPTO_THREAD_get_current_id(),
            reread_test.reader))
        return ret;

    ossl_crypto_mutex_lock(pump_wait.mutex);
    /* Done, or more reads than there may be: no need of any more */
    if (reread_test.stop || reread_test.round == REREAD_TEST_MAX_ROUNDS) {
        ossl_crypto_mutex_unlock(pump_wait.mutex);
        return ret;
    }
    if (BIO_write(reread_test.peer, &dgram, 1) == 1)
        reread_test.written++;
    else
        pump_wait.failed = 1;
    round = ++reread_test.round;
    ossl_crypto_mutex_unlock(pump_wait.mutex);

    /* Until the other thread has pumped, or is taken to be blocked */
    for (i = 0; i < PUMP_WAIT_HOLD_MS; i++) {
        ossl_crypto_mutex_lock(pump_wait.mutex);
        pumped = reread_test.pumped;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
        if (pumped == round)
            break;
        OSSL_sleep(1);
    }
    return ret;
}

static unsigned int reread_test_pumper(void *arg)
{
    int round, stop, last = 0;

    for (;;) {
        ossl_crypto_mutex_lock(pump_wait.mutex);
        round = reread_test.round;
        stop = reread_test.stop;
        ossl_crypto_mutex_unlock(pump_wait.mutex);

        if (round != last) {
            (void)ossl_dgram_demux_pump(pump_wait.demux);
            ossl_crypto_mutex_lock(pump_wait.mutex);
            reread_test.pumped = last = round;
            ossl_crypto_mutex_unlock(pump_wait.mutex);
        } else if (stop) {
            break;
        } else {
            OSSL_sleep(1);
        }
    }
    return 1;
}

static int test_dgram_demux_reader_rereads_are_limited(void)
{
    static const unsigned char dgram = 'n';
    BIO_METHOD *meth = NULL;
    BIO *net = NULL, *peer = NULL, *filter = NULL;
    CRYPTO_THREAD *thread = NULL;
    int res, rounds, testresult = 0;

    memset(&pump_wait, 0, sizeof(pump_wait));
    memset(&reread_test, 0, sizeof(reread_test));
    if (!TEST_true(BIO_new_bio_dgram_pair(&net, 0, &peer, 0))
        || !TEST_ptr(meth = BIO_meth_new(BIO_TYPE_PUMP_WAIT_FAIL_FILTER,
                         "Datagram filter having another thread pump"))
        || !TEST_true(BIO_meth_set_ctrl(meth, pump_wait_fail_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(meth, reread_test_recvmmsg))
        || !TEST_ptr(filter = BIO_new(meth)))
        goto end;
    BIO_set_init(filter, 1);
    BIO_push(filter, net);
    reread_test.peer = peer;
    reread_test.reader = CRYPTO_THREAD_get_current_id();
    if (!TEST_ptr(pump_wait.mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(pump_wait.demux = ossl_dgram_demux_new(filter, 1, NULL,
                         NULL)))
        goto end;
    ossl_dgram_demux_set_route_handler(pump_wait.demux, pump_wait_route_cb,
        NULL);

    /* For the reader's first receive */
    if (!TEST_int_eq(BIO_write(peer, &dgram, 1), 1)
        || !TEST_ptr(thread = ossl_crypto_thread_native_start(
                         reread_test_pumper, NULL, 1)))
        goto end;
    reread_test.written = 1;

    res = ossl_dgram_demux_pump(pump_wait.demux);

    ossl_crypto_mutex_lock(pump_wait.mutex);
    reread_test.stop = 1;
    rounds = reread_test.round;
    ossl_crypto_mutex_unlock(pump_wait.mutex);
    ossl_crypto_thread_native_join(thread, NULL);

    if (!TEST_int_eq(res, DGRAM_DEMUX_PUMP_RES_OK)
        || !TEST_false(pump_wait.failed)
        /* Its own read, and no more than the limit after it */
        || !TEST_int_ge(rounds, 1)
        || !TEST_int_le(rounds, 1 + DEMUX_MAX_REREADS_PER_PUMP)
        /* The last datagram was not left to a reader that had finished */
        || !TEST_int_eq(pump_wait.received, reread_test.written)
        || !TEST_int_eq(ossl_dgram_demux_pump(pump_wait.demux),
            DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL))
        goto end;

    testresult = 1;
end:
    if (thread != NULL) {
        ossl_crypto_mutex_lock(pump_wait.mutex);
        reread_test.stop = 1;
        ossl_crypto_mutex_unlock(pump_wait.mutex);
        ossl_crypto_thread_native_join(thread, NULL);
        ossl_crypto_thread_native_clean(thread);
    }
    ossl_dgram_demux_free(pump_wait.demux);
    ossl_crypto_mutex_free(&pump_wait.mutex);
    BIO_pop(filter);
    BIO_free(filter);
    BIO_meth_free(meth);
    BIO_free(net);
    BIO_free(peer);
    return testresult;
}
#endif /* OPENSSL_THREADS */

/*
 * ============================================================================
 * new_pending_conn_cb tests
 * ============================================================================
 *
 * These tests exercise SSL_CTX_set_new_pending_conn_cb() on the DTLS listener
 * path. The callback fires from dtls_listener_packet_handler() after the
 * max_pending_conns cap check but before the new pending connection is
 * registered in the listener's pending_conns table. A callback return of 0
 * causes the listener to discard the newly-allocated conn_ssl; a non-zero
 * return admits it as a normal pending connection.
 *
 * Scenarios covered:
 *   1. Callback allows every connection (small workload, cap not a factor).
 *   2. Callback rejects every connection (small workload, cap not a factor).
 *   3. Cap set to LIMIT; callback always allows; more than LIMIT clients
 *      attempt to connect. The cap must win: exactly LIMIT connections are
 *      admitted, and the callback is invoked at most LIMIT times (because
 *      the cap is checked first and short-circuits before the callback).
 *   4. Cap set well above the client count; callback rejects everything.
 *      No pending connections are admitted; the cap is not the reason.
 */

/* --- Callback helpers ---------------------------------------------------- */

static int new_pending_cb_call_count;
static int new_pending_cb_allow_remaining;
static SSL_CTX *new_pending_cb_expected_ctx;
static void *new_pending_cb_expected_arg;
static int new_pending_cb_ctx_matched;
static int new_pending_cb_arg_matched;

/*
 * Reset the file-scope callback state before registering the callback for
 * a new scenario. These globals persist across tests, so leftover values
 * from a previous run would corrupt this run's assertions (e.g. an
 * inflated call_count or a sticky ctx_matched == 0).
 *
 * ctx             - SSL_CTX the caller is about to register the callback
 *                   on; stored so the callback can verify it is passed
 *                   back unchanged.
 * arg             - opaque cookie the caller will pass to
 *                   SSL_CTX_set_new_pending_conn_cb(); same round-trip
 *                   check.
 * allow_remaining - number of admissions the callback should grant before
 *                   it starts denying. 0 means "always deny". Pass a
 *                   value comfortably larger than the number of clients
 *                   to mean "always allow". Each admission decrements
 *                   this counter until it reaches 0.
 */
static void new_pending_cb_reset(SSL_CTX *ctx, void *arg, int allow_remaining)
{
    new_pending_cb_call_count = 0;
    new_pending_cb_allow_remaining = allow_remaining;
    new_pending_cb_expected_ctx = ctx;
    new_pending_cb_expected_arg = arg;
    new_pending_cb_ctx_matched = 1;
    new_pending_cb_arg_matched = 1;
}

static int new_pending_cb_fn(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    new_pending_cb_call_count++;
    if (ctx != new_pending_cb_expected_ctx)
        new_pending_cb_ctx_matched = 0;
    if (arg != new_pending_cb_expected_arg)
        new_pending_cb_arg_matched = 0;
    if (new_pending_cb_allow_remaining > 0) {
        new_pending_cb_allow_remaining--;
        return 1;
    }
    return 0;
}

/*
 * Common test body for the new_pending_conn_cb DTLS listener tests.
 *
 * Sets up a DTLS 1.3 listener, applies the given max_pending_conns cap,
 * registers new_pending_cb_fn on the SSL_CTX, drives ClientHellos through
 * the listener from num_clients distinct peers, then asserts that the
 * listener's pending_conns table and the callback invocation counter
 * match the caller's expectations.
 *
 * Parameters:
 *   max_pending
 *       Value written to SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS on the
 *       listener before any traffic is driven. Governs when the cap
 *       check short-circuits ahead of the callback.
 *
 *   allow_remaining
 *       Initial admission budget for the callback. Each callback
 *       invocation that returns 1 decrements this counter; once it
 *       reaches 0, subsequent invocations return 0. Pass a value
 *       comfortably larger than num_clients (e.g. 100) for "always
 *       allow"; pass 0 for "always deny"; pass 1..num_clients-1 for
 *       "admit the first N then deny the rest".
 *
 *   num_clients
 *       Number of distinct DTLS clients the helper creates and drives
 *       through cap_test_send_clienthello(). Must not exceed
 *       PENDING_CAP_TEST_CLIENTS (the compile-time size of the internal
 *       clients[] / client_fds[] arrays); the helper asserts this at
 *       runtime.
 *
 *   expected_pending
 *       Number of entries expected in the listener's pending_conns
 *       after all ClientHellos have been driven.
 *
 *   expected_calls
 *       Expected number of new_pending_cb_fn invocations. Interpretation
 *       depends on strict_cb_count.
 *
 *   strict_cb_count
 *       0 -> assert (call_count >= expected_calls); use this whenever
 *            the callback ever denies, because denied peers do not
 *            receive an HVR and their DTLS retransmit timer can produce
 *            extra callback invocations during the drain window.
 *       Non-zero -> assert (call_count == expected_calls); safe only
 *            when either (a) every callback invocation admits (HVR
 *            quiets the peer, no retransmits), or (b) the cap
 *            short-circuits ahead of the callback for excess peers.
 *
 * Returns 1 on success, 0 on any assertion failure. All resources
 * (clients, sockets, listener, contexts) are freed on both paths.
 */
static int run_new_pending_cb_scenario(uint64_t max_pending, int allow_remaining,
    int num_clients, int expected_pending,
    int expected_calls, int strict_cb_count)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *clients[PENDING_CAP_TEST_CLIENTS] = { NULL };
    int client_fds[PENDING_CAP_TEST_CLIENTS] = { -1, -1, -1, -1, -1 };
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1;
    int testresult = 0;
    int cb_arg_marker = 0;
    int i;

    if (!TEST_int_le(num_clients, PENDING_CAP_TEST_CLIENTS))
        return 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(),
            0, 0,
            &sctx, &cctx, cert, privkey)))
        goto err;

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;

    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, max_pending)))
        goto err;

    new_pending_cb_reset(sctx, &cb_arg_marker, allow_remaining);
    SSL_CTX_set_new_pending_conn_cb(sctx, new_pending_cb_fn, &cb_arg_marker);

    for (i = 0; i < num_clients; i++)
        if (!TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
                &clients[i], &client_fds[i])))
            goto err;

    /* Verify the number of pending connections matches expectation. */
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                            ((DTLS_LISTENER *)listener)->pending_conns),
            (size_t)expected_pending))
        goto err;

    /*
     * Verify the callback was invoked as expected.
     *
     * Strict counts are only meaningful when we know retransmits cannot
     * reach the callback (either because we sent an HVR to quiet the
     * client, or because the cap short-circuits ahead of the callback).
     * Otherwise assert only the lower bound.
     */
    if (strict_cb_count) {
        if (!TEST_int_eq(new_pending_cb_call_count, expected_calls))
            goto err;
    } else {
        if (!TEST_int_ge(new_pending_cb_call_count, expected_calls))
            goto err;
    }

    /* Verify ctx and arg were passed through correctly on every call. */
    if (!TEST_true(new_pending_cb_ctx_matched))
        goto err;
    if (!TEST_true(new_pending_cb_arg_matched))
        goto err;

    testresult = 1;

err:
    /* Clear callback so nothing else re-enters new_pending_cb_fn. */
    if (sctx != NULL)
        SSL_CTX_set_new_pending_conn_cb(sctx, NULL, NULL);

    for (i = 0; i < num_clients; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }

    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Scenario 1: Callback allows every connection; cap is high enough that it
 * never fires.
 *
 * Sends 3 ClientHellos, expects 3 pending connections registered, expects
 * the callback to have been invoked exactly 3 times (once per novel peer;
 * HVR keeps clients from retransmitting during the drain window).
 */
static int test_new_pending_cb_allow_all(void)
{
    return run_new_pending_cb_scenario(100, 100, 3, 3, 3, 1);
}

/*
 * Scenario 2: Callback rejects every connection; cap is high enough that it
 * never fires.
 *
 * Sends 3 ClientHellos, expects 0 pending connections registered, expects
 * the callback to have been invoked at least 3 times. On rejection no HVR
 * is sent, so the client's DTLS retransmit timer may re-fire the callback
 * during the drain window - we can only assert a lower bound.
 */
static int test_new_pending_cb_reject_all(void)
{
    return run_new_pending_cb_scenario(100, 0, 3, 0, 3, 0);
}

/*
 * Scenario 3: Cap set to LIMIT (3); callback always allows; 5 clients try to
 * connect.
 *
 * The cap is checked before the callback, so after the LIMIT-th pending
 * connection is registered the cap short-circuits subsequent packets and
 * the callback is not invoked for them (this holds even under retransmits).
 *
 * Expected:
 *   - exactly PENDING_CAP_TEST_LIMIT (3) pending connections registered
 *   - callback invoked exactly PENDING_CAP_TEST_LIMIT (3) times
 */
static int test_new_pending_cb_blocked_by_cap(void)
{
    return run_new_pending_cb_scenario(PENDING_CAP_TEST_LIMIT, 100,
        PENDING_CAP_TEST_CLIENTS,
        PENDING_CAP_TEST_LIMIT,
        PENDING_CAP_TEST_LIMIT, 1);
}

/*
 * Scenario 4: Cap set well above the client count; callback rejects every
 * connection.
 *
 * Verifies that callback-side rejection alone is sufficient to keep
 * pending_conns empty, even when the cap is not a factor. Sends 5
 * ClientHellos, expects 0 pending connections registered, expects the
 * callback to have been invoked at least 5 times (retransmits may inflate
 * the count - see scenario 2 for the rationale on the lower bound).
 */
static int test_new_pending_cb_all_denied_under_cap(void)
{
    return run_new_pending_cb_scenario(100, 0, PENDING_CAP_TEST_CLIENTS,
        0, PENDING_CAP_TEST_CLIENTS, 0);
}

/*
 * Scenario 5: Callback allows the first invocation and denies the rest.
 *
 * Verifies that the callback's return value is honored per-invocation
 * rather than cached from the first call. Sends 2 ClientHellos with a
 * high cap so the callback is always reached:
 *   - client 1: callback returns 1, pending connection is registered,
 *     an HVR is sent (so this client does not retransmit and re-enter
 *     the callback).
 *   - client 2: callback returns 0, connection is discarded silently;
 *     retransmits from client 2 may re-invoke the callback (all
 *     subsequent returns are also 0).
 *
 * Expected:
 *   - exactly 1 pending connection registered
 *   - callback invoked at least 2 times (lower-bound: retransmits from
 *     the denied client can inflate this)
 */
static int test_new_pending_cb_alternate(void)
{
    return run_new_pending_cb_scenario(100, 1, 2, 1, 2, 0);
}

/*
 * The two tests below need a listener with a notifier, which only exists
 * when the listener is created without SSL_LISTENER_FLAG_SINGLE_THREAD. In a
 * no-threads build that listener cannot be created at all, because the
 * condition variable it needs is unavailable.
 */
#if defined(OPENSSL_THREADS)
/*
 * Test that queueing a connection for accept signals the listener's notifier.
 *
 * A thread waiting in SSL_poll() for SSL_POLL_EVENT_IC is blocked on the
 * listener's network socket and on its notifier. Where another thread does the
 * demuxing, that socket does not necessarily become readable on the waiter's
 * behalf, so the notifier is what wakes it. Signalling is conditional on a
 * registered waiter, and the demux of a ClientHello and the push of the
 * completed connection onto the accept queue are separate steps of a tick, so
 * a waiter which registers between them is woken only by the push.
 *
 * The interleaving cannot be forced from outside the library, so this drives
 * its essential part on one thread: pumping the demux directly performs the
 * injection, the signal it raises is cleared, and the tick which follows can
 * only signal by way of the queue push.
 *
 * signalled_notifier is protected by the listener mutex in the library. This
 * test is single threaded throughout, so it reads the field directly without
 * holding the mutex.
 */
static int test_dtls_notifier_signalled_on_accept_queue_push(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL;
    BIO_ADDR *server_addr = NULL;
    DTLS_LISTENER *dl;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result = 0;
    int server_fd = -1, client_fd = -1;
    int in_blocking_section = 0;
    int abortctr, retc, err_code;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    /*
     * Multi-threaded mode (no SSL_LISTENER_FLAG_SINGLE_THREAD) so that the
     * listener has a notifier at all.
     */
    if (!TEST_true(create_udp_listener(sctx,
            0,
            &listener, &server_addr, &server_fd)))
        goto end;

    dl = (DTLS_LISTENER *)listener;
    if (!TEST_true(dl->have_notifier))
        goto end;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, &clientssl,
            &client_fd)))
        goto end;

    /* Pose as a thread waiting for readiness, so signalling is enabled. */
    ossl_dtls_listener_enter_blocking_section(listener);
    in_blocking_section = 1;

    /*
     * Drive the cookie exchange, splitting each round into its two halves so
     * that the two signalling opportunities can be told apart:
     *
     *   - demuxing a datagram to a connection's receive queue, which the
     *     packet handler has always signalled, and
     *   - completing a connection and pushing it onto the accept queue.
     *
     * Pumping the demux directly performs only the first. The signal it
     * raises is then cleared, so when the listener is next ticked the pump
     * finds nothing new and only the accept queue push can signal.
     *
     * There is no public API for that split: SSL_poll() and
     * SSL_accept_connection() both tick the listener, which does the two
     * together.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    SSL_set_connect_state(clientssl);
    for (abortctr = 0; abortctr < 200; abortctr++) {
        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            goto end;
        }

        ossl_dgram_demux_pump(dl->demux);

        ossl_dtls_listener_leave_blocking_section(listener);
        in_blocking_section = 0;
        if (!TEST_int_eq(dl->signalled_notifier, 0))
            goto end;
        ossl_dtls_listener_enter_blocking_section(listener);
        in_blocking_section = 1;

        /*
         * A zero timeout, so this ticks the listener and reads out the result
         * without ever blocking, and therefore without itself entering a
         * blocking section and clearing the signal we are watching for.
         */
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout,
                0, &poll_result)))
            goto end;

        if ((poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            break;

        /* Loopback delivery can lag and a lost datagram needs a retransmit */
        OSSL_sleep(10);
    }

    if (!TEST_size_t_gt(SSL_get_accept_connection_queue_len(listener), 0))
        goto end;

    /* The accept queue push must have woken any waiter. */
    if (!TEST_int_eq(dl->signalled_notifier, 1))
        goto end;

    testresult = 1;
end:
    if (in_blocking_section)
        ossl_dtls_listener_leave_blocking_section(listener);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that a blocking SSL_poll() on a listener enters a blocking section.
 *
 * The blocking section puts the notifier in the poll set, registers this
 * thread as a waiter so other threads signal it, and re-checks readiness after
 * registering. Several threads poll the one shared socket; a datagram wakes all
 * of them and one takes it, and that thread's tick can complete a pending
 * connection and push it onto the accept queue. A thread watching the socket
 * alone then sleeps with a connection on the queue.
 *
 * Entering a blocking section has no public observable. The last waiter out of
 * a blocking section drains a raised notifier signal, so this raises one
 * beforehand, polls briefly with nothing ready, and checks afterwards: drained
 * means a blocking section was entered and left.
 *
 * signalled_notifier is protected by the listener mutex in the library. This
 * test is single threaded throughout, so it reads and writes the field
 * directly without holding the mutex.
 *
 * Not covered: that the notifier in the poll set delivers a wakeup (only
 * timing separates that from sleeping out the timeout), and the re-check
 * after registering (readiness arriving between the readout and the
 * registration cannot be produced from a single thread).
 */
static int test_dtls_poll_listener_enters_blocking_section(void)
{
    SSL_CTX *sctx = NULL;
    SSL *listener = NULL;
    BIO_ADDR *server_addr = NULL;
    DTLS_LISTENER *dl;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result = 0;
    int server_fd = -1, nfd = -1;
    int testresult = 0;

    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method())))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, 0, &listener, &server_addr,
            &server_fd)))
        goto end;

    dl = (DTLS_LISTENER *)listener;
    if (!TEST_true(dl->have_notifier))
        goto end;

    /*
     * Raise the notifier as another thread reporting readiness would, which
     * means both writing to the notifier and recording that it is raised, as
     * dtls_listener_signal_notifier() does.
     */
    if (!TEST_true(ossl_rio_notifier_signal(&dl->notifier)))
        goto end;
    dl->signalled_notifier = 1;

    nfd = ossl_rio_notifier_as_fd(&dl->notifier);
    if (!TEST_int_ge(nfd, 0)
        || !TEST_int_gt(BIO_socket_ready(nfd, /*for_read=*/1), 0))
        goto end;

    /*
     * Poll with a short timeout. No client exists, so nothing is ever ready
     * and SSL_poll() must block, which is what drives the translation that
     * enters the blocking section.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 100000;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0,
            &poll_result)))
        goto end;

    if (!TEST_size_t_eq(poll_result, 0))
        goto end;

    /*
     * Leaving the blocking section must have drained the notifier. Check the
     * notifier itself and not only the flag recording its state, since it is
     * the notifier being readable that would spuriously wake a later waiter.
     */
    if (!TEST_int_eq(BIO_socket_ready(nfd, /*for_read=*/1), 0))
        goto end;

    if (!TEST_int_eq(dl->signalled_notifier, 0))
        goto end;

    if (!TEST_size_t_eq(dl->cur_blocking_waiters, 0))
        goto end;

    testresult = 1;
end:
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    return testresult;
}

#endif /* OPENSSL_THREADS */

#if defined(OPENSSL_THREADS)
/* Longer than the one-second SSL_poll() calls guarded by these helpers. */
static int poll_test_wait(CRYPTO_MUTEX *mutex, CRYPTO_CONDVAR *cv, int *flag)
{
    OSSL_TIME deadline = ossl_time_add(ossl_time_now(), ossl_seconds2time(5));
    int ok;

    ossl_crypto_mutex_lock(mutex);
    while (!*flag && ossl_time_compare(ossl_time_now(), deadline) < 0)
        ossl_crypto_condvar_wait_timeout(cv, mutex, deadline);
    ok = *flag;
    ossl_crypto_mutex_unlock(mutex);
    return ok;
}

struct poll_watchdog {
    CRYPTO_MUTEX *mutex;
    CRYPTO_CONDVAR *cv;
    int done;
};

static CRYPTO_THREAD_RETVAL poll_watchdog_worker(void *arg)
{
    struct poll_watchdog *w = arg;

    if (!poll_test_wait(w->mutex, w->cv, &w->done))
        OPENSSL_die("DTLS poll test is wedged", __FILE__, __LINE__);
    return 0;
}

static CRYPTO_THREAD *poll_watchdog_start(struct poll_watchdog *w)
{
    if (!TEST_ptr(w->mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(w->cv = ossl_crypto_condvar_new()))
        return NULL;
    return ossl_crypto_thread_native_start(poll_watchdog_worker, w, 1);
}

static void poll_watchdog_stop(struct poll_watchdog *w, CRYPTO_THREAD *thread)
{
    if (thread != NULL) {
        ossl_crypto_mutex_lock(w->mutex);
        w->done = 1;
        ossl_crypto_condvar_broadcast(w->cv);
        ossl_crypto_mutex_unlock(w->mutex);
        ossl_crypto_thread_native_join(thread, NULL);
        ossl_crypto_thread_native_clean(thread);
    }
    ossl_crypto_condvar_free(&w->cv);
    ossl_crypto_mutex_free(&w->mutex);
}

static int poll_signal_listener(SSL *listener)
{
    DTLS_LISTENER *dl = (DTLS_LISTENER *)listener;
    int ok;

    ossl_crypto_mutex_lock(dl->mutex);
    /* Match the production signal helper's registered-waiter precondition. */
    ok = TEST_size_t_gt(dl->cur_blocking_waiters, 0)
        && TEST_true(ossl_rio_notifier_signal(&dl->notifier));
    if (ok)
        dl->signalled_notifier = 1;
    ossl_crypto_mutex_unlock(dl->mutex);
    return ok;
}

/* A later notification must not extend a wait for a completed cycle. */
static int test_dtls_poll_notification_generation(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL;
    DTLS_LISTENER *dl;
    struct poll_watchdog watchdog = { 0 };
    CRYPTO_THREAD *thread = NULL;
    uint64_t generation, unused;
    int ok = 0;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_ptr(listener = SSL_new_listener(ctx, 0))
        || !TEST_ptr(thread = poll_watchdog_start(&watchdog)))
        goto end;

    dl = (DTLS_LISTENER *)listener;
    ossl_dtls_listener_enter_blocking_section(listener);
    ossl_dtls_listener_enter_blocking_section(listener);
    if (!poll_signal_listener(listener))
        goto end;

    if (!TEST_true(ossl_dtls_listener_deregister_blocking_section(listener,
            &generation))
        || !TEST_false(ossl_dtls_listener_deregister_blocking_section(listener,
            &unused))
        || !TEST_uint64_t_ne(dl->notify_generation, generation))
        goto end;

    ossl_dtls_listener_enter_blocking_section(listener);
    if (!poll_signal_listener(listener))
        goto end;
    ossl_dtls_listener_wait_for_notifier_clear(listener, generation);
    if (!TEST_true(dl->signalled_notifier)
        || !TEST_size_t_eq(dl->cur_blocking_waiters, 1))
        goto end;

    ossl_dtls_listener_leave_blocking_section(listener);
    ok = TEST_false(dl->signalled_notifier);
end:
    poll_watchdog_stop(&watchdog, thread);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    return ok;
}

struct poll_registration_test {
    DTLS_LISTENER *listener;
    int registered;
};

/* End injection at the last listener's post-registration readiness recheck. */
static long poll_registration_bio_cb(BIO *bio, int oper, const char *argp,
    size_t len, int cmd, long argl, int ret, size_t *processed)
{
    struct poll_registration_test *registration = (void *)BIO_get_callback_arg(bio);

    if (oper == (BIO_CB_CTRL | BIO_CB_RETURN) && cmd == BIO_CTRL_PENDING
        && registration->listener->cur_blocking_waiters != 0) {
        MFAIL_end();
        registration->registered = 1;
    }
    return ret;
}

/* Sweep allocation failures, including after an earlier listener registered. */
static int test_dtls_poll_registration_failure(void)
{
    SSL_CTX *ctx = NULL;
    SSL *listener[2] = { NULL, NULL };
    BIO_ADDR *addr[2] = { NULL, NULL };
    BIO *registration_bio = NULL;
    int fd[2] = { -1, -1 };
    SSL_POLL_ITEM items[2] = { 0 };
    struct timeval timeout = { 1, 0 };
    struct poll_registration_test registration = { 0 };
    size_t count = 0, failures = 0, i;
    /* An invariant failure must fail ADD_MFAIL_TEST even during injection. */
    int ret, result = -1;

    if (!TEST_ptr(ctx = SSL_CTX_new(DTLS_server_method())))
        goto end;
    for (i = 0; i < OSSL_NELEM(listener); ++i) {
        if (!create_udp_listener(ctx, 0, &listener[i], &addr[i], &fd[i]))
            goto end;
        items[i].desc = SSL_as_poll_descriptor(listener[i]);
        items[i].events = SSL_POLL_EVENT_IC;
    }

    registration.listener = (DTLS_LISTENER *)listener[1];
    registration_bio = SSL_get_rbio(listener[1]);
    BIO_set_callback_arg(registration_bio, (char *)&registration);
    BIO_set_callback_ex(registration_bio, poll_registration_bio_cb);
    /* R makes this item's post-registration recheck call BIO_pending(). */
    items[1].events = SSL_POLL_EVENT_R;

    /*
     * Sweep registration allocations without assuming their number or order.
     * A positive timeout exercises blocking translation. The BIO callback
     * ends injection once both listeners are registered, before the later
     * readout can allocate receive buffers or perform other event processing.
     */
    MFAIL_start();
    ret = SSL_poll(items, OSSL_NELEM(items), sizeof(items[0]), &timeout,
        SSL_POLL_FLAG_NO_HANDLE_EVENTS, &count);
    MFAIL_end();
    if (!TEST_int_eq(ret, mfail_was_triggered() ? 0 : 1)
        || !TEST_size_t_eq(count, ret ? 0 : 1))
        goto end;
    if (ret && !TEST_true(registration.registered))
        goto end;

    for (i = 0; i < OSSL_NELEM(listener); ++i) {
        DTLS_LISTENER *dl = (DTLS_LISTENER *)listener[i];

        /* The failed allocation's ordinal does not identify the failed item. */
        if (items[i].revents != 0) {
            if (!TEST_uint64_t_eq(items[i].revents, SSL_POLL_EVENT_F))
                goto end;
            ++failures;
        }
        if (!TEST_size_t_eq(dl->cur_blocking_waiters, 0)
            || !TEST_false(dl->signalled_notifier))
            goto end;
    }
    if (!TEST_size_t_eq(failures, count))
        goto end;

    /* The same objects must still be usable after the partial setup failure. */
    ERR_clear_error();
    timeout.tv_sec = 0;
    timeout.tv_usec = 10000;
    if (!TEST_true(SSL_poll(items, OSSL_NELEM(items), sizeof(items[0]),
            &timeout, 0, &count))
        || !TEST_size_t_eq(count, 0))
        goto end;
    result = ret;
end:
    MFAIL_end();
    if (registration_bio != NULL) {
        BIO_set_callback_ex(registration_bio, NULL);
        BIO_set_callback_arg(registration_bio, NULL);
    }
    for (i = 0; i < OSSL_NELEM(listener); ++i) {
        SSL_free(listener[i]);
        BIO_ADDR_free(addr[i]);
        if (fd[i] >= 0)
            BIO_closesocket(fd[i]);
    }
    SSL_CTX_free(ctx);
    return result;
}

enum poll_cleanup_topology {
    POLL_CLEANUP_DTLS_DTLS,
    POLL_CLEANUP_DTLS_QUIC,
    POLL_CLEANUP_QUIC_DTLS
};

enum poll_cleanup_exit {
    POLL_CLEANUP_AFTER_POLL,
    POLL_CLEANUP_READY,
    POLL_CLEANUP_TRANSLATION_FAILURE
};

static const struct {
    const char *name;
    enum poll_cleanup_topology topology;
    enum poll_cleanup_exit exit;
} poll_cleanup_cases[] = {
    { "DTLS/DTLS after poll", POLL_CLEANUP_DTLS_DTLS, POLL_CLEANUP_AFTER_POLL },
    { "DTLS/DTLS ready", POLL_CLEANUP_DTLS_DTLS, POLL_CLEANUP_READY },
    { "DTLS/DTLS translation failure", POLL_CLEANUP_DTLS_DTLS,
        POLL_CLEANUP_TRANSLATION_FAILURE },
    { "DTLS/QUIC after poll", POLL_CLEANUP_DTLS_QUIC, POLL_CLEANUP_AFTER_POLL },
    { "DTLS/QUIC ready", POLL_CLEANUP_DTLS_QUIC, POLL_CLEANUP_READY },
    { "DTLS/QUIC translation failure", POLL_CLEANUP_DTLS_QUIC,
        POLL_CLEANUP_TRANSLATION_FAILURE },
    { "QUIC/DTLS after poll", POLL_CLEANUP_QUIC_DTLS, POLL_CLEANUP_AFTER_POLL },
    { "QUIC/DTLS ready", POLL_CLEANUP_QUIC_DTLS, POLL_CLEANUP_READY },
    /* Guard against waiting on one protocol before deregistering the other. */
    { "QUIC/DTLS translation failure", POLL_CLEANUP_QUIC_DTLS,
        POLL_CLEANUP_TRANSLATION_FAILURE },
};

/* Protocol-specific fixture operations for the SSL_poll cleanup-order test. */
struct poll_cleanup_listener {
    SSL_CTX *ctx;
    SSL *ssl;
    BIO_ADDR *addr;
    int fd, registered;
    DTLS_LISTENER *dtls;
#ifndef OPENSSL_NO_QUIC
    QUIC_REACTOR *quic;
#endif
};

/* Create a listener and retain one external registration until the test ends. */
static int poll_cleanup_listener_init(struct poll_cleanup_listener *listener, int quic)
{
    if (quic) {
#ifdef OPENSSL_NO_QUIC
        return 0;
#else
        if (!TEST_ptr(listener->ctx = SSL_CTX_new(OSSL_QUIC_server_method()))
            || !TEST_true(SSL_CTX_set_domain_flags(listener->ctx,
                SSL_DOMAIN_FLAG_MULTI_THREAD | SSL_DOMAIN_FLAG_BLOCKING)))
            return 0;
#endif
    } else if (!TEST_ptr(listener->ctx = SSL_CTX_new(DTLS_server_method()))) {
        return 0;
    }
    if (!create_udp_listener(listener->ctx, 0, &listener->ssl, &listener->addr, &listener->fd))
        return 0;
#ifndef OPENSSL_NO_QUIC
    if (quic) {
        listener->quic = ossl_quic_port_get0_reactor(ossl_quic_listener_get_port(listener->ssl));
        ossl_crypto_mutex_lock(listener->quic->mutex);
        ossl_quic_reactor_enter_blocking_section(listener->quic);
        ossl_crypto_mutex_unlock(listener->quic->mutex);
    } else
#endif
    {
        listener->dtls = (DTLS_LISTENER *)listener->ssl;
        ossl_dtls_listener_enter_blocking_section(listener->ssl);
    }
    listener->registered = 1;
    return 1;
}

static size_t poll_cleanup_listener_waiters(struct poll_cleanup_listener *listener)
{
    size_t waiters = 0;

    if (listener->dtls != NULL) {
        ossl_crypto_mutex_lock(listener->dtls->mutex);
        waiters = listener->dtls->cur_blocking_waiters;
        ossl_crypto_mutex_unlock(listener->dtls->mutex);
    }
#ifndef OPENSSL_NO_QUIC
    else {
        ossl_crypto_mutex_lock(listener->quic->mutex);
        waiters = listener->quic->cur_blocking_waiters;
        ossl_crypto_mutex_unlock(listener->quic->mutex);
    }
#endif
    return waiters;
}

static int poll_cleanup_listener_signal(struct poll_cleanup_listener *listener)
{
    int ok = 0;

    if (listener->dtls != NULL)
        return poll_signal_listener(listener->ssl);
#ifndef OPENSSL_NO_QUIC
    ossl_crypto_mutex_lock(listener->quic->mutex);
    ok = TEST_size_t_gt(listener->quic->cur_blocking_waiters, 0)
        && TEST_true(ossl_rio_notifier_signal(&listener->quic->notifier));
    if (ok)
        listener->quic->signalled_notifier = 1;
    ossl_crypto_mutex_unlock(listener->quic->mutex);
#endif
    return ok;
}

/* Release the fixture's registration without waiting for the poll worker. */
static void poll_cleanup_listener_deregister(struct poll_cleanup_listener *listener)
{
    uint64_t generation;

    if (!listener->registered)
        return;
    if (listener->dtls != NULL)
        ossl_dtls_listener_deregister_blocking_section(listener->ssl, &generation);
#ifndef OPENSSL_NO_QUIC
    else {
        ossl_crypto_mutex_lock(listener->quic->mutex);
        ossl_quic_reactor_deregister_blocking_section(listener->quic, &generation);
        ossl_crypto_mutex_unlock(listener->quic->mutex);
    }
#endif
    listener->registered = 0;
}

/* Called after joining the worker, including on partial setup failures. */
static int poll_cleanup_listener_finish(struct poll_cleanup_listener *listener)
{
    int ok = 1;

    if (listener->dtls != NULL)
        ok = TEST_size_t_eq(listener->dtls->cur_blocking_waiters, 0)
            && TEST_false(listener->dtls->signalled_notifier);
#ifndef OPENSSL_NO_QUIC
    if (listener->quic != NULL)
        ok = TEST_size_t_eq(listener->quic->cur_blocking_waiters, 0)
            && TEST_false(listener->quic->signalled_notifier);
#endif
    if (listener->ssl != NULL) {
        BIO_set_callback_ex(SSL_get_rbio(listener->ssl), NULL);
        BIO_set_callback_arg(SSL_get_rbio(listener->ssl), NULL);
    }
    SSL_free(listener->ssl);
    BIO_ADDR_free(listener->addr);
    if (listener->fd >= 0)
        BIO_closesocket(listener->fd);
    SSL_CTX_free(listener->ctx);
    return ok;
}

struct poll_cleanup_test {
    CRYPTO_MUTEX *mutex;
    CRYPTO_CONDVAR *cv;
    struct poll_cleanup_listener *listeners;
    enum poll_cleanup_exit exit;
    int arrived, release, done, ret;
    size_t count;
    SSL_POLL_ITEM items[3];
};

/*
 * The repeated DTLS item supplies a descriptor lookup after both listeners
 * registered. Pause at that state, without counting earlier BIO lookups.
 */
static long poll_cleanup_bio_cb(BIO *bio, int oper, const char *argp,
    size_t len, int cmd, long argl, int ret, size_t *processed)
{
    struct poll_cleanup_test *t = (void *)BIO_get_callback_arg(bio);

    if (oper != (BIO_CB_CTRL | BIO_CB_RETURN))
        return ret;
    if (cmd == BIO_CTRL_GET_RPOLL_DESCRIPTOR && !t->arrived
        && poll_cleanup_listener_waiters(&t->listeners[0]) == 2
        && poll_cleanup_listener_waiters(&t->listeners[1]) == 2) {
        ossl_crypto_mutex_lock(t->mutex);
        t->arrived = 1;
        ossl_crypto_condvar_broadcast(t->cv);
        while (!t->release)
            ossl_crypto_condvar_wait(t->cv, t->mutex);
        ossl_crypto_mutex_unlock(t->mutex);
        if (t->exit == POLL_CLEANUP_TRANSLATION_FAILURE)
            return 0; /* Translation failure after earlier registrations. */
    }
    if (cmd == BIO_CTRL_PENDING && t->arrived && t->exit == POLL_CLEANUP_READY)
        return 1; /* Readiness discovered by the post-registration recheck. */
    return ret;
}

static CRYPTO_THREAD_RETVAL poll_cleanup_worker(void *arg)
{
    struct poll_cleanup_test *t = arg;
    const struct timeval timeout = { 1, 0 };

    t->ret = SSL_poll(t->items, OSSL_NELEM(t->items), sizeof(t->items[0]),
        &timeout, SSL_POLL_FLAG_NO_HANDLE_EVENTS, &t->count);
    ERR_clear_error();
    ossl_crypto_mutex_lock(t->mutex);
    t->done = 1;
    ossl_crypto_condvar_broadcast(t->cv);
    ossl_crypto_mutex_unlock(t->mutex);
    return 0;
}

/*
 * SSL_poll must release all its registrations before waiting on any notifier,
 * including when the poll set spans DTLS and QUIC. Retain one external
 * registration on each listener to hold the notification cycles open, then
 * verify that the real SSL_poll worker releases its registrations on both.
 * Only then release the external registrations and check the public result.
 *
 * The repeated DTLS item lets the BIO callback select the translation exit;
 * all protocol-specific setup and observation is confined to the fixture above.
 */
static int test_dtls_poll_cleanup_order(int idx)
{
    struct poll_cleanup_listener listener[2] = { { .fd = -1 }, { .fd = -1 } };
    struct poll_cleanup_test t = { 0 };
    CRYPTO_THREAD *thread = NULL;
    OSSL_TIME deadline;
    enum poll_cleanup_topology topology = poll_cleanup_cases[idx].topology;
    size_t i, remaining[2] = { 0, 0 };
    size_t repeated_listener = topology == POLL_CLEANUP_QUIC_DTLS ? 1 : 0;
    uint64_t expected_revents = 0;
    int ok = 0;

    TEST_note("poll cleanup: %s", poll_cleanup_cases[idx].name);
#ifdef OPENSSL_NO_QUIC
    if (topology != POLL_CLEANUP_DTLS_DTLS)
        return TEST_skip("QUIC disabled");
#endif
    t.listeners = listener;
    t.exit = poll_cleanup_cases[idx].exit;
    switch (t.exit) {
    case POLL_CLEANUP_AFTER_POLL:
        break;
    case POLL_CLEANUP_READY:
        expected_revents = SSL_POLL_EVENT_R;
        break;
    case POLL_CLEANUP_TRANSLATION_FAILURE:
        expected_revents = SSL_POLL_EVENT_F;
        break;
    }

    /* Each fixture holds an external registration until the end label. */
    if (!TEST_ptr(t.mutex = ossl_crypto_mutex_new())
        || !TEST_ptr(t.cv = ossl_crypto_condvar_new())
        || !poll_cleanup_listener_init(&listener[0],
            topology == POLL_CLEANUP_QUIC_DTLS)
        || !poll_cleanup_listener_init(&listener[1],
            topology == POLL_CLEANUP_DTLS_QUIC))
        goto end;

    for (i = 0; i < OSSL_NELEM(listener); ++i) {
        t.items[i].desc = SSL_as_poll_descriptor(listener[i].ssl);
        t.items[i].events = SSL_POLL_EVENT_IC;
    }
    t.items[2].desc = SSL_as_poll_descriptor(listener[repeated_listener].ssl);
    t.items[2].events = SSL_POLL_EVENT_R;
    BIO_set_callback_arg(SSL_get_rbio(listener[repeated_listener].ssl), (char *)&t);
    BIO_set_callback_ex(SSL_get_rbio(listener[repeated_listener].ssl),
        poll_cleanup_bio_cb);
    if (!TEST_ptr(thread = ossl_crypto_thread_native_start(poll_cleanup_worker, &t, 1))
        || !TEST_true(poll_test_wait(t.mutex, t.cv, &t.arrived)))
        goto end;

    /* The paused worker owns one registration on each listener as well. */
    for (i = 0; i < OSSL_NELEM(listener); ++i) {
        if (!TEST_size_t_eq(poll_cleanup_listener_waiters(&listener[i]), 2)
            || !poll_cleanup_listener_signal(&listener[i]))
            goto end;
    }
    ossl_crypto_mutex_lock(t.mutex);
    t.release = 1;
    ossl_crypto_condvar_broadcast(t.cv);
    ossl_crypto_mutex_unlock(t.mutex);

    /* Both worker registrations must go while both external ones remain. */
    deadline = ossl_time_add(ossl_time_now(), ossl_seconds2time(5));
    do {
        for (i = 0; i < OSSL_NELEM(listener); ++i)
            remaining[i] = poll_cleanup_listener_waiters(&listener[i]);
        if (remaining[0] == 1 && remaining[1] == 1)
            break;
        OSSL_sleep(1);
    } while (ossl_time_compare(ossl_time_now(), deadline) < 0);
    ok = TEST_size_t_eq(remaining[0], 1) && TEST_size_t_eq(remaining[1], 1);
end:
    /*
     * Release the worker if an early failure skipped the normal release above.
     * On the normal path, t.release is already set.
     */
    if (t.mutex != NULL) {
        ossl_crypto_mutex_lock(t.mutex);
        t.release = 1;
        if (t.cv != NULL)
            ossl_crypto_condvar_broadcast(t.cv);
        ossl_crypto_mutex_unlock(t.mutex);
    }
    for (i = 0; i < OSSL_NELEM(listener); ++i)
        poll_cleanup_listener_deregister(&listener[i]);
    if (thread != NULL) {
        if (!poll_test_wait(t.mutex, t.cv, &t.done))
            OPENSSL_die("DTLS poll cleanup worker is wedged", __FILE__, __LINE__);
        ossl_crypto_thread_native_join(thread, NULL);
        ossl_crypto_thread_native_clean(thread);
        if (!TEST_int_eq(t.ret, t.exit != POLL_CLEANUP_TRANSLATION_FAILURE)
            || !TEST_size_t_eq(t.count, expected_revents != 0 ? 1 : 0)
            || !TEST_uint64_t_eq(t.items[2].revents, expected_revents))
            ok = 0;
    }
    for (i = 0; i < OSSL_NELEM(listener); ++i)
        if (!poll_cleanup_listener_finish(&listener[i]))
            ok = 0;
    ossl_crypto_condvar_free(&t.cv);
    ossl_crypto_mutex_free(&t.mutex);
    return ok;
}
#endif

static unsigned int short_timer_cb_count;

/* Force a short retransmission timeout and count how often it is consulted. */
static unsigned int short_timer_cb(SSL *s, unsigned int timer_us)
{
    ++short_timer_cb_count;
    return 50000; /* 50ms */
}

/*
 * Force a retransmission timeout short enough that it is always already
 * expired, so the timeout can be driven repeatedly without waiting. Anything
 * at or below 15ms is treated as expired by dtls1_get_timeout().
 */
static unsigned int tiny_timer_cb(SSL *s, unsigned int timer_us)
{
    return 1000; /* 1ms */
}

/*
 * Test that the DTLS retransmission timer is stopped once the connection gives
 * up retransmitting.
 *
 * dtls1_handle_timeout() fails the connection after DTLS1_TMO_ALERT_COUNT
 * unanswered retransmissions. It must not leave the timer armed in the past
 * when it does: nothing will re-arm or clear it afterwards, so every later
 * query reports the timeout as due immediately, and any caller which waits on
 * it spins instead of sleeping - whether that is an application using
 * DTLSv1_get_timeout() with select(), or SSL_poll() bounding its own wait.
 */
static int test_dtls_timer_stopped_when_retransmits_exhausted(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    struct timeval timer_left;
    int is_infinite = 0;
    int retc, rets;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    DTLS_set_timer_cb(serverssl, tiny_timer_cb);

    retc = SSL_connect(clientssl);
    if (!TEST_int_le(retc, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, retc), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * With a timeout this short the server's timer is expired on every read
     * attempt, so the accept retransmits until the budget runs out and fails
     * the connection by itself. The client is never fed, so nothing is ever
     * acknowledged.
     *
     * The retransmissions happen in dtls1_read_bytes(), which calls
     * dtls1_handle_timeout() and, when it reports that it retransmitted, goes
     * back to its start label to try the read again.
     */
    rets = SSL_accept(serverssl);
    if (!TEST_int_le(rets, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, rets), SSL_ERROR_SSL))
        goto end;

    /* The timer must not have been left armed in the past. */
    if (!TEST_true(SSL_get_event_timeout(serverssl, &timer_left, &is_infinite))
        || !TEST_true(is_infinite))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test that a blocking SSL_poll() on a DTLS connection honours the
 * retransmission timer.
 *
 * SSL_poll() bounds its wait by the per-object event timeout so that timer
 * driven work is not delayed. For a DTLS connection that timeout is the
 * handshake retransmission timer: if it is ignored, a poll with a long user
 * timeout sleeps straight through the point at which the flight should have
 * been resent, and if the peer had lost that flight neither side progresses.
 *
 * This does not time the wait. The retransmission timeout is forced down to
 * 50ms and the poll is given much longer, so a correct implementation must
 * wake and retransmit at least once before the poll deadline; an
 * implementation which ignores the timer retransmits not at all.
 */
static int test_dtls_poll_conn_honours_retransmit_timer(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout, timer_left;
    size_t poll_result = 0;
    int is_infinite = 0;
    int retc, rets, err_code;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;

    /*
     * Install the short timeout before the server sends anything, so that it
     * is picked up when the retransmission timer is first started.
     */
    DTLS_set_timer_cb(serverssl, short_timer_cb);

    /*
     * Drive just far enough for the server to send its first flight and start
     * its retransmission timer. The client is then left alone, so the flight
     * stays unacknowledged for the duration of the poll.
     */
    retc = SSL_connect(clientssl);
    if (!TEST_int_le(retc, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, retc), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The server consumes the ClientHello, sends its flight and then waits for
     * the client, so this does not complete the handshake.
     */
    rets = SSL_accept(serverssl);
    if (!TEST_int_le(rets, 0))
        goto end;

    err_code = SSL_get_error(serverssl, rets);
    if (!TEST_true(err_code == SSL_ERROR_WANT_READ
            || err_code == SSL_ERROR_WANT_WRITE))
        goto end;

    /*
     * Assert the precondition through the same call SSL_poll() uses to compute
     * its deadline: a running timer is reported as a finite timeout.
     */
    if (!TEST_true(SSL_get_event_timeout(serverssl, &timer_left, &is_infinite))
        || !TEST_false(is_infinite))
        goto end;

    short_timer_cb_count = 0;

    /*
     * Nothing will arrive for this connection during the poll, so it runs to
     * its deadline. Along the way the retransmission timer must expire and be
     * serviced, which re-arms the timer via the callback.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = serverssl;
    poll_item.events = SSL_POLL_EVENT_R;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 500000;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0,
            &poll_result)))
        goto end;

    if (!TEST_uint_gt(short_timer_cb_count, 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Drive a client's ClientHello, and any cookie exchange, at the listener until
 * a connection is sitting on its accept queue, without accepting it.
 *
 * Returns 1 on success, 0 on failure.
 */
static int drive_until_connection_queued(SSL *listener, SSL *clientssl)
{
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result = 0;
    int abortctr, retc, err_code;

    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    SSL_set_connect_state(clientssl);

    for (abortctr = 0; abortctr < 200; abortctr++) {
        retc = SSL_connect(clientssl);
        err_code = SSL_get_error(clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            return 0;
        }

        /* A zero timeout, so this ticks the listener without ever waiting. */
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout,
                0, &poll_result)))
            return 0;

        if ((poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            return 1;

        /* Loopback delivery can lag and a lost datagram needs a retransmit */
        OSSL_sleep(10);
    }

    TEST_error("cookie exchange loop did not converge");
    return 0;
}

#ifndef OPENSSL_NO_DTLS1_2
static CRYPTO_malloc_fn ssl_clear_malloc;
static CRYPTO_realloc_fn ssl_clear_realloc;
static int ssl_clear_oom_active;

/*
 * Preserve MFAIL's first-failure selection, then keep normal allocations
 * failing until SSL_clear() returns. Error/debug allocations use a NULL file
 * and remain available for reporting the original failure.
 */
static void *ssl_clear_oom_malloc(size_t num, const char *file, int line)
{
    if (ssl_clear_oom_active && num > 0 && file != NULL
        && mfail_was_triggered())
        return NULL;
    return ssl_clear_malloc(num, file, line);
}

static void *ssl_clear_oom_realloc(void *ptr, size_t num,
    const char *file, int line)
{
    if (ssl_clear_oom_active && num > 0 && file != NULL
        && mfail_was_triggered())
        return NULL;
    return ssl_clear_realloc(ptr, num, file, line);
}

/*
 * A failed replacement of the DTLS state must not leave a listener entry.
 * idx == 0 injects a single failure; idx == 1 keeps allocations failing
 * through reset cleanup, including any allocation needed to unregister.
 */
static int test_dtls_listener_ssl_clear_mfail(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    SSL_CONNECTION *sc;
    DTLS_LISTENER *dl = NULL;
    DGRAM_URXE probe = { 0 };
    CRYPTO_free_fn saved_free = NULL;
    int wrapped = 0, ret;
    /* Invariant failures must fail even when an allocation was injected. */
    int testresult = -1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !drive_until_connection_queued(listener, clientssl)
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(sc->d1)
        || !TEST_ptr_eq(sc->d1->listener, listener)
        || !TEST_ptr(sc->d1->rx)
        || !TEST_ptr_eq(sc->listener_rx, sc->d1->rx)
        || !TEST_ptr_ne(serverssl->method, serverssl->defltmeth))
        goto end;

    dl = (DTLS_LISTENER *)listener;
    probe.peer = sc->d1->peer_addr;
    if (!TEST_int_eq(BIO_ADDR_family(&probe.peer), AF_INET)
        || !TEST_ptr_eq(ossl_dtls_listener_find_established_conn(dl, &probe),
            serverssl)
        || !TEST_size_t_eq(
            ossl_dgram_conn_lookup_num_items(dl->established_conns), 1))
        goto end;

    /* Wrap only the installed MFAIL allocator, never the default allocator. */
    if (idx == 1 && mfail_is_installed()) {
        CRYPTO_get_mem_functions(&ssl_clear_malloc, &ssl_clear_realloc,
            &saved_free);
        if (!TEST_true(CRYPTO_set_mem_functions(ssl_clear_oom_malloc,
                ssl_clear_oom_realloc, saved_free)))
            goto end;
        wrapped = 1;
    }

    /* Only the reset is subject to allocation-failure injection. */
    ssl_clear_oom_active = wrapped;
    MFAIL_start();
    ret = SSL_clear(serverssl);
    MFAIL_end();
    ssl_clear_oom_active = 0;
    if (wrapped) {
        if (!TEST_true(CRYPTO_set_mem_functions(ssl_clear_malloc,
                ssl_clear_realloc, saved_free)))
            goto end;
        wrapped = 0;
    }
    ERR_clear_error();

    if (!TEST_ptr_eq(serverssl->method, serverssl->defltmeth)
        || (ret == 0 && !TEST_true(mfail_was_triggered())))
        goto end;

    if (ret == 0 && (sc->d1 == NULL || sc->d1->listener == NULL)) {
        /*
         * ssl_init failed before restoring the listener association. Check
         * the saved peer while the SSL is still alive: freeing it first would
         * turn a stale registration into a dangling pointer.
         */
        if (!TEST_ptr_null(sc->listener_rx)
            || !TEST_size_t_eq(
                ossl_dgram_conn_lookup_num_items(dl->established_conns), 0)
            || !TEST_ptr_null(
                ossl_dtls_listener_find_established_conn(dl, &probe)))
            goto end;
    } else {
        /*
         * A successful reset, or a failure after ssl_init restored the
         * association, must preserve the connection's registration.
         */
        if (!TEST_ptr(sc->d1)
            || !TEST_ptr_eq(sc->d1->listener, listener)
            || !TEST_ptr(sc->d1->rx)
            || !TEST_ptr_eq(sc->listener_rx, sc->d1->rx)
            || !TEST_size_t_eq(
                ossl_dgram_conn_lookup_num_items(dl->established_conns), 1)
            || !TEST_ptr_eq(
                ossl_dtls_listener_find_established_conn(dl, &probe), serverssl))
            goto end;
    }

    testresult = 1;
end:
    ssl_clear_oom_active = 0;
    MFAIL_end();
    if (wrapped
        && !TEST_true(CRYPTO_set_mem_functions(ssl_clear_malloc,
            ssl_clear_realloc, saved_free)))
        testresult = -1;
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    ERR_clear_error();
    return testresult;
}

/*
 * Regression test: a connection is registered under the peer address its
 * ClientHello came from, through a link it owns. Freeing it after the
 * application changed its peer address (idx 0 clears it, idx 1 moves it) must
 * still unlink it, or the table keeps pointing into freed memory.
 */
static int test_dtls_listener_free_after_peer_change(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    SSL_CONNECTION *sc;
    DTLS_LISTENER *dl;
    DGRAM_URXE probe = { 0 };
    BIO_ADDR other;
    struct in_addr ina;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !drive_until_connection_queued(listener, clientssl)
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(sc->d1))
        goto end;

    dl = (DTLS_LISTENER *)listener;
    probe.peer = sc->d1->peer_addr;
    if (!TEST_size_t_eq(
            ossl_dgram_conn_lookup_num_items(dl->established_conns), 1)
        || !TEST_ptr_eq(ossl_dtls_listener_find_established_conn(dl, &probe),
            serverssl))
        goto end;

    if (idx == 0) {
        if (!TEST_true(SSL_set1_initial_peer_addr(serverssl, NULL)))
            goto end;
    } else {
        ina.s_addr = htonl(INADDR_LOOPBACK);
        if (!TEST_true(BIO_ADDR_rawmake(&other, AF_INET, &ina, sizeof(ina),
                htons(9999)))
            || !TEST_true(SSL_set1_initial_peer_addr(serverssl, &other)))
            goto end;
    }

    SSL_free(serverssl);
    serverssl = NULL;

    if (!TEST_size_t_eq(
            ossl_dgram_conn_lookup_num_items(dl->established_conns), 0)
        || !TEST_ptr_null(ossl_dtls_listener_find_established_conn(dl, &probe)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static BIO_ADDR peer_change_pending_addr;

static int peer_change_pending_cb(SSL_CTX *ctx, SSL *new_ssl, void *arg)
{
    return SSL_set1_initial_peer_addr(new_ssl, &peer_change_pending_addr);
}

/*
 * Regression test: a new_pending_conn_cb() that gives the pending connection
 * another peer address. The connection was registered in pending_conns under
 * the address its ClientHello came from, so promoting it to established must
 * unlink it through its node rather than by its current address, or it is
 * freed while still linked in pending_conns.
 */
static int test_dtls_listener_promote_after_peer_change(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    SSL_CONNECTION *sc;
    DTLS_LISTENER *dl;
    DGRAM_URXE probe = { 0 };
    struct in_addr ina;
    int testresult = 0;

    ina.s_addr = htonl(INADDR_LOOPBACK);
    if (!TEST_true(BIO_ADDR_rawmake(&peer_change_pending_addr, AF_INET, &ina,
            sizeof(ina), htons(9999)))
        || !TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_new_pending_conn_cb(sctx, peer_change_pending_cb, NULL);

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !drive_until_connection_queued(listener, clientssl))
        goto end;

    dl = (DTLS_LISTENER *)listener;
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns), 0)
        || !TEST_size_t_eq(
            ossl_dgram_conn_lookup_num_items(dl->established_conns), 1)
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(sc->d1))
        goto end;

    /* It is registered under the address the callback gave it. */
    probe.peer = sc->d1->peer_addr;
    if (!TEST_int_eq(BIO_ADDR_rawport(&probe.peer), htons(9999))
        || !TEST_ptr_eq(ossl_dtls_listener_find_established_conn(dl, &probe),
            serverssl))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif

struct poll_ticks_count {
    int reads; /* of the network */
    int descriptors; /* asked for: one for each item, before each wait */
};

/* Counts what is done with a listener's BIO */
static long poll_ticks_bio_cb(BIO *bio, int oper, const char *argp, size_t len,
    int cmd, long argl, int ret, size_t *processed)
{
    struct poll_ticks_count *n = (void *)BIO_get_callback_arg(bio);

    if (oper == BIO_CB_RECVMMSG)
        ++n->reads;
    else if (oper == BIO_CB_CTRL && cmd == BIO_CTRL_GET_RPOLL_DESCRIPTOR)
        ++n->descriptors;
    return ret;
}

#define POLL_TICKS_CONNS 3

/*
 * SSL_poll() reads the network once for all the connections of a listener, not
 * once for each: once when it looks for events and once more before each wait,
 * of which there are none with idx 0 and 2, and any number with idx 1 and 3.
 * That one read finds the datagram for the last of the connections. The
 * listener itself is the last item as well with idx 2 and 3, and adds no read.
 */
static int test_dtls_poll_one_tick_per_listener(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL;
    SSL *client[POLL_TICKS_CONNS] = { NULL }, *server[POLL_TICKS_CONNS] = { NULL };
    BIO_ADDR *addr = NULL;
    BIO *rbio = NULL;
    SSL_POLL_ITEM items[POLL_TICKS_CONNS + 1] = { 0 };
    struct timeval timeout;
    int server_fd = -1, client_fd[POLL_TICKS_CONNS] = { -1, -1, -1 };
    struct poll_ticks_count n = { 0, 0 };
    int nitems = POLL_TICKS_CONNS + (idx >= 2 ? 1 : 0);
    int wait = idx % 2, waits, testresult = 0;
    size_t i, count, written;
    char buf[4];

#ifdef OPENSSL_NO_DTLS1_2
    return TEST_skip("DTLS 1.2 disabled");
#endif
    /* DTLS 1.2 has no post-handshake ACKs to make the connections readable. */
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION, &sctx,
            &cctx, cert, privkey))
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &addr, &server_fd)))
        goto end;
    for (i = 0; i < POLL_TICKS_CONNS; i++) {
        if (!TEST_true(create_dtls_client_for_addr(cctx, addr, &client[i],
                &client_fd[i]))
            || !TEST_true(drive_until_connection_queued(listener, client[i]))
            || !TEST_ptr(server[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_true(create_ssl_connection(server[i], client[i],
                SSL_ERROR_NONE)))
            goto end;
        items[i].desc = SSL_as_poll_descriptor(server[i]);
        items[i].events = SSL_POLL_EVENT_R;
    }
    items[POLL_TICKS_CONNS].desc = SSL_as_poll_descriptor(listener);
    items[POLL_TICKS_CONNS].events = SSL_POLL_EVENT_IC;

    rbio = SSL_get_rbio(listener);
    BIO_set_callback_arg(rbio, (char *)&n);
    BIO_set_callback_ex(rbio, poll_ticks_bio_cb);

    /* Nothing is ready, so a call that waits does so for its full timeout */
    timeout.tv_sec = 0;
    timeout.tv_usec = wait ? 20000 : 0;
    if (!TEST_true(SSL_poll(items, nitems, sizeof(items[0]), &timeout, 0,
            &count))
        || !TEST_size_t_eq(count, 0)
        || !TEST_int_eq(n.descriptors % nitems, 0))
        goto end;
    waits = n.descriptors / nitems;
    if (!(wait ? TEST_int_gt(waits, 0) : TEST_int_eq(waits, 0))
        || !TEST_int_eq(n.reads, 2 * waits + 1))
        goto end;

    /* The read made for the first connection serves the last one */
    if (!TEST_true(SSL_write_ex(client[POLL_TICKS_CONNS - 1], "data", 4,
            &written))
        || !TEST_int_gt(BIO_socket_wait(server_fd, 1, time(NULL) + 5), 0))
        goto end;
    n.reads = 0;
    if (!TEST_true(SSL_poll(items, nitems, sizeof(items[0]), &timeout, 0,
            &count))
        || !TEST_size_t_eq(count, 1)
        || !TEST_uint64_t_eq(items[POLL_TICKS_CONNS - 1].revents,
            SSL_POLL_EVENT_R)
        || !TEST_int_eq(n.reads, 1)
        || !TEST_true(SSL_read_ex(server[POLL_TICKS_CONNS - 1], buf,
            sizeof(buf), &count))
        || !TEST_mem_eq(buf, count, "data", 4))
        goto end;

    testresult = 1;
end:
    if (rbio != NULL) {
        BIO_set_callback_ex(rbio, NULL);
        BIO_set_callback_arg(rbio, NULL);
    }
    for (i = 0; i < POLL_TICKS_CONNS; i++) {
        SSL_free(server[i]);
        SSL_free(client[i]);
        if (client_fd[i] >= 0)
            BIO_closesocket(client_fd[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#if defined(OPENSSL_THREADS)
struct poll_shared_listener_signal {
    SSL *listener;
    int descriptors, signalled;
};

/*
 * For two connections, the second descriptor lookup follows both registration
 * attempts; for repeated listeners it follows the first registration.
 * Signal at that point to model another thread producing readiness, without
 * relying on scheduling or signalling a listener with no registered waiter.
 */
static long poll_shared_listener_bio_cb(BIO *bio, int oper, const char *argp,
    size_t len, int cmd, long argl, int ret, size_t *processed)
{
    struct poll_shared_listener_signal *s = (void *)BIO_get_callback_arg(bio);

    if (oper == (BIO_CB_CTRL | BIO_CB_RETURN)
        && cmd == BIO_CTRL_GET_RPOLL_DESCRIPTOR && ++s->descriptors == 2)
        s->signalled = poll_signal_listener(s->listener);
    return ret;
}

/*
 * Poll a listener and a connection, two connections, or repeated listener
 * items. In modes 0 and 2 a datagram for S1 is demuxed by S0's translator
 * after the listener registers, naturally signalling the notifier. Mode 2
 * also polls S1, so finding its data aborts translation. Modes 1 and 3 use
 * the BIO callback to signal after registration. Run each with the notifier
 * enabled and with SINGLE_THREAD as a control. The watchdog never operates
 * on SSL objects: the natural trigger needs only one thread using DTLS.
 */
static int test_dtls_poll_shared_listener(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client[2] = { NULL, NULL };
    SSL *server[2] = { NULL, NULL };
    BIO_ADDR *addr = NULL;
    BIO *signal_bio = NULL;
    int server_fd = -1, client_fd[2] = { -1, -1 };
    SSL_POLL_ITEM items[3] = { 0 };
    struct timeval timeout = { 1, 0 };
    DTLS_LISTENER *dl;
    struct poll_shared_listener_signal signal = { 0 };
    struct poll_watchdog watchdog = { 0 };
    CRYPTO_THREAD *thread = NULL;
    uint64_t generation;
    size_t count, written, nitems = 2, i;
    char buf[4];
    int single_thread = idx / 4, mode = idx % 4, ok = 0;

#ifdef OPENSSL_NO_DTLS1_2
    return TEST_skip("DTLS 1.2 disabled");
#endif
    /* DTLS 1.2 has no post-handshake ACKs to make the connections readable. */
    if (!create_ssl_ctx_pair(NULL, DTLS_server_method(), DTLS_client_method(),
            DTLS1_2_VERSION, DTLS1_2_VERSION, &sctx, &cctx, cert, privkey)
        || !create_udp_listener(sctx,
            single_thread ? SSL_LISTENER_FLAG_SINGLE_THREAD : 0,
            &listener, &addr, &server_fd))
        goto end;
    dl = (DTLS_LISTENER *)listener;
    for (i = 0; i < OSSL_NELEM(client); ++i) {
        if (!create_dtls_client_for_addr(cctx, addr, &client[i], &client_fd[i])
            || !drive_until_connection_queued(listener, client[i])
            || !TEST_ptr(server[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_true(create_ssl_connection(server[i], client[i], SSL_ERROR_NONE)))
            goto end;
    }

    items[0].desc = SSL_as_poll_descriptor(mode == 1 ? server[0] : listener);
    items[0].events = mode == 1 ? SSL_POLL_EVENT_R : SSL_POLL_EVENT_IC;
    items[1].desc = SSL_as_poll_descriptor(mode == 3 ? listener : server[mode == 1]);
    items[1].events = mode == 3 ? SSL_POLL_EVENT_IC : SSL_POLL_EVENT_R;
    if (mode == 2) {
        items[2].desc = SSL_as_poll_descriptor(server[1]);
        items[2].events = SSL_POLL_EVENT_R;
        nitems = 3;
    }
    if (mode == 0 || mode == 2) {
        if (!TEST_true(SSL_write_ex(client[1], "data", 4, &written))
            || !TEST_int_gt(BIO_socket_wait(server_fd, 1, time(NULL) + 5), 0))
            goto end;
    }

    if (!TEST_size_t_eq(dl->cur_blocking_waiters, 0)
        || !TEST_false(dl->signalled_notifier))
        goto end;
    generation = dl->notify_generation;
    if (!single_thread && (mode == 1 || mode == 3)) {
        signal.listener = listener;
        signal_bio = SSL_get_rbio(listener);
        BIO_set_callback_arg(signal_bio, (char *)&signal);
        BIO_set_callback_ex(signal_bio, poll_shared_listener_bio_cb);
    }
    if (!TEST_ptr(thread = poll_watchdog_start(&watchdog)))
        goto end;
    if (!TEST_true(SSL_poll(items, nitems, sizeof(items[0]), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &count))
        || !TEST_size_t_eq(count, mode == 2 ? 1 : 0)
        || !TEST_uint64_t_eq(items[0].revents, 0)
        || !TEST_uint64_t_eq(items[1].revents, 0)
        || !TEST_size_t_eq(dl->cur_blocking_waiters, 0)
        || !TEST_false(dl->signalled_notifier))
        goto end;

    /* The natural triggers must actually complete a notification cycle. */
    if (!single_thread && !TEST_uint64_t_ne(dl->notify_generation, generation))
        goto end;
    if (!single_thread && (mode == 1 || mode == 3)
        && !TEST_true(signal.signalled))
        goto end;
    if (mode == 2 && !TEST_uint64_t_eq(items[2].revents, SSL_POLL_EVENT_R))
        goto end;
    if ((mode == 0 || mode == 2)
        && (!TEST_true(dtls_read_with_retry(server[1], buf, sizeof(buf), &count))
            || !TEST_mem_eq(buf, count, "data", 4)))
        goto end;

    /* Follow-up single-item polling must not inherit a stranded registration. */
    timeout.tv_sec = 0;
    timeout.tv_usec = 10000;
    if (!TEST_true(SSL_poll(items, 1, sizeof(items[0]), &timeout, 0, &count))
        || !TEST_size_t_eq(count, 0))
        goto end;
    ok = 1;
end:
    poll_watchdog_stop(&watchdog, thread);
    if (signal_bio != NULL) {
        BIO_set_callback_ex(signal_bio, NULL);
        BIO_set_callback_arg(signal_bio, NULL);
    }
    for (i = 0; i < OSSL_NELEM(client); ++i) {
        SSL_free(server[i]);
        SSL_free(client[i]);
        if (client_fd[i] >= 0)
            BIO_closesocket(client_fd[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return ok;
}
#endif

/*
 * Test the blocking mode of a DTLS listener and of the connections it creates.
 *
 * Blocking is the default, as it is for QUIC: a listener which was never
 * configured is blocking, and a connection follows its listener unless it was
 * given a setting of its own.
 *
 * Blocking is emulated by waiting for readiness of the listener's socket, so it
 * needs a BIO which can supply a poll descriptor to wait on. Where there is
 * none the object is non-blocking whatever was asked for, and asking for
 * blocking fails rather than claiming something which cannot be delivered.
 */
static int test_dtls_blocking_mode(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    SSL *memlistener = NULL, *memclient = NULL, *plainssl = NULL;
    BIO_ADDR *server_addr = NULL, *client_addr = NULL;
    SSL_CONNECTION *sc;
    DTLS_RX *listener_rx;
    int server_fd = -1, client_fd = -1;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    /*
     * create_udp_listener() turns blocking mode off on behalf of the single
     * threaded tests, so it cannot be used here: this test has to see the mode
     * a listener has when the application has never set it. Hence the
     * unconfigured variant.
     *
     * A socket BIO supplies a poll descriptor, so blocking is available.
     */
    if (!TEST_true(create_udp_listener_unconfigured(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /* Blocking by default, having never been configured. */
    if (!TEST_int_eq(SSL_get_blocking_mode(listener), 1))
        goto end;

    /* Get a connection object accepted from the listener to examine. */
    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, &clientssl,
            &client_fd)))
        goto end;

    if (!drive_until_connection_queued(listener, clientssl)
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    /* It inherits the listener's mode. */

    if (!TEST_int_eq(SSL_get_blocking_mode(serverssl), 1))
        goto end;

    /* Setting the listener non-blocking is inherited by the connection. */
    if (!TEST_true(SSL_set_blocking_mode(listener, 0))
        || !TEST_int_eq(SSL_get_blocking_mode(listener), 0)
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 0))
        goto end;

    /* A setting on the connection overrides what it would inherit. */
    if (!TEST_true(SSL_set_blocking_mode(serverssl, 1))
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 1)
        || !TEST_int_eq(SSL_get_blocking_mode(listener), 0))
        goto end;

    /*
     * A connection's own setting survives SSL_clear(). The mode is a property
     * of the connection as the application configured it, not of the handshake,
     * and dtls1_clear() memsets d1 and restores only selected fields.
     *
     * The listener and the connection must disagree for this to prove anything:
     * were the connection's setting lost it would fall back to inheriting, and
     * that is only visible if the listener says something different.
     */
    if (!TEST_true(SSL_set_blocking_mode(listener, 1))
        || !TEST_true(SSL_set_blocking_mode(serverssl, 0))
        || !TEST_int_eq(SSL_get_blocking_mode(listener), 1)
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 0))
        goto end;

    /*
     * being_driven has to survive a clear as well, for a different reason: it
     * records that the listener is driving this connection's handshake, and is
     * what stops a concurrent tick collecting the same connection a second
     * time. The listener can reach SSL_clear() from inside the very
     * SSL_accept() it is driving, so losing it there would admit a second
     * thread to the state machine for this connection.
     *
     * It has to be set by hand, being held only for the duration of a call
     * inside the listener's tick, which is not observable from out here.
     */
    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl)))
        goto end;
    listener_rx = sc->listener_rx;
    if (!TEST_ptr(listener_rx) || !TEST_ptr_eq(listener_rx, sc->d1->rx))
        goto end;
    sc->listener_being_driven = 1;

    if (!TEST_true(SSL_clear(serverssl))
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 0)
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr_eq(sc->listener_rx, listener_rx)
        || !TEST_ptr_eq(sc->d1->rx, listener_rx)
        || !TEST_int_eq(sc->listener_being_driven, 1))
        goto end;

    /*
     * Clear again. SSL_clear() resets the method to the default one, so the
     * first call above went through the ssl_deinit/ssl_init path that
     * reallocates d1 while this one goes through dtls1_clear(). Both discard
     * d1, so both have to be covered.
     */
    if (!TEST_true(SSL_clear(serverssl))
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 0)
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr_eq(sc->listener_rx, listener_rx)
        || !TEST_ptr_eq(sc->d1->rx, listener_rx)
        || !TEST_int_eq(sc->listener_being_driven, 1))
        goto end;

    sc->listener_being_driven = 0;

    /* And back the other way round. */
    if (!TEST_true(SSL_set_blocking_mode(listener, 1))
        || !TEST_true(SSL_set_blocking_mode(serverssl, 0))
        || !TEST_int_eq(SSL_get_blocking_mode(listener), 1)
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 0))
        goto end;

    /*
     * A listener on BIOs which cannot supply a poll descriptor reports
     * non-blocking however it was configured, and asking for blocking fails.
     */
    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD, &memlistener, &memclient,
            &client_addr)))
        goto end;

    if (!TEST_int_eq(SSL_get_blocking_mode(memlistener), 0))
        goto end;

    ERR_clear_error();
    if (!TEST_false(SSL_set_blocking_mode(memlistener, 1))
        || !TEST_int_eq((int)ERR_GET_REASON(ERR_peek_error()), ERR_R_UNSUPPORTED))
        goto end;
    ERR_clear_error();

    /* Asking for non-blocking is fine, that being what it already is. */
    if (!TEST_true(SSL_set_blocking_mode(memlistener, 0))
        || !TEST_int_eq(SSL_get_blocking_mode(memlistener), 0))
        goto end;

    /*
     * A DTLS object which did not come from a listener has no blocking mode:
     * it takes its behaviour from its own BIO in the traditional way.
     */
    if (!TEST_ptr(plainssl = SSL_new(cctx)))
        goto end;

    if (!TEST_int_eq(SSL_get_blocking_mode(plainssl), -1)
        || !TEST_false(SSL_set_blocking_mode(plainssl, 1))
        || !TEST_false(SSL_set_blocking_mode(plainssl, 0)))
        goto end;

    testresult = 1;
end:
    ERR_clear_error();
    SSL_free(plainssl);
    SSL_free(memclient);
    SSL_free(memlistener);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test when SSL_accept_connection() waits and when it does not.
 *
 * It waits only if the caller did not pass SSL_ACCEPT_CONNECTION_NO_BLOCK and
 * the listener is in blocking mode, which is the same rule QUIC applies. So
 * either of the two saying not to wait is enough, and this checks both of those
 * cases: no client exists, so anything which did wait would never return.
 */
static int test_dtls_accept_wait_requires_mode_and_flag(void)
{
    SSL_CTX *sctx = NULL;
    SSL *listener = NULL;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1;
    int testresult = 0;

    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method())))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /* Non-blocking mode, and no flag: the mode alone stops it waiting. */
    if (!TEST_true(SSL_set_blocking_mode(listener, 0))
        || !TEST_ptr_null(SSL_accept_connection(listener, 0)))
        goto end;

    /* Blocking mode, but the flag overrides it. */
    if (!TEST_true(SSL_set_blocking_mode(listener, 1))
        || !TEST_int_eq(SSL_get_blocking_mode(listener), 1)
        || !TEST_ptr_null(SSL_accept_connection(listener,
            SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    testresult = 1;
end:
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    return testresult;
}

/*
 * Test that a rejected SSL_set_blocking_mode() leaves the mode alone.
 *
 * Whether blocking can be supported depends on the listener's BIO, so a
 * request refused before a BIO which can supply a poll descriptor is in place
 * must not be recorded, or the listener is found blocking once one is.
 */
static int test_dtls_blocking_mode_failed_set_is_inert(void)
{
    SSL_CTX *sctx = NULL;
    SSL *listener = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO *rbio = NULL;
    int server_fd = -1;
    int testresult = 0;

    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method())))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /* Ask for non-blocking explicitly, so the default cannot mask a change. */
    if (!TEST_true(SSL_set_blocking_mode(listener, 0))
        || !TEST_int_eq(SSL_get_blocking_mode(listener), 0))
        goto end;

    /* Keep the BIO, then take it away so blocking cannot be supported. */
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    SSL_set0_rbio(listener, NULL);

    ERR_clear_error();
    if (!TEST_false(SSL_set_blocking_mode(listener, 1))
        || !TEST_int_eq((int)ERR_GET_REASON(ERR_peek_error()),
            ERR_R_UNSUPPORTED)) {
        BIO_free(rbio);
        goto end;
    }
    ERR_clear_error();

    /* Give the BIO back, which makes blocking supportable once more. */
    SSL_set0_rbio(listener, rbio);

    /* The refused request must not have taken effect. */
    if (!TEST_int_eq(SSL_get_blocking_mode(listener), 0))
        goto end;

    testresult = 1;
end:
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    return testresult;
}

/*
 * State for the filter BIO below.
 */
struct failing_send_data {
    int pass_first; /* sends to let through before any are rejected */
    int fails_remaining; /* sends still to be rejected */
    int sends; /* sends attempted through the filter */
    int fatal_errno; /* if non-zero, rejected sends fail with this errno */
    int capture; /* if set, accepted sends stop here instead of being forwarded */
    int sent_ok; /* sends accepted while capturing */
    size_t sent_len; /* length of the last send accepted while capturing */
    unsigned char sent_addr[4]; /* IPv4 peer of the last send accepted while capturing */
};

static long failing_send_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
    BIO *next = BIO_next(bio);

    if (next == NULL)
        return 0;

    if (cmd == BIO_CTRL_DUP)
        return 0L;

    /*
     * Everything else, the poll descriptors in particular, has to reach the
     * socket underneath: the blocking write waits on the descriptor this
     * returns.
     */
    return BIO_ctrl(next, cmd, num, ptr);
}

static int failing_send_sendmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    struct failing_send_data *data = BIO_get_data(bio);
    BIO *next = BIO_next(bio);

    if (data == NULL || next == NULL)
        return 0;

    data->sends++;

    if (data->pass_first > 0) {
        data->pass_first--;
    } else if (data->fails_remaining > 0) {
        data->fails_remaining--;
        *msgs_processed = 0;
        if (data->fatal_errno != 0) {
            /* A system error BIO_err_is_non_fatal() does not accept. */
            ERR_raise(ERR_LIB_SYS, data->fatal_errno);
            return 0;
        }
        /*
         * BIO_err_is_non_fatal() accepts this, so the record layer treats the
         * send as one to be attempted again rather than as an error.
         */
        ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
        return 0;
    }

    if (data->capture) {
        size_t addr_len = sizeof(data->sent_addr);

        data->sent_ok++;
        data->sent_len = msg->data_len;
        if (msg->peer != NULL)
            BIO_ADDR_rawaddress(msg->peer, data->sent_addr, &addr_len);
        *msgs_processed = 1;
        return 1;
    }

    return BIO_sendmmsg(next, msg, stride, num_msg, flags, msgs_processed);
}

/*
 * The receive counterpart of the above, used to make the listener's own
 * receive fail. A non-fatal rejection is not distinguished here: fatal_errno
 * must be set.
 */
static int failing_send_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    struct failing_send_data *data = BIO_get_data(bio);
    BIO *next = BIO_next(bio);

    if (data == NULL || next == NULL)
        return 0;

    if (data->fails_remaining > 0 && data->fatal_errno != 0) {
        data->fails_remaining--;
        *msgs_processed = 0;
        ERR_raise(ERR_LIB_SYS, data->fatal_errno);
        return 0;
    }

    return BIO_recvmmsg(next, msg, stride, num_msg, flags, msgs_processed);
}

/* Choose a sufficiently large type likely to be unused for this custom BIO */
#define BIO_TYPE_FAILING_SEND_FILTER (0x83 | BIO_TYPE_FILTER)

static BIO_METHOD *method_failing_send = NULL;

/* Note: Not thread safe! */
static const BIO_METHOD *bio_f_failing_send_filter(void)
{
    if (method_failing_send == NULL) {
        method_failing_send = BIO_meth_new(BIO_TYPE_FAILING_SEND_FILTER,
            "Failing datagram send filter");
        if (method_failing_send == NULL
            || !BIO_meth_set_ctrl(method_failing_send, failing_send_ctrl)
            || !BIO_meth_set_sendmmsg(method_failing_send,
                failing_send_sendmmsg)
            || !BIO_meth_set_recvmmsg(method_failing_send,
                failing_send_recvmmsg))
            return NULL;
    }
    return method_failing_send;
}

/*
 * Test that a write on a blocking listener connection waits for the socket and
 * sends again. The listener's socket is shared and always non-blocking, so
 * there is nothing for such a write to block in by itself.
 *
 * A loopback socket's send buffer does not fill, so a filter BIO supplies the
 * transient failure. Only one send is rejected: the retry then goes through,
 * and the client is read to confirm the datagram was sent.
 *
 * The handshake runs with the listener non-blocking, so this test drives both
 * ends from the one thread as the others here do, and only the connection is
 * switched to blocking, for the write.
 */
static int test_dtls_blocking_write(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO *sockbio = NULL, *filter = NULL;
    struct failing_send_data data;
    int server_fd = -1, client_fd = -1;
    int testresult = 0;
    char buf[256];
    size_t written = 0, readbytes = 0;
    int i, ret = -1;

    memset(&data, 0, sizeof(data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /*
     * Insert the filter in front of the listener's socket for writes only,
     * leaving reads to reach the socket directly. The listener holds a
     * reference for each direction, so the filter chain needs one of its own.
     */
    if (!TEST_ptr(sockbio = SSL_get_wbio(listener))
        || !TEST_ptr(filter = BIO_new(bio_f_failing_send_filter())))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);

    if (!TEST_true(BIO_up_ref(sockbio))) {
        BIO_free(filter);
        goto end;
    }

    BIO_push(filter, sockbio);
    SSL_set0_wbio(listener, filter); /* the listener owns the chain now */
    filter = NULL;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, &clientssl,
            &client_fd)))
        goto end;

    if (!drive_until_connection_queued(listener, clientssl)
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    /*
     * Everything up to here, including any post-handshake traffic, has gone
     * through the filter untouched. Reject the next send only.
     */
    if (!TEST_true(SSL_set_blocking_mode(serverssl, 1))
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 1))
        goto end;

    data.sends = 0;
    data.fails_remaining = 1;

    if (!TEST_true(SSL_write_ex(serverssl, "msg", 3, &written))
        || !TEST_size_t_eq(written, 3))
        goto end;

    /* The count shows the send was rejected once and then retried. */
    if (!TEST_int_eq(data.fails_remaining, 0)
        || !TEST_int_ge(data.sends, 2))
        goto end;

    /* The datagram reached the client, so nothing was dropped on the way. */
    for (i = 0; i < 20; i++) {
        ret = SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes);
        if (ret == 1)
            break;
        if (!TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
            goto end;
        OSSL_sleep(10);
    }

    if (!TEST_int_eq(ret, 1)
        || !TEST_mem_eq(buf, readbytes, "msg", 3))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

/*
 * A blocking wait on the listener watches the network for writing while a
 * pending connection waits to write. Only a tick of the listener writes for
 * a pending connection, and one whose flight the network did not take gets
 * no datagram that would wake the waiter: its peer is waiting for that
 * flight. A wait that watches for input alone sleeps until its deadline.
 *
 * A loopback socket's send buffer does not fill, so the filter BIO rejects
 * the sends, three of them. The first is the tick's that routes the
 * ClientHello, and the poll ticks once before it waits and once on its way
 * out, whatever it waited for. The socket is writable throughout, so a wait
 * that watches it for writing returns at once and ticks again, and the
 * fourth send goes through. This does not time the wait: a wait that does
 * not watch makes the three sends that are rejected and no other.
 */
static int test_dtls_listener_wait_honours_pending_write(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *pending = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO *sockbio = NULL, *filter = NULL;
    DTLS_LISTENER *dl;
    SSL_CONNECTION *sc;
    struct failing_send_data data;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result = 0;
    int server_fd = -1, client_fd = -1, i, testresult = 0;

    memset(&data, 0, sizeof(data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey))
        /* A cookie exchange is required, so the listener writes a flight */
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;

    /* The filter goes in front of the socket for writes, as above */
    if (!TEST_ptr(sockbio = SSL_get_wbio(listener))
        || !TEST_ptr(filter = BIO_new(bio_f_failing_send_filter())))
        goto err;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);

    if (!TEST_true(BIO_up_ref(sockbio))) {
        BIO_free(filter);
        goto err;
    }

    BIO_push(filter, sockbio);
    SSL_set0_wbio(listener, filter); /* the listener owns the chain now */
    filter = NULL;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, &client,
            &client_fd)))
        goto err;

    SSL_set_connect_state(client);
    if (!TEST_int_le(SSL_connect(client), 0))
        goto err;

    /* Tick until the ClientHello is routed, which drives its connection */
    data.fails_remaining = 3;
    for (i = 0; i < 100; i++) {
        if (!TEST_int_ge(ossl_dtls_tick(dl), 0))
            goto err;
        if (ossl_dgram_conn_lookup_num_items(dl->pending_conns) > 0)
            break;
        OSSL_sleep(10);
    }

    /* Its flight was rejected: it waits on the run queue to write it */
    ossl_dgram_conn_lookup_foreach(dl->pending_conns,
        detached_test_get_conn_cb, &pending);
    if (!TEST_ptr(pending)
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(pending))
        || !TEST_ptr(sc->listener_conn)
        || !TEST_int_eq(data.sends, 1)
        || !TEST_int_eq(data.fails_remaining, 2)
        || !TEST_false(sc->listener_idle)
        || !TEST_true(sc->listener_conn->want_write)
        || !TEST_size_t_eq(dl->num_want_write, 1)
        || !TEST_size_t_eq(listener_run_queue_len(dl), 1)
        || !TEST_true(ossl_dtls_listener_wants_write(listener))
        || !TEST_false(ossl_dtls_listener_has_pending_input(listener)))
        goto err;

    /*
     * The client is not stepped again, so no connection becomes acceptable
     * and the poll runs to its deadline, writing the flight along the way.
     */
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 200000;

    if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0,
            &poll_result))
        || !TEST_size_t_eq(poll_result, 0)
        || !TEST_int_eq(data.fails_remaining, 0)
        || !TEST_int_ge(data.sends, 4)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            1)
        || !TEST_false(sc->listener_conn->want_write)
        || !TEST_size_t_eq(dl->num_want_write, 0)
        || !TEST_false(ossl_dtls_listener_wants_write(listener))
        || !TEST_size_t_eq(listener_run_queue_len(dl), 0))
        goto err;

    testresult = 1;
err:
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

/*
 * A pending connection whose flight the network rejects for good is dropped.
 * It does not wait for the network to take a write: the socket is writable
 * throughout, so every wait on the listener would return at once, and send the
 * flight again, until the connection expires.
 *
 * Test 0: the flight is a HelloRetryRequest
 * Test 1: the flight is a HelloVerifyRequest
 */
static int test_dtls_listener_drops_unsendable_pending(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO *sockbio = NULL, *filter = NULL;
    DTLS_LISTENER *dl;
    struct failing_send_data data;
    int server_fd = -1, client_fd = -1, i, testresult = 0;

#ifdef OPENSSL_NO_DTLS1_3
    if (idx == 0)
        return TEST_skip("DTLS 1.3 is disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_2
    if (idx == 1)
        return TEST_skip("DTLS 1.2 is disabled");
#endif

    memset(&data, 0, sizeof(data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, idx == 0 ? 0 : DTLS1_2_VERSION, &sctx, &cctx, cert, privkey))
        /* A cookie exchange is required, so the listener writes a flight */
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;

    /* The filter goes in front of the socket for writes, as above */
    if (!TEST_ptr(sockbio = SSL_get_wbio(listener))
        || !TEST_ptr(filter = BIO_new(bio_f_failing_send_filter())))
        goto err;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);

    if (!TEST_true(BIO_up_ref(sockbio))) {
        BIO_free(filter);
        goto err;
    }

    BIO_push(filter, sockbio);
    SSL_set0_wbio(listener, filter); /* the listener owns the chain now */
    filter = NULL;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, &client,
            &client_fd)))
        goto err;

    SSL_set_connect_state(client);
    if (!TEST_int_le(SSL_connect(client), 0))
        goto err;

    /* Tick until the flight that answers the ClientHello is rejected */
    data.fails_remaining = 1;
    data.fatal_errno = EIO;
    for (i = 0; i < 100 && data.sends == 0; i++) {
        if (!TEST_int_ge(ossl_dtls_tick(dl), 0))
            goto err;
        if (data.sends == 0)
            OSSL_sleep(10);
    }

    /* It was sent once, and its connection is gone with nothing left to do */
    if (!TEST_int_eq(data.sends, 1)
        || !TEST_int_eq(data.fails_remaining, 0)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            0)
        || !TEST_size_t_eq(listener_run_queue_len(dl), 0)
        || !TEST_size_t_eq(dl->num_want_write, 0)
        || !TEST_false(ossl_dtls_listener_wants_write(listener))
        || !TEST_int_ge(ossl_dtls_tick(dl), 0)
        || !TEST_int_eq(data.sends, 1))
        goto err;

    /* The client repeats its ClientHello, and is served as a new peer */
    if (!drive_until_connection_queued(listener, client))
        goto err;

    testresult = 1;
err:
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

/*
 * A listener without a network BIO to read does not tick: ossl_dtls_tick()
 * returns before it routes or drives anything. It must not tell a thread
 * about to block that a tick has input to drive, then. Nothing the thread
 * does would change the answer, and it would tick without end where it
 * should sleep.
 *
 * The input is the client's second ClientHello, routed by pumping the demux
 * rather than by a tick, which would drive it.
 */
static int test_dtls_listener_no_rbio_no_pending_work(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO *rbio = NULL;
    DTLS_LISTENER *dl;
    int server_fd = -1, client_fd = -1, i, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey))
        /* A cookie exchange is required, so the connection stays pending */
        || !TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd))
        || !TEST_true(cap_test_send_clienthello(cctx, server_addr, listener,
            &client, &client_fd)))
        goto err;
    dl = (DTLS_LISTENER *)listener;

    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns), 1)
        || !TEST_false(ossl_dtls_listener_has_pending_input(listener)))
        goto err;

    /* The client answers the cookie request with its second ClientHello */
    for (i = 0; i < 100; i++) {
        if (!TEST_int_le(SSL_connect(client), 0))
            goto err;
        if (ossl_dgram_demux_pump(dl->demux) == DGRAM_DEMUX_PUMP_RES_OK)
            break;
        OSSL_sleep(10);
    }

    if (!TEST_true(ossl_dtls_listener_has_pending_input(listener)))
        goto err;

    /* Keep the BIO, then take it away: no tick does anything from here */
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto err;
    SSL_set0_rbio(listener, NULL);

    if (!TEST_int_eq(ossl_dtls_tick(dl), 0)
        || !TEST_false(ossl_dtls_listener_has_pending_input(listener))
        || !TEST_false(ossl_dtls_listener_wants_write(listener))) {
        BIO_free(rbio);
        goto err;
    }

    /* Given back, the input is there for the next tick */
    SSL_set0_rbio(listener, rbio);
    if (!TEST_true(ossl_dtls_listener_has_pending_input(listener)))
        goto err;

    testresult = 1;
err:
    SSL_free(client);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Create a DTLS listener and accept a connection from a client, leaving the
 * handshake on the accepted connection unfinished. If data is not NULL, the
 * filter BIO is placed in front of the listener's writes, passing everything
 * through until the test sets data->fails_remaining.
 *
 * The caller frees whatever has been returned, whether or not this succeeds.
 */
static int accept_mem_listener_conn(SSL_CTX *sctx, SSL_CTX *cctx,
    struct failing_send_data *data, SSL **listener, SSL **clientssl,
    SSL **serverssl, BIO_ADDR **client_addr)
{
    BIO *sockbio = NULL, *filter = NULL;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result;
    int retc, err_code, abortctr = 0;

    *serverssl = NULL;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD, listener, clientssl,
            client_addr)))
        return 0;

    if (data != NULL) {
        /* Filter the listener's writes only, as test_dtls_blocking_write does. */
        if (!TEST_ptr(sockbio = SSL_get_wbio(*listener))
            || !TEST_ptr(filter = BIO_new(bio_f_failing_send_filter())))
            return 0;

        BIO_set_data(filter, data);
        BIO_set_init(filter, 1);

        if (!TEST_true(BIO_up_ref(sockbio))) {
            BIO_free(filter);
            return 0;
        }

        BIO_push(filter, sockbio);
        SSL_set0_wbio(*listener, filter);
    }

    SSL_set_connect_state(*clientssl);
    while (*serverssl == NULL) {
        if (!TEST_int_lt(++abortctr, 100))
            return 0;

        retc = SSL_connect(*clientssl);
        err_code = SSL_get_error(*clientssl, retc);
        if (retc <= 0
            && err_code != SSL_ERROR_WANT_READ
            && err_code != SSL_ERROR_WANT_WRITE) {
            TEST_error("SSL_connect failed (err %d)", err_code);
            return 0;
        }

        poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        poll_item.desc.value.ssl = *listener;
        poll_item.events = SSL_POLL_EVENT_IC;
        poll_item.revents = 0;
        poll_timeout.tv_sec = 0;
        poll_timeout.tv_usec = 0;

        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
                &poll_timeout, 0, &poll_result)))
            return 0;

        if ((poll_item.revents & SSL_POLL_EVENT_IC) != 0)
            *serverssl = SSL_accept_connection(*listener,
                SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    return TEST_ptr(*serverssl);
}

/*
 * As accept_mem_listener_conn(), then complete the handshake.
 */
static int create_mem_listener_conn(SSL_CTX *sctx, SSL_CTX *cctx,
    struct failing_send_data *data, SSL **listener, SSL **clientssl,
    SSL **serverssl, BIO_ADDR **client_addr)
{
    return TEST_true(accept_mem_listener_conn(sctx, cctx, data, listener,
               clientssl, serverssl, client_addr))
        && TEST_true(create_ssl_connection(*serverssl, *clientssl,
            SSL_ERROR_NONE));
}

/*
 * Test that a write on a non-blocking listener connection reports a transient
 * send failure as SSL_ERROR_WANT_WRITE, not SSL_ERROR_SYSCALL.
 *
 * The filter BIO rejects one send as non-fatal, as a full socket buffer would.
 * The error queue must stay empty, and repeating the write must succeed.
 *
 * idx 0 runs with DTLS 1.2, idx 1 with DTLS 1.3.
 */
static int test_dtls_nonblocking_write_retry(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    struct failing_send_data data;
    int testresult = 0;
    char buf[256];
    size_t written = 0, readbytes = 0;
    int version = idx == 0 ? DTLS1_2_VERSION : DTLS1_3_VERSION;
    int ret;

#ifdef OPENSSL_NO_DTLS1_2
    if (idx == 0)
        return TEST_skip("DTLS 1.2 disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_3
    if (idx == 1)
        return TEST_skip("DTLS 1.3 disabled");
#endif

    memset(&data, 0, sizeof(data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version, &sctx, &cctx,
            cert, privkey)))
        goto end;

    if (!TEST_true(create_mem_listener_conn(sctx, cctx, &data, &listener,
            &clientssl, &serverssl, &client_addr)))
        goto end;

    /* The connection stays non-blocking. Reject the next send only. */
    if (!TEST_int_eq(SSL_get_blocking_mode(serverssl), 0))
        goto end;

    data.sends = 0;
    data.fails_remaining = 1;
    ERR_clear_error();

    ret = SSL_write_ex(serverssl, "msg", 3, &written);
    if (!TEST_int_eq(ret, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_WRITE)
        || !TEST_ulong_eq(ERR_peek_error(), 0)
        || !TEST_int_eq(data.fails_remaining, 0)
        || !TEST_true(SSL_net_write_desired(serverssl)))
        goto end;

    /* The same write, repeated, now goes through. */
    if (!TEST_true(SSL_write_ex(serverssl, "msg", 3, &written))
        || !TEST_size_t_eq(written, 3)
        || !TEST_false(SSL_net_write_desired(serverssl)))
        goto end;

    if (!TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, "msg", 3))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

/*
 * Test that a permanent send failure on a non-blocking listener connection is
 * still reported as fatal, not as SSL_ERROR_WANT_WRITE, so that reporting
 * a transient failure as retryable does not hide a real one.
 *
 * The filter BIO rejects one send with a system error which is not transient.
 */
static int test_dtls_nonblocking_write_fatal(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    struct failing_send_data data;
    int testresult = 0;
    size_t written = 0;
    int ret, err;

    memset(&data, 0, sizeof(data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_mem_listener_conn(sctx, cctx, &data, &listener,
            &clientssl, &serverssl, &client_addr)))
        goto end;

    if (!TEST_int_eq(SSL_get_blocking_mode(serverssl), 0))
        goto end;

    data.sends = 0;
    data.fails_remaining = 1;
    data.fatal_errno = EIO;
    ERR_clear_error();

    ret = SSL_write_ex(serverssl, "msg", 3, &written);
    err = SSL_get_error(serverssl, ret);
    if (!TEST_int_eq(ret, 0)
        || !TEST_int_eq(err, SSL_ERROR_SYSCALL)
        || !TEST_int_eq(data.fails_remaining, 0)
        || !TEST_ulong_ne(ERR_peek_error(), 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

/*
 * As above, but with the transient failure produced by a real full send
 * buffer: the client never reads.
 *
 * The listener's BIO may still have its read retry flag set, from a read which
 * found nothing, when the write is blocked. That must not be reported as
 * SSL_ERROR_WANT_READ.
 *
 * idx 0: DTLS 1.2
 * idx 1: DTLS 1.3
 * idx 2: DTLS 1.2, with the read retry flag set on the listener's BIO
 * idx 3: DTLS 1.3, with the read retry flag set on the listener's BIO
 */
static int test_dtls_nonblocking_write_dgram_pair_full(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    size_t written = 0, readbytes = 0;
    unsigned char payload[1000], buf[2048];
    int version = (idx & 1) == 0 ? DTLS1_2_VERSION : DTLS1_3_VERSION;
    int testresult = 0;
    int i, ret = 1;

#ifdef OPENSSL_NO_DTLS1_2
    if ((idx & 1) == 0)
        return TEST_skip("DTLS 1.2 disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_3
    if ((idx & 1) != 0)
        return TEST_skip("DTLS 1.3 disabled");
#endif

    memset(payload, 'x', sizeof(payload));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version, &sctx, &cctx,
            cert, privkey)))
        goto end;

    if (!TEST_true(create_mem_listener_conn(sctx, cctx, NULL, &listener,
            &clientssl, &serverssl, &client_addr)))
        goto end;

    /*
     * Let the listener take anything the client has sent since the handshake,
     * which DTLS 1.3 does, so that a read has nothing to find. A read which
     * finds nothing leaves the BIO's read retry flag set.
     */
    if ((idx & 2) != 0
        && (!TEST_false(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
            || !TEST_int_le(BIO_read(SSL_get_wbio(listener), buf, sizeof(buf)),
                0)
            || !TEST_true(BIO_should_read(SSL_get_wbio(listener)))))
        goto end;
    ERR_clear_error();

    /* The client never reads, so the pair's buffer eventually fills. */
    ERR_clear_error();
    for (i = 0; i < 100; i++) {
        ret = SSL_write_ex(serverssl, payload, sizeof(payload), &written);
        if (ret != 1)
            break;
    }

    if (!TEST_int_eq(ret, 0)
        || !TEST_int_gt(i, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_WRITE)
        || !TEST_ulong_eq(ERR_peek_error(), 0)
        || !TEST_true(SSL_net_write_desired(serverssl)))
        goto end;

    /* Once the client reads, the same write succeeds. */
    while ((ret = SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes)) == 1)
        continue;

    if (!TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * The retry must use the same data and length as the write which reported
     * SSL_ERROR_WANT_WRITE, so the payload is left unchanged.
     */
    if (!TEST_true(SSL_write_ex(serverssl, payload, sizeof(payload), &written))
        || !TEST_size_t_eq(written, sizeof(payload)))
        goto end;

    /* The retried payload is delivered. */
    if (!TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, payload, sizeof(payload)))
        goto end;

    /* A later write with new contents shows the connection is still usable. */
    memset(payload, 'y', sizeof(payload));
    if (!TEST_true(SSL_write_ex(serverssl, payload, sizeof(payload), &written))
        || !TEST_size_t_eq(written, sizeof(payload))
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, payload, sizeof(payload)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Put a failing-send filter on top of base, which the filter takes a reference
 * to. Returns the filter, or NULL.
 */
static BIO *push_failing_filter(BIO *base, struct failing_send_data *data)
{
    BIO *filter;

    if (!TEST_ptr(filter = BIO_new(bio_f_failing_send_filter())))
        return NULL;

    BIO_set_data(filter, data);
    BIO_set_init(filter, 1);

    if (!TEST_true(BIO_up_ref(base))) {
        BIO_free(filter);
        return NULL;
    }

    BIO_push(filter, base);
    return filter;
}

/*
 * Test that BIO_f_buffer() reports a non-fatal BIO_sendmmsg() failure the way
 * its caller expects.
 *
 * The record layer's retry handling reads BIO_err_is_non_fatal() from the error
 * queue after BIO_sendmmsg() fails; it does not look at the retry flags. So a
 * send that the buffer BIO makes in the course of buffering a write must leave
 * the non-fatal error queued. An explicit flush is reported through the retry
 * flags instead, and leaves nothing on the queue.
 *
 * A successful flush also forgets the peer, so that the next message can be
 * sent to a different one, even when nothing was left in the buffer to flush.
 * A flush which fails for good does not report a retry the BIO underneath had
 * left over from an earlier read.
 */
static int test_buffer_bio_sendmmsg_nonfatal(void)
{
    BIO *mem = NULL, *filter = NULL, *buffer = NULL;
    BIO_ADDR *peer = NULL, *peer2 = NULL;
    BIO_MSG msg;
    struct failing_send_data data;
    const unsigned char addr[] = { 127, 0, 0, 1 };
    const unsigned char addr2[] = { 127, 0, 0, 2 };
    unsigned char payload[8192];
    size_t processed = 0;
    int testresult = 0;

    memset(&data, 0, sizeof(data));
    memset(payload, 'x', sizeof(payload));
    data.capture = 1;

    if (!TEST_ptr(peer = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(peer, AF_INET, addr, sizeof(addr), 0))
        || !TEST_ptr(peer2 = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(peer2, AF_INET, addr2, sizeof(addr2), 0))
        || !TEST_ptr(mem = BIO_new(BIO_s_mem()))
        || !TEST_ptr(filter = push_failing_filter(mem, &data))
        || !TEST_ptr(buffer = BIO_new(BIO_f_buffer())))
        goto end;
    BIO_push(buffer, filter);
    filter = NULL;

    memset(&msg, 0, sizeof(msg));
    msg.peer = peer;

    /*
     * A message too big for the buffer is sent from inside the write. When
     * the send is rejected, the error must still be on the queue.
     */
    msg.data = payload;
    msg.data_len = sizeof(payload);
    data.fails_remaining = 1;
    ERR_clear_error();
    if (!TEST_false(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 0)
        || !TEST_true(BIO_err_is_non_fatal(ERR_peek_last_error())))
        goto end;
    ERR_clear_error();

    /* Nothing was consumed, so sending the same message again succeeds. */
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 1)
        || !TEST_size_t_eq(data.sent_len, sizeof(payload)))
        goto end;

    /*
     * A small message is only buffered. Flushing it is reported by the retry
     * flags, and the error is not left on the queue.
     */
    msg.data_len = 100;
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 1))
        goto end;

    data.fails_remaining = 1;
    ERR_clear_error();
    if (!TEST_int_le((int)BIO_flush(buffer), 0)
        || !TEST_true(BIO_should_retry(buffer))
        || !TEST_true(BIO_should_write(buffer))
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    if (!TEST_int_eq((int)BIO_flush(buffer), 1)
        || !TEST_int_eq(data.sent_ok, 2)
        || !TEST_size_t_eq(data.sent_len, 100))
        goto end;

    /*
     * Buffer some data and then send a message too big for the buffer. The
     * buffered data goes first and the message is sent from inside the write,
     * which leaves the buffer empty with the peer still recorded.
     */
    msg.data_len = 100;
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 2))
        goto end;

    msg.data_len = 5200;
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 4)
        || !TEST_size_t_eq(data.sent_len, 5200)
        || !TEST_size_t_eq(BIO_ctrl_wpending(buffer), 0))
        goto end;

    /* A flush with nothing to send succeeds and so forgets the peer. */
    if (!TEST_int_eq((int)BIO_flush(buffer), 1))
        goto end;

    /* The next message is sent to the peer it names, not the previous one. */
    msg.peer = peer2;
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 5)
        || !TEST_mem_eq(data.sent_addr, sizeof(data.sent_addr),
            addr2, sizeof(addr2)))
        goto end;

    /*
     * Flush, so that the peer of the message sent above is forgotten. A message
     * which is then not taken must not leave the peer it named behind for the
     * next message.
     */
    if (!TEST_int_eq((int)BIO_flush(buffer), 1))
        goto end;

    data.fails_remaining = 1;
    processed = 0;
    ERR_clear_error();
    if (!TEST_false(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 0)
        || !TEST_int_eq(data.sent_ok, 5))
        goto end;
    ERR_clear_error();

    msg.peer = peer;
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 6)
        || !TEST_mem_eq(data.sent_addr, sizeof(data.sent_addr),
            addr, sizeof(addr)))
        goto end;

    /*
     * The peer of a message the BIO has taken is kept until a flush, so a call
     * which was refused can be repeated as it was. Buffer a message with an
     * explicit peer, then send one too big for the buffer to the same peer by
     * passing none. The buffered data goes out and the send of the big message
     * is rejected, which leaves the buffer empty.
     */
    if (!TEST_int_eq((int)BIO_flush(buffer), 1))
        goto end;

    msg.data_len = 8;
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 6))
        goto end;

    msg.peer = NULL;
    msg.data_len = 5200;
    data.pass_first = 1;
    data.fails_remaining = 1;
    processed = 0;
    ERR_clear_error();
    if (!TEST_false(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 0)
        || !TEST_true(BIO_err_is_non_fatal(ERR_peek_last_error()))
        || !TEST_int_eq(data.sent_ok, 7))
        goto end;
    ERR_clear_error();

    /* The same call is repeated and must still have the peer. */
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 8)
        || !TEST_size_t_eq(data.sent_len, 5200)
        || !TEST_mem_eq(data.sent_addr, sizeof(data.sent_addr),
            addr, sizeof(addr)))
        goto end;

    /*
     * A call which fails before it sends anything, here for want of a peer,
     * must not report a retry left by an earlier call.
     */
    if (!TEST_int_eq((int)BIO_flush(buffer), 1))
        goto end;

    BIO_set_retry_write(buffer);
    msg.peer = NULL;
    msg.data_len = 100;
    processed = 0;
    ERR_clear_error();
    if (!TEST_false(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 0)
        || !TEST_false(BIO_should_retry(buffer)))
        goto end;
    ERR_clear_error();

    /*
     * The BIO underneath may still have the read retry flag from a read which
     * found nothing. A flush which fails for good must not copy it, or it is
     * reported as a retry.
     */
    msg.peer = peer;
    msg.data_len = 100;
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1))
        goto end;

    BIO_set_retry_read(BIO_next(buffer));
    data.fatal_errno = EIO;
    data.fails_remaining = 1;
    ERR_clear_error();
    if (!TEST_int_le((int)BIO_flush(buffer), 0)
        || !TEST_false(BIO_should_retry(buffer)))
        goto end;
    ERR_clear_error();

    testresult = 1;
end:
    BIO_free_all(buffer);
    BIO_free(filter);
    BIO_free(mem);
    BIO_ADDR_free(peer);
    BIO_ADDR_free(peer2);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

/*
 * Test that a message which does not fit in the space left in the buffer BIO is
 * either buffered whole or not accepted at all, and is never split across
 * datagrams.
 *
 * With some data already buffered, a message smaller than the buffer but larger
 * than the space left forces the buffered data to be sent first. That send
 * can fail, in which case nothing of the message may be consumed and the call
 * must fail. If it succeeds, the buffered data is a datagram of its own and the
 * message starts the next one.
 */
static int test_buffer_bio_sendmmsg_overflow(void)
{
    BIO *mem = NULL, *filter = NULL, *buffer = NULL;
    BIO_ADDR *peer = NULL;
    BIO_MSG msg, msgs[2];
    struct failing_send_data data;
    const unsigned char addr[] = { 127, 0, 0, 1 };
    unsigned char payload[4000];
    size_t processed = 0;
    int testresult = 0;

    memset(&data, 0, sizeof(data));
    memset(payload, 'x', sizeof(payload));
    data.capture = 1;

    if (!TEST_ptr(peer = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(peer, AF_INET, addr, sizeof(addr), 0))
        || !TEST_ptr(mem = BIO_new(BIO_s_mem()))
        || !TEST_ptr(filter = push_failing_filter(mem, &data))
        || !TEST_ptr(buffer = BIO_new(BIO_f_buffer())))
        goto end;
    BIO_push(buffer, filter);
    filter = NULL;

    memset(&msg, 0, sizeof(msg));
    msg.peer = peer;

    /* Some data is buffered, which leaves less than 4000 bytes of space. */
    msg.data = payload;
    msg.data_len = 100;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 0))
        goto end;

    /* The send of the buffered data is rejected, so the message is refused. */
    msg.data_len = sizeof(payload);
    data.fails_remaining = 1;
    processed = 0;
    ERR_clear_error();
    if (!TEST_false(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 0)
        || !TEST_true(BIO_err_is_non_fatal(ERR_peek_last_error()))
        || !TEST_int_eq(data.sent_ok, 0))
        goto end;
    ERR_clear_error();

    /* Sending it again sends the buffered data on its own and buffers it. */
    processed = 0;
    if (!TEST_true(BIO_sendmmsg(buffer, &msg, sizeof(msg), 1, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_int_eq(data.sent_ok, 1)
        || !TEST_size_t_eq(data.sent_len, 100))
        goto end;

    /* The message goes out whole, as the next datagram. */
    if (!TEST_int_eq((int)BIO_flush(buffer), 1)
        || !TEST_int_eq(data.sent_ok, 2)
        || !TEST_size_t_eq(data.sent_len, sizeof(payload)))
        goto end;

    /*
     * Of two messages in one call the first is taken and the second needs the
     * buffered data sent first, which is rejected. The call succeeds for the
     * message taken, so no retry is reported: that is only for a call which
     * took none.
     */
    memset(msgs, 0, sizeof(msgs));
    msgs[0].data = payload;
    msgs[0].data_len = 100;
    msgs[0].peer = peer;
    msgs[1].data = payload;
    msgs[1].data_len = sizeof(payload);
    msgs[1].peer = peer;
    data.fails_remaining = 1;
    processed = 0;
    ERR_clear_error();
    if (!TEST_true(BIO_sendmmsg(buffer, msgs, sizeof(msgs[0]), 2, 0, &processed))
        || !TEST_size_t_eq(processed, 1)
        || !TEST_false(BIO_should_retry(buffer))
        || !TEST_int_eq(data.sent_ok, 2))
        goto end;
    ERR_clear_error();

    testresult = 1;
end:
    BIO_free_all(buffer);
    BIO_free(filter);
    BIO_free(mem);
    BIO_ADDR_free(peer);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_2
/*
 * Test how a send failure while the handshake is being flushed is reported on
 * a non-blocking listener connection.
 *
 * The handshake flights are written through the buffering BIO, which sends
 * when it is flushed, so these sends do not take the record layer's handling of
 * a failed send and a failure is not recorded in error_state. The buffering BIO
 * must therefore report a transient failure itself, as a retry, so that it is
 * SSL_ERROR_WANT_WRITE and the handshake can be completed by calling again. A
 * permanent failure is SSL_ERROR_SYSCALL.
 *
 * Bit 0 of idx selects a permanent failure (EIO) over a transient one. Bit 1
 * removes the session ticket, so that the final flight is the change cipher
 * spec and Finished alone and its only send is the flush after Finished.
 * Otherwise the failure falls in the flush made part way through writing the
 * flight, when the next fragment does not fit in the MTU.
 */
static int test_dtls_nonblocking_handshake_flush_failure(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    struct failing_send_data data;
    int testresult = 0;
    int ret = 0, err = 0, i;

    memset(&data, 0, sizeof(data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, DTLS1_2_VERSION, &sctx, &cctx, cert, privkey)))
        goto end;

    if ((idx & 2) != 0)
        SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);

    if (!TEST_true(accept_mem_listener_conn(sctx, cctx, &data, &listener,
            &clientssl, &serverssl, &client_addr)))
        goto end;

    if (!TEST_int_eq(SSL_get_blocking_mode(serverssl), 0))
        goto end;

    /*
     * The server's first flight has already been sent. Reject its next send,
     * which in DTLS 1.2 is the final flight, written when the buffering BIO is
     * flushed after the client's Finished arrives.
     */
    data.sends = 0;
    data.fails_remaining = 1;
    data.fatal_errno = (idx & 1) != 0 ? EIO : 0;
    ERR_clear_error();

    for (i = 0; i < 10 && data.fails_remaining > 0; i++) {
        ret = SSL_connect(clientssl);
        if (!TEST_false(ret <= 0
                && SSL_get_error(clientssl, ret) != SSL_ERROR_WANT_READ
                && SSL_get_error(clientssl, ret) != SSL_ERROR_WANT_WRITE))
            goto end;

        ret = SSL_do_handshake(serverssl);
        err = SSL_get_error(serverssl, ret);
        if (data.fails_remaining > 0
            && !TEST_int_eq(err, SSL_ERROR_WANT_READ))
            goto end;
    }

    if (!TEST_int_eq(data.fails_remaining, 0)
        || !TEST_int_le(ret, 0)
        || !TEST_int_eq(err, (idx & 1) != 0 ? SSL_ERROR_SYSCALL : SSL_ERROR_WANT_WRITE))
        goto end;

    /* Confirm the send which failed was the one after Finished. */
    if ((idx & 2) != 0
        && !TEST_int_eq(SSL_get_state(serverssl), TLS_ST_SW_FINISHED))
        goto end;

    /* After a transient failure the handshake can be completed. */
    if ((idx & 1) == 0) {
        for (i = 0; i < 10; i++) {
            if (!SSL_is_init_finished(clientssl)) {
                ret = SSL_connect(clientssl);
                err = SSL_get_error(clientssl, ret);
                if (!TEST_false(ret <= 0
                        && err != SSL_ERROR_WANT_READ
                        && err != SSL_ERROR_WANT_WRITE))
                    goto end;
            }
            if (!SSL_is_init_finished(serverssl)) {
                ret = SSL_do_handshake(serverssl);
                err = SSL_get_error(serverssl, ret);
                if (!TEST_false(ret <= 0
                        && err != SSL_ERROR_WANT_READ
                        && err != SSL_ERROR_WANT_WRITE))
                    goto end;
            }
            if (SSL_is_init_finished(clientssl)
                && SSL_is_init_finished(serverssl))
                break;
        }
        if (!TEST_true(SSL_is_init_finished(clientssl))
            || !TEST_true(SSL_is_init_finished(serverssl)))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_2 */

/*
 * Test that a write on a blocking listener connection is not reported as
 * SSL_ERROR_WANT_WRITE when the wait for the socket cannot be performed because
 * the listener has failed.
 *
 * A blocking connection which gets a transient send failure waits and sends
 * again, so it never reports a retry. If the wait fails, the write must not
 * ask the application to retry as if it had been a non-blocking one: the
 * listener is gone, so retrying would never succeed.
 *
 * Blocking mode needs a network BIO with a socket descriptor, so this test
 * uses a real UDP socket, but it never waits on it: the listener's receive is
 * made to fail first, so the wait fails at once.
 */
static int test_dtls_blocking_write_listener_failed(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO *filter = NULL;
    struct failing_send_data send_data, recv_data;
    int server_fd = -1, client_fd = -1;
    int testresult = 0;
    size_t written = 0;
    int ret, err;

    memset(&send_data, 0, sizeof(send_data));
    memset(&recv_data, 0, sizeof(recv_data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /* One filter for each direction of the listener's socket. */
    if (!TEST_ptr(filter = push_failing_filter(SSL_get_wbio(listener),
                      &send_data)))
        goto end;
    SSL_set0_wbio(listener, filter);

    if (!TEST_ptr(filter = push_failing_filter(SSL_get_rbio(listener),
                      &recv_data)))
        goto end;
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, &clientssl,
            &client_fd)))
        goto end;

    if (!drive_until_connection_queued(listener, clientssl)
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_true(SSL_set_blocking_mode(serverssl, 1))
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 1))
        goto end;

    /*
     * Fail the listener's receive permanently. Accepting ticks the listener,
     * which receives from the socket and so finds the failure.
     */
    recv_data.fatal_errno = EIO;
    recv_data.fails_remaining = 1;
    if (!TEST_ptr_null(SSL_accept_connection(listener,
            SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_int_eq(recv_data.fails_remaining, 0))
        goto end;
    ERR_clear_error();

    /* Now reject one send as transient. A working listener would resend. */
    send_data.fails_remaining = 1;

    ret = SSL_write_ex(serverssl, "msg", 3, &written);
    err = SSL_get_error(serverssl, ret);
    if (!TEST_int_eq(ret, 0)
        || !TEST_int_ne(err, SSL_ERROR_WANT_WRITE)
        || !TEST_int_ne(err, SSL_ERROR_WANT_READ)
        || !TEST_int_eq(send_data.fails_remaining, 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_3
static unsigned char ticket_appdata[5200];

static int set_ticket_appdata_cb(SSL *ssl, void *arg)
{
    size_t len = *(size_t *)arg;

    return SSL_SESSION_set1_ticket_appdata(SSL_get_session(ssl),
        ticket_appdata, len);
}

/*
 * Test that a write on a blocking listener connection is not reported as
 * SSL_ERROR_WANT_WRITE when the listener has failed, while the connection is
 * back in initialization because an additional session ticket is being sent.
 *
 * Additional tickets are DTLS 1.3 only, so the version is pinned.
 *
 * idx 0: a normal ticket, smaller than the buffering BIO, which the state
 *        machine flushes
 * idx 1: a ticket with 5200 bytes of application data, larger than the
 *        buffering BIO, which is sent directly by the record layer
 */
static int test_dtls_blocking_ticket_listener_failed(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO *filter = NULL;
    struct failing_send_data send_data, recv_data;
    int server_fd = -1, client_fd = -1;
    int testresult = 0;
    size_t written = 0;
    size_t ticket_appdata_len = idx == 0 ? 0 : sizeof(ticket_appdata);
    int ret, err;

    memset(&send_data, 0, sizeof(send_data));
    memset(&recv_data, 0, sizeof(recv_data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION, &sctx,
            &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    /* One filter for each direction of the listener's socket. */
    if (!TEST_ptr(filter = push_failing_filter(SSL_get_wbio(listener),
                      &send_data)))
        goto end;
    SSL_set0_wbio(listener, filter);

    if (!TEST_ptr(filter = push_failing_filter(SSL_get_rbio(listener),
                      &recv_data)))
        goto end;
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr, &clientssl,
            &client_fd)))
        goto end;

    if (!drive_until_connection_queued(listener, clientssl)
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_version(serverssl), DTLS1_3_VERSION)
        || !TEST_true(SSL_set_blocking_mode(serverssl, 1))
        || !TEST_int_eq(SSL_get_blocking_mode(serverssl), 1))
        goto end;

    /* Fail the listener's receive permanently. */
    recv_data.fatal_errno = EIO;
    recv_data.fails_remaining = 1;
    if (!TEST_ptr_null(SSL_accept_connection(listener,
            SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_int_eq(recv_data.fails_remaining, 0))
        goto end;
    ERR_clear_error();

    /*
     * Put the connection back into initialization to send a ticket. The MTU is
     * set above the size of the large ticket so that it is not fragmented.
     */
    SSL_set_options(serverssl, SSL_OP_NO_QUERY_MTU);
    if (!TEST_int_eq(SSL_set_mtu(serverssl, 9000), 9000)
        || !TEST_true(SSL_CTX_set_session_ticket_cb(sctx, set_ticket_appdata_cb,
            NULL, &ticket_appdata_len))
        || !TEST_true(SSL_new_session_ticket(serverssl))
        || !TEST_true(SSL_in_init(serverssl)))
        goto end;

    /* Now reject one send as transient. A working listener would resend. */
    send_data.fails_remaining = 1;

    ret = SSL_write_ex(serverssl, "msg", 3, &written);
    err = SSL_get_error(serverssl, ret);
    if (!TEST_int_eq(ret, 0)
        || !TEST_int_ne(err, SSL_ERROR_WANT_WRITE)
        || !TEST_int_ne(err, SSL_ERROR_WANT_READ)
        || !TEST_int_eq(send_data.fails_remaining, 0))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

/*
 * Test that a transient send failure on one listener connection does not
 * change what another connection of the same listener reports.
 *
 * All connections send through the listener's one network BIO, so a retry
 * flag kept on it would be seen by both. The filter BIO rejects a single send
 * as non-fatal: the connection which makes it must report SSL_ERROR_WANT_WRITE,
 * the other one must not, and a write on each must then be delivered.
 *
 * This uses real UDP sockets, as a datagram pair has only one peer.
 *
 * idx 0 runs with DTLS 1.2, idx 1 with DTLS 1.3.
 */
static int test_dtls_nonblocking_write_retry_two_conns(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client[2] = { NULL, NULL };
    SSL *server[2] = { NULL, NULL };
    BIO_ADDR *server_addr = NULL;
    BIO *filter = NULL;
    struct failing_send_data data;
    int server_fd = -1, client_fd[2] = { -1, -1 };
    int testresult = 0;
    size_t written = 0, readbytes = 0, i;
    char buf[16];
    int version = idx == 0 ? DTLS1_2_VERSION : DTLS1_3_VERSION;
    int ret;

#ifdef OPENSSL_NO_DTLS1_2
    if (idx == 0)
        return TEST_skip("DTLS 1.2 disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_3
    if (idx == 1)
        return TEST_skip("DTLS 1.3 disabled");
#endif

    memset(&data, 0, sizeof(data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version, &sctx, &cctx,
            cert, privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    if (!TEST_ptr(filter = push_failing_filter(SSL_get_wbio(listener), &data)))
        goto end;
    SSL_set0_wbio(listener, filter);

    for (i = 0; i < OSSL_NELEM(client); i++) {
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &client[i], &client_fd[i]))
            || !TEST_true(drive_until_connection_queued(listener, client[i]))
            || !TEST_ptr(server[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_true(create_ssl_connection(server[i], client[i],
                SSL_ERROR_NONE)))
            goto end;
    }

    /* Reject the next send, which is the first connection's. */
    data.fails_remaining = 1;
    ERR_clear_error();

    ret = SSL_write_ex(server[0], "one", 3, &written);
    if (!TEST_int_eq(ret, 0)
        || !TEST_int_eq(SSL_get_error(server[0], ret), SSL_ERROR_WANT_WRITE)
        || !TEST_true(SSL_net_write_desired(server[0])))
        goto end;

    /* The other connection is unaffected, and sends. */
    if (!TEST_true(SSL_write_ex(server[1], "two", 3, &written))
        || !TEST_size_t_eq(written, 3)
        || !TEST_false(SSL_net_write_desired(server[1])))
        goto end;

    /* The first connection's retry now goes through. */
    if (!TEST_true(SSL_write_ex(server[0], "one", 3, &written))
        || !TEST_size_t_eq(written, 3)
        || !TEST_false(SSL_net_write_desired(server[0])))
        goto end;

    if (!TEST_true(dtls_read_with_retry(client[0], buf, sizeof(buf),
            &readbytes))
        || !TEST_mem_eq(buf, readbytes, "one", 3)
        || !TEST_true(dtls_read_with_retry(client[1], buf, sizeof(buf),
            &readbytes))
        || !TEST_mem_eq(buf, readbytes, "two", 3))
        goto end;

    testresult = 1;
end:
    for (i = 0; i < OSSL_NELEM(client); i++) {
        SSL_free(server[i]);
        SSL_free(client[i]);
        if (client_fd[i] >= 0)
            BIO_closesocket(client_fd[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    return testresult;
}

/*
 * Read side counterpart of the write retry tests: a read on a non-blocking
 * listener connection with nothing to read must report SSL_ERROR_WANT_READ
 * with an empty error queue, and succeed once the client has sent something.
 *
 * Listener connections have no read BIO of their own, so this depends on
 * SSL_get_error() reporting a missing read BIO on such a connection as
 * SSL_ERROR_WANT_READ.
 */
static int test_dtls_nonblocking_read_retry(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    int testresult = 0;
    char buf[256];
    size_t written = 0, readbytes = 0;
    int ret;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), 0, 0, &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_mem_listener_conn(sctx, cctx, NULL, &listener,
            &clientssl, &serverssl, &client_addr)))
        goto end;

    if (!TEST_int_eq(SSL_get_blocking_mode(serverssl), 0))
        goto end;

    ERR_clear_error();
    ret = SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes);
    if (!TEST_int_eq(ret, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    /* The same read, repeated after the client sends, now goes through. */
    if (!TEST_true(SSL_write_ex(clientssl, "msg", 3, &written))
        || !TEST_size_t_eq(written, 3)
        || !TEST_true(SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, "msg", 3))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

#ifndef OPENSSL_NO_DTLS1_2
/*
 * Regression test for the receive-queue bound and its overflow policy: a
 * connection left unread must not accumulate an unbounded datagram queue,
 * and when the queue is full the oldest datagram is evicted, not the
 * newest. A parked connection is flooded past the cap with datagrams
 * carrying a sequence counter; the queue must stop at
 * OSSL_DTLS_RX_DEFAULT_MAX_QUEUED entries, with the head carrying
 * (flood - cap) and the tail (flood - 1). Under tail-drop the head would
 * still carry 0.
 */
static int test_dtls_listener_rx_queue_drops_oldest(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO *client_bio;
    SSL_CONNECTION *sc;
    DTLS_RX *rx;
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result, queued, i;
    unsigned char record[64];
    DGRAM_URXE *head, *tail;
    const unsigned char *head_data, *tail_data;
    unsigned int head_seq, tail_seq;
    int testresult = 0;
    const size_t cap = OSSL_DTLS_RX_DEFAULT_MAX_QUEUED;
    const size_t flood = cap + 64;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    if (!TEST_true(drive_until_connection_queued(listener, clientssl)))
        goto end;
    if (!TEST_ptr(serverssl = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    client_bio = SSL_get_rbio(clientssl);
    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;

    /*
     * The client SSL is never stepped again, so no retransmit can add
     * datagrams: every queued entry is one of ours, in order.
     */
    memset(record, 0xA5, sizeof(record));
    for (i = 0; i < flood; i++) {
        /* Stamp a big-endian sequence counter into the first four bytes. */
        record[0] = (unsigned char)(i >> 24);
        record[1] = (unsigned char)(i >> 16);
        record[2] = (unsigned char)(i >> 8);
        record[3] = (unsigned char)i;
        if (!TEST_int_eq(BIO_write(client_bio, record, sizeof(record)),
                (int)sizeof(record)))
            goto end;
        poll_item.revents = 0;
        if (!TEST_true(SSL_poll(&poll_item, 1, sizeof(poll_item),
                &poll_timeout, 0, &poll_result)))
            goto end;
    }

    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(rx = sc->listener_rx))
        goto end;
    /*
     * This test is single-threaded, but a mutex lock follows the normal
     * queue access pattern.
     */
    ossl_crypto_mutex_lock(rx->mutex);
    queued = ossl_list_urxe_num(&rx->urxe_pending);
    head = ossl_list_urxe_head(&rx->urxe_pending);
    tail = ossl_list_urxe_tail(&rx->urxe_pending);
    ossl_crypto_mutex_unlock(rx->mutex);

    if (!TEST_size_t_eq(queued, cap))
        goto end;

    /* The oldest datagrams were evicted: only the newest cap ones remain. */
    if (!TEST_ptr(head) || !TEST_ptr(tail))
        goto end;
    head_data = ossl_dgram_urxe_data(head);
    tail_data = ossl_dgram_urxe_data(tail);
    head_seq = ((unsigned int)head_data[0] << 24) | ((unsigned int)head_data[1] << 16)
        | ((unsigned int)head_data[2] << 8) | head_data[3];
    tail_seq = ((unsigned int)tail_data[0] << 24) | ((unsigned int)tail_data[1] << 16)
        | ((unsigned int)tail_data[2] << 8) | tail_data[3];
    if (!TEST_uint_eq(head_seq, (unsigned int)(flood - cap))
        || !TEST_uint_eq(tail_seq, (unsigned int)(flood - 1)))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_2 */

#if !defined(OPENSSL_NO_DTLS1_2) || !defined(OPENSSL_NO_DTLS1_3)
/* Tick the listener's incoming-connection pump once, without blocking. */
static void listener_tick(SSL *listener)
{
    SSL_POLL_ITEM poll_item;
    struct timeval poll_timeout;
    size_t poll_result = 0;

    poll_item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    poll_item.desc.value.ssl = listener;
    poll_item.events = SSL_POLL_EVENT_IC;
    poll_item.revents = 0;
    poll_timeout.tv_sec = 0;
    poll_timeout.tv_usec = 0;
    /* A failed poll means the tick did not run; treat it as no progress. */
    if (!SSL_poll(&poll_item, 1, sizeof(poll_item), &poll_timeout, 0,
            &poll_result))
        ERR_clear_error();
}

/* Step one client's handshake, tolerating the expected WANT_READ/WANT_WRITE. */
static int client_step(SSL *client)
{
    int ret = SSL_connect(client);
    int err = SSL_get_error(client, ret);

    if (ret <= 0 && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
        return 0;
    ERR_clear_error();
    return 1;
}

/*
 * Message-callback observation harness: counts outgoing ClientHellos of
 * the "active" client, so a test can confirm it kept retransmitting
 * while its datagrams were refused.
 */
typedef struct {
    SSL *active_client; /* client currently observed, or NULL */
    int active_client_ch; /* outgoing ClientHellos seen for it */
} QUEUE_CAP_OBS;

static void queue_cap_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    QUEUE_CAP_OBS *obs = arg;

    (void)version;
    if (!write_p || content_type != SSL3_RT_HANDSHAKE || buf == NULL || len < 1)
        return;

    if (ssl == obs->active_client
        && *(const unsigned char *)buf == SSL3_MT_CLIENT_HELLO)
        obs->active_client_ch++;
}

/*
 * Accelerated DTLS retransmit policy for these tests: 100 ms initial,
 * doubling, capped at 6 s, so retransmit-driven phases stay fast.
 */
static unsigned int queue_cap_timer_cb(SSL *ssl, unsigned int us)
{
    if (us == 0)
        return 100000;
    return us * 2 > 6000000 ? 6000000 : us * 2;
}

/*
 * Drive one client through the cookie exchange until the accept queue
 * reaches |target| entries.
 */
static int drive_client_to_promotion(SSL *listener, SSL *client,
    size_t target)
{
    int k;

    for (k = 0; k < 600; k++) {
        if (!client_step(client))
            return 0;
        listener_tick(listener);
        if (SSL_get_accept_connection_queue_len(listener) >= target)
            return 1;
        OSSL_sleep(10);
    }
    TEST_error("client was not queued within the iteration budget");
    return 0;
}

#define ACCEPT_CAP_TEST_LIMIT ((size_t)1)

/*
 * Regression test: SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS is a single
 * admission budget over both listener-owned tables, so the accept queue
 * is bounded. Client A fills the queue; client B, driven while full, must
 * be refused at admission with no state spent on it; after a drain, B is
 * admitted and completes its handshake: a full queue must not strand a
 * legitimate client. Runs for both DTLS versions.
 */
static int test_dtls_listener_accept_queue_capped_int(int version)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *accepted = NULL;
    SSL *client_a = NULL, *client_b = NULL;
    int fd_a = -1, fd_b = -1;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1, k;
    int testresult = 0;
    DTLS_LISTENER *dl;
    QUEUE_CAP_OBS obs;

    memset(&obs, 0, sizeof(obs));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version,
            &sctx, &cctx, cert, privkey)))
        goto err;

    SSL_CTX_set_msg_callback(cctx, queue_cap_msg_cb);
    SSL_CTX_set_msg_callback_arg(cctx, &obs);

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto err;

    /* One listener-owned connection at a time, pending or queued. */
    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, ACCEPT_CAP_TEST_LIMIT)))
        goto err;

    dl = (DTLS_LISTENER *)listener;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &client_a, &fd_a))
        || !TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &client_b, &fd_b)))
        goto err;
    /* Bound the runtime of the retransmit-driven phases below. */
    DTLS_set_timer_cb(client_a, queue_cap_timer_cb);
    DTLS_set_timer_cb(client_b, queue_cap_timer_cb);

    /* Phase 1: client A fills the accept queue to the cap. */
    if (!drive_client_to_promotion(listener, client_a, ACCEPT_CAP_TEST_LIMIT))
        goto err;
    /*
     * The pending table has no public accessor by design (the cap is
     * silent), so read its count directly, as the existing pending-cap
     * tests do; safe in these single-threaded tests.
     */
    if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener),
            ACCEPT_CAP_TEST_LIMIT)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               dl->pending_conns),
            0))
        goto err;

    /*
     * Phase 2: with the queue full, B must be refused at admission.
     * B keeps retransmitting on its accelerated timer; every tick must
     * show no pending connection created and the queue still at the cap.
     */
    obs.active_client = client_b;
    obs.active_client_ch = 0;
    for (k = 0; k < 400 && obs.active_client_ch < 3; k++) {
        if (!client_step(client_b))
            goto err;
        listener_tick(listener);
        if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener),
                ACCEPT_CAP_TEST_LIMIT)
            || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                                   dl->pending_conns),
                0))
            goto err;
        OSSL_sleep(5);
    }
    obs.active_client = NULL;
    if (!TEST_int_ge(obs.active_client_ch, 2)) {
        TEST_error("client B did not retransmit its ClientHello");
        goto err;
    }

    /*
     * Phase 3: drain the queue. B's retransmitted ClientHello is now
     * admitted, B completes the cookie exchange and is queued.
     */
    if (!TEST_ptr(accepted = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto err;
    SSL_free(accepted);
    accepted = NULL;
    if (!drive_client_to_promotion(listener, client_b, ACCEPT_CAP_TEST_LIMIT))
        goto err;

    /* Phase 4: the listener is usable afterwards; B's handshake completes. */
    if (!TEST_ptr(accepted = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto err;
    if (!TEST_true(create_ssl_connection(accepted, client_b,
            SSL_ERROR_NONE)))
        goto err;
    if (!TEST_int_eq(SSL_version(accepted), version))
        goto err;

    testresult = 1;

err:
    SSL_free(accepted);
    SSL_free(client_a);
    if (fd_a >= 0)
        BIO_closesocket(fd_a);
    SSL_free(client_b);
    if (fd_b >= 0)
        BIO_closesocket(fd_b);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_dtls_listener_accept_queue_capped(void)
{
    int ok = 1;

#ifndef OPENSSL_NO_DTLS1_2
    if (!test_dtls_listener_accept_queue_capped_int(DTLS1_2_VERSION))
        ok = 0;
#endif
#ifndef OPENSSL_NO_DTLS1_3
    if (!test_dtls_listener_accept_queue_capped_int(DTLS1_3_VERSION))
        ok = 0;
#endif
    return ok;
}

/*
 * Regression test for SSL_LISTENER_FLAG_NO_VALIDATE: a connection is
 * queued on its first datagram, so only the admission budget bounds the
 * accept queue there. With the budget at ACCEPT_CAP_TEST_LIMIT, at most
 * one listener-owned connection may exist at a time, and a drain must
 * admit a waiting client.
 */
static int test_dtls_listener_accept_queue_novalidate_capped(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *accepted = NULL;
    SSL *clients[3] = { NULL };
    int client_fds[3] = { -1, -1, -1 };
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1;
    int testresult = 0;
    int i, k;
    DTLS_LISTENER *dl;
#if !defined(OPENSSL_NO_DTLS1_3)
    const int version = DTLS1_3_VERSION;
#else
    const int version = DTLS1_2_VERSION;
#endif

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version,
            &sctx, &cctx, cert, privkey)))
        goto err;

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD | SSL_LISTENER_FLAG_NO_VALIDATE,
            &listener, &server_addr, &server_fd)))
        goto err;

    if (!TEST_true(SSL_set_generic_value_uint(listener,
            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS, ACCEPT_CAP_TEST_LIMIT)))
        goto err;

    dl = (DTLS_LISTENER *)listener;

    for (i = 0; i < 3; i++) {
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &clients[i], &client_fds[i])))
            goto err;
        DTLS_set_timer_cb(clients[i], queue_cap_timer_cb);
    }

    /*
     * Drive all three clients: one's first datagram queues its connection,
     * the other two are refused; the total must never exceed the budget.
     */
    for (k = 0; k < 100; k++) {
        for (i = 0; i < 3; i++)
            if (!client_step(clients[i]))
                goto err;
        listener_tick(listener);
        if (!TEST_size_t_le(SSL_get_accept_connection_queue_len(listener)
                    + ossl_dgram_conn_lookup_num_items(dl->pending_conns),
                ACCEPT_CAP_TEST_LIMIT))
            goto err;
        OSSL_sleep(2);
    }
    if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener),
            ACCEPT_CAP_TEST_LIMIT)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(
                               dl->pending_conns),
            0))
        goto err;

    /* Drain: the next retransmission from another client is admitted. */
    if (!TEST_ptr(accepted = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto err;
    SSL_free(accepted);
    accepted = NULL;

    /*
     * Client 0 was just accepted and freed; stepping only the other two
     * must refill the queue without exceeding the budget.
     */
    for (k = 0; k < 200
        && SSL_get_accept_connection_queue_len(listener) < ACCEPT_CAP_TEST_LIMIT;
        k++) {
        for (i = 1; i < 3; i++)
            if (!client_step(clients[i]))
                goto err;
        listener_tick(listener);
        if (!TEST_size_t_le(SSL_get_accept_connection_queue_len(listener)
                    + ossl_dgram_conn_lookup_num_items(dl->pending_conns),
                ACCEPT_CAP_TEST_LIMIT))
            goto err;
        OSSL_sleep(2);
    }
    if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener),
            ACCEPT_CAP_TEST_LIMIT))
        goto err;

    testresult = 1;

err:
    SSL_free(accepted);
    for (i = 0; i < 3; i++) {
        SSL_free(clients[i]);
        if (client_fds[i] >= 0)
            BIO_closesocket(client_fds[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Regression test: the demux free list must be bounded, so a transient
 * flood does not raise the listener's retained memory for its lifetime. A
 * parked connection's queue is filled to the cap, then freed; the released
 * URXEs must not leave more than DEMUX_MAX_FREE_URXE cached, and a fresh
 * handshake must still complete.
 */
static int test_dtls_listener_flood_then_handshake_int(int version)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    SSL *client2 = NULL, *serverssl2 = NULL;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1, client_fd = -1, client2_fd = -1;
    DTLS_LISTENER *dl;
    SSL_CONNECTION *sc;
    DTLS_RX *rx;
    unsigned char garbage[1200];
    size_t queued, i;
    int testresult = 0, k;
    const size_t cap = OSSL_DTLS_RX_DEFAULT_MAX_QUEUED;
    /* Fill the queue, then keep flooding across many more pump batches. */
    const size_t flood = cap + 128;

    memset(garbage, 0xA5, sizeof(garbage)); /* invalid content type */

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &clientssl, &client_fd)))
        goto end;

    dl = (DTLS_LISTENER *)listener;

    /* Complete the cookie exchange and promotion, then park the connection. */
    if (!drive_client_to_promotion(listener, clientssl, 1))
        goto end;
    if (!TEST_ptr(serverssl = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    for (i = 0; i < flood; i++) {
        /*
         * Send a raw datagram from the client's own endpoint, bypassing its
         * SSL object, so it is routed to the parked connection's queue.
         */
        if (!TEST_int_eq(BIO_write(SSL_get_rbio(clientssl), garbage,
                             (int)sizeof(garbage)),
                (int)sizeof(garbage)))
            goto end;
        listener_tick(listener);
    }
    /* Drain anything still in the kernel buffer. */
    for (k = 0; k < 50; k++) {
        listener_tick(listener);
        OSSL_sleep(2);
    }

    /* The receive queue is exactly at its cap, not at the flood size. */
    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(rx = sc->listener_rx))
        goto end;
    /*
     * This test is single-threaded, but a mutex lock follows the normal
     * queue access pattern.
     */
    ossl_crypto_mutex_lock(rx->mutex);
    queued = ossl_list_urxe_num(&rx->urxe_pending);
    ossl_crypto_mutex_unlock(rx->mutex);
    if (!TEST_size_t_eq(queued, cap))
        goto end;

    /* Freeing the parked connection releases its URXEs to the demux. */
    SSL_free(serverssl);
    serverssl = NULL;

    /*
     * The flood pushed cap URXEs through the free list, but the list is
     * capped at release time: at most DEMUX_MAX_FREE_URXE may be cached.
     */
    if (!TEST_size_t_le(ossl_dgram_demux_get_free_list_len(dl->demux),
            DEMUX_MAX_FREE_URXE))
        goto end;

    /* A fresh connection over the same listener must complete a handshake. */
    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &client2, &client2_fd)))
        goto end;
    if (!drive_client_to_promotion(listener, client2, 1))
        goto end;
    if (!TEST_ptr(serverssl2 = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;
    if (!TEST_true(create_ssl_connection(serverssl2, client2,
            SSL_ERROR_NONE)))
        goto end;
    if (!TEST_int_eq(SSL_version(serverssl2), version))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(serverssl2);
    SSL_free(client2);
    SSL_free(clientssl);
    if (client2_fd >= 0)
        BIO_closesocket(client2_fd);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_dtls_listener_flood_then_handshake(void)
{
    int ok = 1;

#ifndef OPENSSL_NO_DTLS1_2
    if (!test_dtls_listener_flood_then_handshake_int(DTLS1_2_VERSION))
        ok = 0;
#endif
#ifndef OPENSSL_NO_DTLS1_3
    if (!test_dtls_listener_flood_then_handshake_int(DTLS1_3_VERSION))
        ok = 0;
#endif
    return ok;
}

#ifndef OPENSSL_NO_DTLS1_2
static void get_pending_conn_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    *(SSL **)arg = ssl;
}

/* Has the listener's single pending connection sent its HVR? */
static int pending_conn_sent_hvr(DTLS_LISTENER *dl)
{
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;

    if (ossl_dgram_conn_lookup_num_items(dl->pending_conns) != 1)
        return 0;
    ossl_dgram_conn_lookup_foreach(dl->pending_conns, get_pending_conn_cb, &ssl);
    sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);
    return sc != NULL
        && sc->statem.hand_state == DTLS_ST_SW_HELLO_VERIFY_REQUEST;
}

/*
 * Regression test: a DTLS 1.2 pending connection which has sent an HVR and
 * then fails on a fatal alert from its peer must be freed on that tick, not
 * kept until the pending timeout.
 */
static int test_dtls12_listener_alert_after_hvr_frees_pending(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1, client_fd = -1;
    DTLS_LISTENER *dl;
    int testresult = 0, k;
    static const unsigned char alert[] = {
        /* Record header */
        SSL3_RT_ALERT, /* content type */
        (DTLS1_VERSION >> 8) & 0xff, /* protocol version hi byte */
        DTLS1_VERSION & 0xff, /* protocol version lo byte */
        0, 0, /* epoch */
        0, 0, 0, 0, 0, 1, /* record sequence */
        0, 2, /* record length */

        /* Alert */
        SSL3_AL_FATAL, /* level */
        SSL3_AD_HANDSHAKE_FAILURE /* description */
    };

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;
    dl = (DTLS_LISTENER *)listener;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &clientssl, &client_fd))
        || !client_step(clientssl))
        goto end;

    for (k = 0; k < 100 && !pending_conn_sent_hvr(dl); k++) {
        listener_tick(listener);
        OSSL_sleep(10);
    }
    if (!TEST_true(pending_conn_sent_hvr(dl)))
        goto end;

    if (!TEST_int_eq(BIO_write(SSL_get_wbio(clientssl), alert, sizeof(alert)),
            (int)sizeof(alert)))
        goto end;

    for (k = 0; k < 100
        && ossl_dgram_conn_lookup_num_items(dl->pending_conns) != 0;
        k++) {
        listener_tick(listener);
        OSSL_sleep(10);
    }
    if (!TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            0))
        goto end;

    testresult = 1;
end:
    SSL_free(clientssl);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_2 */

static int idle_pending_accept_calls;

static void idle_pending_info_cb(const SSL *ssl, int where, int ret)
{
    if ((where & SSL_CB_ACCEPT_EXIT) == SSL_CB_ACCEPT_EXIT)
        idle_pending_accept_calls++;
}

#define IDLE_PENDING_TICKS 20

typedef struct {
    int retry_sent; /* pending connections that have sent an HVR/HRR */
    int queued; /* pending connections with a datagram still queued */
} IDLE_PENDING_STATE;

static void idle_pending_state_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    IDLE_PENDING_STATE *st = arg;
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);
    DTLS_RX *rx;

    if (sc == NULL || sc->listener_rx == NULL) {
        st->queued++;
        return;
    }
    if (sc->hello_retry_request == SSL_HRR_PENDING
        || sc->statem.hand_state == DTLS_ST_SW_HELLO_VERIFY_REQUEST)
        st->retry_sent++;
    rx = sc->listener_rx;
    /*
     * This test is single-threaded, but a mutex lock follows the normal queue
     * access pattern.
     */
    ossl_crypto_mutex_lock(rx->mutex);
    if (!ossl_list_urxe_is_empty(&rx->urxe_pending))
        st->queued++;
    ossl_crypto_mutex_unlock(rx->mutex);
}

/*
 * Have both pending connections consumed everything sent to them? The
 * client's has sent its HVR/HRR, so has read its whole ClientHello, and
 * the junk datagram has been read since its connection exists; neither
 * has a datagram queued.
 */
static int idle_pending_settled(DTLS_LISTENER *dl)
{
    IDLE_PENDING_STATE st = { 0, 0 };

    if (ossl_dgram_conn_lookup_num_items(dl->pending_conns) != 2)
        return 0;
    ossl_dgram_conn_lookup_foreach(dl->pending_conns, idle_pending_state_cb,
        &st);
    return st.retry_sent == 1 && st.queued == 0;
}

/*
 * Regression test: a pending connection waiting for its peer must not be
 * driven on every listener tick. One pending connection has received a
 * junk datagram, another a ClientHello answered with an HVR/HRR. Ticking
 * the listener with nothing new arriving must not call SSL_accept() on
 * either; the client must then still complete its handshake.
 */
static int test_dtls_listener_idle_pending_not_driven_int(int version)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    SSL *junk = NULL;
    BIO_ADDR *server_addr = NULL;
    int server_fd = -1, client_fd = -1, junk_fd = -1;
    DTLS_LISTENER *dl;
    int testresult = 0, k;

    idle_pending_accept_calls = 0;
    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version,
            &sctx, &cctx, cert, privkey)))
        goto end;
    SSL_CTX_set_info_callback(sctx, idle_pending_info_cb);

    if (!TEST_true(create_udp_listener(sctx, SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;
    dl = (DTLS_LISTENER *)listener;

    if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &junk, &junk_fd))
        || !TEST_true(create_dtls_client_for_addr(cctx, server_addr,
            &clientssl, &client_fd)))
        goto end;

    /* A one-byte datagram, not a DTLS record. */
    if (!TEST_int_eq(BIO_write(SSL_get_wbio(junk), "", 1), 1)
        || !client_step(clientssl))
        goto end;

    /*
     * Tick until both connections have consumed what was sent to them and
     * a tick has driven neither. How many ticks that takes depends on how
     * many datagrams each pump reads. Without the fix no tick is quiet, so
     * this runs to its bound and the check below fails.
     */
    for (k = 0; k < 200; k++) {
        int prev = idle_pending_accept_calls;

        listener_tick(listener);
        if (idle_pending_accept_calls == prev && idle_pending_settled(dl))
            break;
        OSSL_sleep(10);
    }
    if (!TEST_true(idle_pending_settled(dl))
        || !TEST_int_gt(idle_pending_accept_calls, 0))
        goto end;

    idle_pending_accept_calls = 0;
    for (k = 0; k < IDLE_PENDING_TICKS; k++)
        listener_tick(listener);
    if (!TEST_int_eq(idle_pending_accept_calls, 0)
        || !TEST_size_t_eq(ossl_dgram_conn_lookup_num_items(dl->pending_conns),
            2))
        goto end;

    /* The client's next flight is still processed. */
    if (!drive_client_to_promotion(listener, clientssl, 1))
        goto end;
    if (!TEST_ptr(serverssl = SSL_accept_connection(listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_version(serverssl), version))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(junk);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    if (junk_fd >= 0)
        BIO_closesocket(junk_fd);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int test_dtls_listener_idle_pending_not_driven(void)
{
    int ok = 1;

#ifndef OPENSSL_NO_DTLS1_2
    if (!test_dtls_listener_idle_pending_not_driven_int(DTLS1_2_VERSION))
        ok = 0;
#endif
#ifndef OPENSSL_NO_DTLS1_3
    if (!test_dtls_listener_idle_pending_not_driven_int(DTLS1_3_VERSION))
        ok = 0;
#endif
    return ok;
}

/*
 * Gives each recvmmsg() at most one datagram, as the recvmsg() fallback does,
 * or for one call only, as many as *data says.
 */
static int one_dgram_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    size_t *batch = BIO_get_data(bio);
    BIO *next = BIO_next(bio);
    size_t max = 1;

    if (next == NULL)
        return 0;
    if (batch != NULL && *batch > 0)
        max = *batch;
    if (!BIO_recvmmsg(next, msg, stride, num_msg > max ? max : num_msg, flags,
            msgs_processed))
        return 0;
    if (batch != NULL)
        *batch = 0;
    return 1;
}

#define BIO_TYPE_ONE_DGRAM_FILTER (0x84 | BIO_TYPE_FILTER)

static BIO_METHOD *method_one_dgram = NULL;

/* Note: Not thread safe! */
static const BIO_METHOD *bio_f_one_dgram_filter(void)
{
    if (method_one_dgram == NULL) {
        method_one_dgram = BIO_meth_new(BIO_TYPE_ONE_DGRAM_FILTER,
            "One datagram per read filter");
        if (method_one_dgram == NULL
            || !BIO_meth_set_ctrl(method_one_dgram, failing_send_ctrl)
            || !BIO_meth_set_recvmmsg(method_one_dgram, one_dgram_recvmmsg))
            return NULL;
    }
    return method_one_dgram;
}

static unsigned int redrive_timer_cb(SSL *ssl, unsigned int us)
{
    return 3600U * 1000000U;
}

/* No retransmission timer may fire on the listener's side either */
static int redrive_pending_cb(SSL_CTX *ctx, SSL *ssl, void *arg)
{
    DTLS_set_timer_cb(ssl, redrive_timer_cb);
    return 1;
}

static void redrive_ch_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    if (write_p && content_type == SSL3_RT_HANDSHAKE && len > 0
        && *(const unsigned char *)buf == SSL3_MT_CLIENT_HELLO)
        (*(int *)arg)++;
}

static void redrive_idle_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(ssl);
    DTLS_RX *rx;

    if (sc != NULL && sc->listener_idle && sc->listener_rx != NULL) {
        rx = sc->listener_rx;
        /*
         * This test is single-threaded, but a mutex lock follows the normal
         * queue access pattern.
         */
        ossl_crypto_mutex_lock(rx->mutex);
        if (ossl_list_urxe_is_empty(&rx->urxe_pending))
            (*(size_t *)arg)++;
        ossl_crypto_mutex_unlock(rx->mutex);
    }
}

/* Are all |n| pending connections waiting for their peers? */
static int redrive_all_idle(DTLS_LISTENER *dl, size_t n)
{
    size_t idle = 0;

    if (ossl_dgram_conn_lookup_num_items(dl->pending_conns) != n)
        return 0;
    ossl_dgram_conn_lookup_foreach(dl->pending_conns, redrive_idle_cb, &idle);
    return idle == n;
}

#define REDRIVE_MAX_CLIENTS (DTLS_LISTENER_MAX_DRIVE_PASSES + 2)
#define REDRIVE_POLL_TIMEOUT_SEC 10

typedef struct {
    int version;
    SSL_CTX *sctx, *cctx;
    SSL *listener;
    BIO_ADDR *server_addr;
    int server_fd;
    size_t batch; /* datagrams the listener's next read may take */
    size_t nclients;
    SSL *clients[REDRIVE_MAX_CLIENTS];
    int fds[REDRIVE_MAX_CLIENTS];
    int ch_count[REDRIVE_MAX_CLIENTS]; /* ClientHellos each has sent */
} REDRIVE_FIXTURE;

static void redrive_teardown(REDRIVE_FIXTURE *fx)
{
    size_t i;

    for (i = 0; i < REDRIVE_MAX_CLIENTS; i++) {
        SSL_free(fx->clients[i]);
        if (fx->fds[i] >= 0)
            BIO_closesocket(fx->fds[i]);
    }
    SSL_free(fx->listener);
    BIO_ADDR_free(fx->server_addr);
    if (fx->server_fd >= 0)
        BIO_closesocket(fx->server_fd);
    SSL_CTX_free(fx->sctx);
    SSL_CTX_free(fx->cctx);
    BIO_meth_free(method_one_dgram);
    method_one_dgram = NULL;
}

/*
 * A listener which reads one datagram at a time, with |nclients| pending
 * connections which have all sent their HVR/HRR and are waiting for their
 * peers.
 */
static int redrive_setup(REDRIVE_FIXTURE *fx, int version, uint64_t flags,
    size_t nclients)
{
    BIO *sockbio, *filter;
    size_t i;
    int k;

    memset(fx, 0, sizeof(*fx));
    fx->version = version;
    fx->server_fd = -1;
    for (i = 0; i < REDRIVE_MAX_CLIENTS; i++)
        fx->fds[i] = -1;
    fx->nclients = nclients;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version,
            &fx->sctx, &fx->cctx, cert, privkey)))
        return 0;
    SSL_CTX_set_new_pending_conn_cb(fx->sctx, redrive_pending_cb, NULL);

    if (!TEST_true(create_udp_listener(fx->sctx, flags, &fx->listener,
            &fx->server_addr, &fx->server_fd)))
        return 0;

    if (!TEST_ptr(sockbio = SSL_get_rbio(fx->listener))
        || !TEST_ptr(filter = BIO_new(bio_f_one_dgram_filter())))
        return 0;
    BIO_set_data(filter, &fx->batch);
    BIO_set_init(filter, 1);
    if (!TEST_true(BIO_up_ref(sockbio))) {
        BIO_free(filter);
        return 0;
    }
    BIO_push(filter, sockbio);
    SSL_set0_rbio(fx->listener, filter);

    for (i = 0; i < nclients; i++) {
        if (!TEST_true(create_dtls_client_for_addr(fx->cctx, fx->server_addr,
                &fx->clients[i], &fx->fds[i])))
            return 0;
        DTLS_set_timer_cb(fx->clients[i], redrive_timer_cb);
        /* Each ClientHello is one datagram */
        SSL_set_options(fx->clients[i], SSL_OP_NO_QUERY_MTU);
        SSL_set_mtu(fx->clients[i], 1800);
        SSL_set_msg_callback(fx->clients[i], redrive_ch_cb);
        SSL_set_msg_callback_arg(fx->clients[i], &fx->ch_count[i]);
        if (!client_step(fx->clients[i]))
            return 0;
    }

    for (k = 0; k < 200; k++) {
        if (redrive_all_idle((DTLS_LISTENER *)fx->listener, nclients))
            return 1;
        listener_tick(fx->listener);
        OSSL_sleep(10);
    }
    return TEST_true(redrive_all_idle((DTLS_LISTENER *)fx->listener, nclients));
}

static int redrive_send_junk(REDRIVE_FIXTURE *fx, size_t i)
{
    return TEST_int_eq(BIO_write(SSL_get_wbio(fx->clients[i]), "", 1), 1);
}

/* Have client |i| send its second ClientHello */
static int redrive_send_ch2(REDRIVE_FIXTURE *fx, size_t i)
{
    int k;

    for (k = 0; k < 30 && fx->ch_count[i] < 2; k++) {
        if (!client_step(fx->clients[i]))
            return 0;
        OSSL_sleep(10);
    }
    return TEST_int_eq(fx->ch_count[i], 2);
}

/* Accept the queued connection and complete client |i|'s handshake */
static int redrive_finish(REDRIVE_FIXTURE *fx, size_t i)
{
    SSL *serverssl = NULL;
    int ok;

    ok = TEST_size_t_eq(SSL_get_accept_connection_queue_len(fx->listener), 1)
        && TEST_ptr(serverssl = SSL_accept_connection(fx->listener,
                        SSL_ACCEPT_CONNECTION_NO_BLOCK))
        && TEST_true(create_ssl_connection(serverssl, fx->clients[i],
            SSL_ERROR_NONE))
        && TEST_int_eq(SSL_version(serverssl), fx->version);
    SSL_free(serverssl);
    return ok;
}

static int redrive_params(int idx, int *version, uint64_t *flags)
{
    *version = (idx & 1) != 0 ? DTLS1_3_VERSION : DTLS1_2_VERSION;
    *flags = (idx & 2) != 0 ? 0 : SSL_LISTENER_FLAG_SINGLE_THREAD;
#ifdef OPENSSL_NO_DTLS1_3
    if (*version == DTLS1_3_VERSION)
        return TEST_skip("DTLS 1.3 disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_2
    if (*version == DTLS1_2_VERSION)
        return TEST_skip("DTLS 1.2 disabled");
#endif
#ifndef OPENSSL_THREADS
    if (*flags == 0)
        return TEST_skip("no threads");
#endif
    return -1;
}

/*
 * Regression test: input which driving one pending connection takes off the
 * socket for another must be driven without waiting for the socket.
 *
 * Junk from |njunk| idle pending connections, then the remaining client's
 * second ClientHello, are queued on the socket. Each drive reads the next
 * datagram for the next connection; the last takes the ClientHello off the
 * socket. With one junk connection a single tick must promote the client.
 * With more than one tick's passes can follow, SSL_poll() must tick again
 * rather than sleep on the empty socket.
 *
 * idx bits 0-1: see redrive_params(). bit 2: the client is the first socket,
 * not the last, which varies the pending table order. bit 3: |njunk| is
 * DTLS_LISTENER_MAX_DRIVE_PASSES, else 1.
 */
static int test_dtls_listener_redrive(int idx)
{
    REDRIVE_FIXTURE fx;
    int version, ret, testresult = 0;
    uint64_t flags;
    size_t i, njunk = (idx & 8) != 0 ? DTLS_LISTENER_MAX_DRIVE_PASSES : 1;
    size_t ci = (idx & 4) != 0 ? 0 : njunk;
    SSL_POLL_ITEM item;
    struct timeval timeout;
    size_t result_count = 0;
    OSSL_TIME start;

    if ((ret = redrive_params(idx, &version, &flags)) >= 0)
        return ret;

    if (!redrive_setup(&fx, version, flags, njunk + 1))
        goto end;

    for (i = 0; i <= njunk; i++)
        if (i != ci && !redrive_send_junk(&fx, i))
            goto end;
    if (!redrive_send_ch2(&fx, ci))
        goto end;
    OSSL_sleep(50);

    if (njunk == 1) {
        listener_tick(fx.listener);
    } else {
        item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        item.desc.value.ssl = fx.listener;
        item.events = SSL_POLL_EVENT_IC;
        item.revents = 0;
        timeout.tv_sec = REDRIVE_POLL_TIMEOUT_SEC;
        timeout.tv_usec = 0;
        start = ossl_time_now();
        if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout, 0,
                &result_count))
            || !TEST_uint64_t_lt(ossl_time2seconds(ossl_time_subtract(ossl_time_now(),
                                     start)),
                REDRIVE_POLL_TIMEOUT_SEC / 2)
            || !TEST_size_t_eq(result_count, 1)
            || !TEST_uint64_t_ne(item.revents & SSL_POLL_EVENT_IC, 0))
            goto end;
    }

    if (!redrive_finish(&fx, ci))
        goto end;

    testresult = 1;
end:
    redrive_teardown(&fx);
    return testresult;
}

typedef struct {
    uint16_t ports[2];
    size_t n;
} REDRIVE_ORDER;

static void redrive_order_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    REDRIVE_ORDER *order = arg;

    if (order->n < 2)
        order->ports[order->n] = BIO_ADDR_rawport(peer);
    order->n++;
}

static int redrive_client_port(REDRIVE_FIXTURE *fx, size_t i, uint16_t *port)
{
    BIO_ADDR *addr = BIO_ADDR_new();
    union BIO_sock_info_u info;
    int ok;

    info.addr = addr;
    ok = TEST_ptr(addr)
        && TEST_true(BIO_sock_info(fx->fds[i], BIO_SOCK_INFO_ADDRESS, &info));
    if (ok)
        *port = BIO_ADDR_rawport(addr);
    BIO_ADDR_free(addr);
    return ok;
}

/*
 * Regression test: input queued for a pending connection already driven in
 * the same pass must be driven.
 *
 * Two idle pending connections, F and S, in the order a tick collects them.
 * The socket holds junk from F, junk twice from S, then F's second
 * ClientHello, and the tick's first read takes two datagrams. F is driven
 * first and reads the next datagram, S's junk. S is driven next and takes
 * F's ClientHello off the socket. One tick must promote F.
 *
 * idx: see redrive_params().
 */
static int test_dtls_listener_redrive_driven_earlier(int idx)
{
    REDRIVE_FIXTURE fx;
    REDRIVE_ORDER order;
    int version, ret, testresult = 0;
    uint64_t flags;
    uint16_t port0 = 0;
    size_t f, s;

    if ((ret = redrive_params(idx, &version, &flags)) >= 0)
        return ret;

    if (!redrive_setup(&fx, version, flags, 2))
        goto end;

    /* The pending table is unchanged until the tick, so it collects in this order */
    memset(&order, 0, sizeof(order));
    ossl_dgram_conn_lookup_foreach(((DTLS_LISTENER *)fx.listener)->pending_conns,
        redrive_order_cb, &order);
    if (!TEST_size_t_eq(order.n, 2)
        || !redrive_client_port(&fx, 0, &port0))
        goto end;
    f = order.ports[0] == port0 ? 0 : 1;
    s = 1 - f;

    if (!redrive_send_junk(&fx, f)
        || !redrive_send_junk(&fx, s)
        || !redrive_send_junk(&fx, s)
        || !redrive_send_ch2(&fx, f))
        goto end;
    OSSL_sleep(50);

    fx.batch = 2;
    listener_tick(fx.listener);
    if (!redrive_finish(&fx, f))
        goto end;

    testresult = 1;
end:
    redrive_teardown(&fx);
    return testresult;
}

typedef struct {
    SSL *writer; /* established client */
    int sent;
} REDRIVE_CONN_POLL;

/* On the pending connection's reply to its ClientHello, send app data */
static void redrive_sh_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    REDRIVE_CONN_POLL *cp = arg;

    if (write_p && content_type == SSL3_RT_HANDSHAKE && len > 0
        && *(const unsigned char *)buf == SSL3_MT_SERVER_HELLO && !cp->sent
        && SSL_write(cp->writer, "x", 1) == 1)
        cp->sent = 1;
}

static void redrive_set_sh_cb(SSL *ssl, const BIO_ADDR *peer, void *arg)
{
    SSL_set_msg_callback(ssl, redrive_sh_cb);
    SSL_set_msg_callback_arg(ssl, arg);
}

/*
 * Regression test: a wait on an accepted connection must not sleep while
 * the listener's tick has left input on a pending connection.
 *
 * One client is accepted. The socket then holds junk from
 * DTLS_LISTENER_MAX_DRIVE_PASSES idle pending connections and another
 * client's second ClientHello, which the tick in SSL_poll()'s blocking
 * translation takes off the socket with its last pass. SSL_POLL_FLAG_NO_
 * HANDLE_EVENTS keeps the readout before it from ticking. When the
 * ClientHello is driven the accepted client sends data, so SSL_poll() on
 * the accepted connection returns then; otherwise it sleeps to its timeout.
 *
 * idx: see redrive_params().
 */
static int test_dtls_listener_conn_poll_pending_input(int idx)
{
    REDRIVE_FIXTURE fx;
    REDRIVE_CONN_POLL cp;
    int version, ret, testresult = 0, k;
    uint64_t flags;
    size_t i, njunk = DTLS_LISTENER_MAX_DRIVE_PASSES;
    size_t ei = njunk + 1, ci = njunk;
    SSL *serverssl = NULL;
    SSL_POLL_ITEM item;
    struct timeval timeout;
    size_t result_count = 0;
    OSSL_TIME start;
    char buf[16];

    if ((ret = redrive_params(idx, &version, &flags)) >= 0)
        return ret;

    if (!redrive_setup(&fx, version, flags, njunk + 2))
        goto end;

    /* Accept client ei */
    if (!redrive_send_ch2(&fx, ei))
        goto end;
    for (k = 0; k < 200
        && SSL_get_accept_connection_queue_len(fx.listener) == 0;
        k++) {
        listener_tick(fx.listener);
        OSSL_sleep(10);
    }
    if (!TEST_ptr(serverssl = SSL_accept_connection(fx.listener,
                      SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_true(create_ssl_connection(serverssl, fx.clients[ei],
            SSL_ERROR_NONE)))
        goto end;

    /* Let any post-handshake messages settle */
    for (k = 0; k < 20; k++) {
        if (!TEST_int_le(SSL_read(fx.clients[ei], buf, sizeof(buf)), 0)
            || !TEST_int_le(SSL_read(serverssl, buf, sizeof(buf)), 0))
            goto end;
        listener_tick(fx.listener);
        OSSL_sleep(10);
    }
    ERR_clear_error();
    if (!TEST_true(redrive_all_idle((DTLS_LISTENER *)fx.listener, njunk + 1)))
        goto end;

    memset(&cp, 0, sizeof(cp));
    cp.writer = fx.clients[ei];
    ossl_dgram_conn_lookup_foreach(((DTLS_LISTENER *)fx.listener)->pending_conns,
        redrive_set_sh_cb, &cp);

    for (i = 0; i < njunk; i++)
        if (!redrive_send_junk(&fx, i))
            goto end;
    if (!redrive_send_ch2(&fx, ci))
        goto end;
    OSSL_sleep(50);

    item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    item.desc.value.ssl = serverssl;
    item.events = SSL_POLL_EVENT_R;
    item.revents = 0;
    timeout.tv_sec = REDRIVE_POLL_TIMEOUT_SEC;
    timeout.tv_usec = 0;
    start = ossl_time_now();
    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
        || !TEST_uint64_t_lt(ossl_time2seconds(ossl_time_subtract(ossl_time_now(),
                                 start)),
            REDRIVE_POLL_TIMEOUT_SEC / 2)
        || !TEST_true(cp.sent)
        || !TEST_size_t_eq(result_count, 1)
        || !TEST_uint64_t_ne(item.revents & SSL_POLL_EVENT_R, 0)
        || !TEST_int_eq(SSL_read(serverssl, buf, sizeof(buf)), 1))
        goto end;

    if (!redrive_finish(&fx, ci))
        goto end;

    testresult = 1;
end:
    SSL_free(serverssl);
    redrive_teardown(&fx);
    return testresult;
}

/* Fails every receive permanently */
static int failing_recv_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    *msgs_processed = 0;
    ERR_raise(ERR_LIB_BIO, BIO_R_UNSUPPORTED_METHOD);
    return 0;
}

#define BIO_TYPE_FAILING_RECV_FILTER (0x85 | BIO_TYPE_FILTER)

/*
 * Regression test: a listener whose network BIO has failed permanently must
 * not report pending input. Its ticks fail before driving anything, so a
 * dl->pending_input set before the failure is never cleared.
 */
static int test_dtls_listener_fatal_no_pending_input(void)
{
    SSL_CTX *sctx = NULL;
    SSL *listener = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO_METHOD *meth = NULL;
    BIO *sockbio, *filter = NULL;
    DTLS_LISTENER *dl;
    int server_fd = -1, testresult = 0;

    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD, &listener, &server_addr,
            &server_fd)))
        goto end;
    dl = (DTLS_LISTENER *)listener;

    if (!TEST_ptr(meth = BIO_meth_new(BIO_TYPE_FAILING_RECV_FILTER,
                      "Failing datagram recv filter"))
        || !TEST_true(BIO_meth_set_ctrl(meth, failing_send_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(meth, failing_recv_recvmmsg))
        || !TEST_ptr(sockbio = SSL_get_rbio(listener))
        || !TEST_ptr(filter = BIO_new(meth)))
        goto end;
    BIO_set_init(filter, 1);
    if (!TEST_true(BIO_up_ref(sockbio)))
        goto end;
    BIO_push(filter, sockbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    /* Input left undriven, then the BIO fails */
    dl->pending_input = 1;
    if (!TEST_int_eq(ossl_dtls_tick(dl), -1)
        || !TEST_true(dl->fatal)
        || !TEST_true(dl->pending_input)
        || !TEST_false(ossl_dtls_listener_has_pending_input(listener)))
        goto end;

    testresult = 1;
end:
    ERR_clear_error();
    BIO_free(filter);
    SSL_free(listener);
    BIO_meth_free(meth);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    return testresult;
}
#endif /* !OPENSSL_NO_DTLS1_2 || !OPENSSL_NO_DTLS1_3 */

#ifndef OPENSSL_NO_DTLS1_3
/*
 * Expire the connection's retransmission timer once the listener's demux has
 * read from the network, i.e. after dtls1_read_bytes() has checked for a
 * timeout but before the record layer reports that nothing arrived.
 */
static long expire_timer_on_recv_cb(BIO *b, int oper, const char *argp,
    size_t len, int argi, long argl, int ret, size_t *processed)
{
    SSL_CONNECTION *sc = (SSL_CONNECTION *)BIO_get_callback_arg(b);

    if (sc != NULL && oper == (BIO_CB_RECVMMSG | BIO_CB_RETURN)) {
        sc->d1->next_timeout = ossl_ticks2time(1);
        BIO_set_callback_arg(b, NULL);
    }
    return ret;
}

/*
 * A DTLS 1.3 server keeps its retransmission timer running after the
 * handshake until the client ACKs the NewSessionTickets. If that timer
 * expires during an SSL_read() which finds no record, dtls1_read_failed()
 * marks the read BIO as wanting a read. A connection created by a listener
 * has no read BIO, so this must not dereference it.
 */
static int test_dtls13_listener_conn_read_timeout(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *serverssl = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO *netbio = NULL;
    SSL_CONNECTION *sc;
    const char msg[] = "still alive";
    char buf[64];
    size_t written, readbytes;
    int i, ret, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_3_VERSION, DTLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;

    SSL_set_connect_state(clientssl);
    for (i = 0; i < 100 && serverssl == NULL; i++) {
        if (!TEST_true(client_step(clientssl)))
            goto end;
        listener_tick(listener);
        serverssl = SSL_accept_connection(listener,
            SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }

    /* Don't read on the client, so the tickets are never ACKed */
    if (!TEST_ptr(serverssl)
        || !TEST_true(create_bare_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE, 0, 0)))
        goto end;

    if (!TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr_null(SSL_get_rbio(serverssl))
        || !TEST_true(SSL_is_init_finished(serverssl))
        || !TEST_false(ossl_time_is_zero(sc->d1->next_timeout)))
        goto end;

    /* Only let the timer expire from the BIO callback */
    sc->d1->next_timeout = ossl_time_infinite();
    netbio = SSL_get_rbio(listener);
    BIO_set_callback_arg(netbio, (char *)sc);
    BIO_set_callback_ex(netbio, expire_timer_on_recv_cb);

    ret = SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes);
    if (!TEST_false(ret)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_ptr_null(BIO_get_callback_arg(netbio)))
        goto end;

    /* The connection must still be usable */
    if (!TEST_false(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_int_eq(SSL_get_error(clientssl, 0), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_write_ex(clientssl, msg, sizeof(msg), &written))
        || !TEST_true(dtls_read_with_retry(serverssl, buf, sizeof(buf),
            &readbytes))
        || !TEST_mem_eq(buf, readbytes, msg, sizeof(msg)))
        goto end;

    testresult = 1;
end:
    if (netbio != NULL) {
        BIO_set_callback_ex(netbio, NULL);
        BIO_set_callback_arg(netbio, NULL);
    }
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}
#endif /* OPENSSL_NO_DTLS1_3 */

/*
 * ASAN fails for this test when transfer of bio reference ownership to DTLS
 * ssl listener object is mishandled.
 */
static int test_dtls_set0_bio_leak(void)
{
    int testresult = 0;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    BIO *bio = NULL;

    ctx = SSL_CTX_new(DTLS_server_method());
    if (!TEST_ptr(ctx))
        goto end;

    ssl = SSL_new_listener(ctx, SSL_LISTENER_FLAG_SINGLE_THREAD);
    if (!TEST_ptr(ssl))
        goto end;

    bio = BIO_new(BIO_s_dgram_mem());
    if (!TEST_ptr(bio))
        goto end;

    /*
     * obtain reference to bio and pass it to SSL as reader bio
     */
    if (!TEST_true(BIO_up_ref(bio)))
        goto end;
    SSL_set0_rbio(ssl, bio);

    /*
     * obtain reference to bio and pass it to SSL as writer bio
     */
    if (!TEST_true(BIO_up_ref(bio)))
        goto end;
    SSL_set0_wbio(ssl, bio);

    /*
     * try to trigger reference leak. Setting the same bio to
     * ssl instance must free the reference to bio. The caller
     * to SSL_set0_{r,w}bio() always looses ownership.
     */
    if (!TEST_true(BIO_up_ref(bio)))
        goto end;
    SSL_set0_rbio(ssl, bio);

    if (!TEST_true(BIO_up_ref(bio)))
        goto end;
    SSL_set0_wbio(ssl, bio);

    testresult = 1;

end:
    BIO_free(bio);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    return testresult;
}

OPT_TEST_DECLARE_USAGE("certfile privkeyfile\n")

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(cert = test_get_argument(0))
        || !TEST_ptr(privkey = test_get_argument(1)))
        return 0;

    /* Basic listener creation and configuration tests */
    ADD_TEST(test_dtls_new_listener);
#ifndef OPENSSL_NO_DTLS1_2
    ADD_TEST(test_dtls_new_listener_dtls12);
#endif

    /* BIO management tests */
    ADD_TEST(test_dtls_listener_bio);

    /* Listener API tests */
    ADD_TEST(test_dtls_get0_listener_non_dtls_listener);
    ADD_TEST(test_dtls_get0_listener_listener);
    ADD_TEST(test_dtls_listen_basic);
    ADD_TEST(test_dtls_listen_wrong_type);

    /* Accept connection tests */
    ADD_TEST(test_dtls_accept_connection_wrong_type);
    ADD_TEST(test_dtls_accept_connection_empty_no_block);
    ADD_TEST(test_dtls_accept_connection_no_bio_no_block);
    ADD_TEST(test_dtls_accept_connection_no_bio_block);

    /* Queue length tests */
    ADD_TEST(test_dtls_queue_len_wrong_type);
    ADD_TEST(test_dtls_queue_len_empty);

    /* Peer address tests */
    ADD_TEST(test_dtls_get_peer_addr_no_peer);
    ADD_TEST(test_dtls_get_peer_addr_listener);
#if !defined(OPENSSL_NO_UNIX_SOCK) && !defined(OPENSSL_NO_DTLS1_3)
    ADD_TEST(test_dtls_listener_cookie_hmac_long_addr);
#endif

    /* Error handling and edge case tests */
    ADD_TEST(test_dtls_new_listener_null_ctx);
    ADD_TEST(test_tls_new_listener_fails);
    ADD_TEST(test_dtls_new_listener_from_returns_null);
    ADD_TEST(test_dtls_listen_ex_returns_error);

    /* DTLS 1.2 connection tests */
#ifndef OPENSSL_NO_DTLS1_2
    ADD_TEST(test_dtls12_connection_with_hvr);
    ADD_TEST(test_dtls12_connection_without_hvr);
#endif

#ifndef OPENSSL_NO_DTLS1_3
    /* DTLS 1.3 connection tests */
    ADD_TEST(test_dtls13_connection_with_hrr);
    ADD_TEST(test_dtls13_connection_without_hrr);
    ADD_TEST(test_dtls13_listener_epoch0_app_data);
    ADD_TEST(test_dtls13_listener_keyupdate_app_data_classification);

    /* Mixed version tests */
#ifndef OPENSSL_NO_DTLS1_2
    ADD_TEST(test_dtls_mixed_12_hvr_and_13_hrr);
#endif

    /* Concurrent client tests */
    ADD_TEST(test_dtls_concurrent_clients_real_sockets);
#endif /* OPENSSL_NO_DTLS1_3 */

    /* SSL_poll() specific tests */
    ADD_TEST(test_dtls_poll_conn_event_w);
    ADD_TEST(test_dtls_poll_conn_dgram_pair_readable);
    ADD_TEST(test_dtls_poll_conn_no_events_before_data);
#ifndef OPENSSL_NO_DTLS1_3
    ADD_ALL_TESTS(test_dtls13_poll_conn_held_app_data, 2);
#endif
    ADD_TEST(test_dtls_poll_listener_multiple_events);
    ADD_TEST(test_dtls_poll_conn_event_ec);
    ADD_ALL_TESTS(test_dtls_poll_one_tick_per_listener, 4);
    ADD_TEST(test_dtls_poll_null_item);
#if defined(OPENSSL_THREADS)
    ADD_ALL_TESTS(test_dtls_poll_shared_listener, 8);
    ADD_MFAIL_TEST(test_dtls_poll_registration_failure);
    ADD_ALL_TESTS(test_dtls_poll_cleanup_order, OSSL_NELEM(poll_cleanup_cases));
    ADD_TEST(test_dtls_poll_notification_generation);
#endif

#ifndef OPENSSL_NO_DTLS1_3
    /* Message buffering test */
    ADD_TEST(test_dtls13_listener_msg_buffering);
#endif /* OPENSSL_NO_DTLS1_3 */

    /* Time callback tests */
    ADD_TEST(test_dtls_listener_time_callback_basic);
    ADD_TEST(test_dtls_listener_time_callback_invalid);

    /* Pending timeout tests */
    ADD_TEST(test_dtls_listener_pending_timeout_basic);
    ADD_TEST(test_dtls_listener_pending_timeout_invalid);

    /* Blocking mode tests */
    ADD_TEST(test_dtls_blocking_mode);
    ADD_TEST(test_dtls_blocking_mode_failed_set_is_inert);
    ADD_TEST(test_dtls_accept_wait_requires_mode_and_flag);
    ADD_TEST(test_dtls_blocking_write);
    ADD_TEST(test_buffer_bio_sendmmsg_nonfatal);
    ADD_TEST(test_buffer_bio_sendmmsg_overflow);
    ADD_ALL_TESTS(test_dtls_nonblocking_write_retry, 2);
    ADD_TEST(test_dtls_nonblocking_write_fatal);
#ifndef OPENSSL_NO_DTLS1_2
    ADD_ALL_TESTS(test_dtls_nonblocking_handshake_flush_failure, 4);
#endif
    ADD_ALL_TESTS(test_dtls_nonblocking_write_dgram_pair_full, 4);
    ADD_TEST(test_dtls_nonblocking_read_retry);
    ADD_TEST(test_dtls_blocking_write_listener_failed);
#ifndef OPENSSL_NO_DTLS1_3
    ADD_ALL_TESTS(test_dtls_blocking_ticket_listener_failed, 2);
#endif
    ADD_ALL_TESTS(test_dtls_nonblocking_write_retry_two_conns, 2);
    ADD_TEST(test_dtls_listener_wait_honours_pending_write);
    ADD_ALL_TESTS(test_dtls_listener_drops_unsendable_pending, 2);
    ADD_TEST(test_dtls_listener_no_rbio_no_pending_work);

    /* SSL object ownership tests (run with ASAN to detect leaks/double-frees) */
    ADD_TEST(test_ssl_ownership_pending_conn_leak);
    ADD_TEST(test_ssl_ownership_incoming_conn_leak);
#ifndef OPENSSL_NO_DTLS1_3
    ADD_TEST(test_ssl_ownership_three_conn_states);
#endif
    ADD_TEST(test_ssl_ownership_set_rbio_pending_leak);
    ADD_TEST(test_ssl_ownership_accept_free_no_double_free);
    ADD_TEST(test_ssl_ownership_set_rbio_incoming_leak);
    ADD_TEST(test_ssl_ownership_multiple_pending_leak);
    ADD_TEST(test_ssl_ownership_pending_timeout_cleanup);
#ifndef OPENSSL_NO_DTLS1_2
    ADD_MFAIL_ALL_NO_CHECK_TESTS(test_dtls_listener_ssl_clear_mfail, 2);
    ADD_ALL_TESTS(test_dtls_listener_free_after_peer_change, 2);
    ADD_TEST(test_dtls_listener_promote_after_peer_change);
#endif

    /* Max number of pending connections tests */
    ADD_TEST(test_dtls_listener_max_pending_conns_api);
    ADD_TEST(test_dtls_listener_max_pending_conns_invalid);
    ADD_TEST(test_dtls_listener_max_dgram_size_api);
    ADD_TEST(test_dtls_listener_max_dgram_size_functional);
    ADD_TEST(test_pending_conn_cap_enforcement);
    ADD_TEST(test_pending_cap_with_timeout);
    ADD_TEST(test_pending_timeout_expires_oldest_first);
    ADD_TEST(test_dgram_conn_lookup_shared_key);
    ADD_ALL_TESTS(test_dgram_conn_lookup_grows, 2);
#if defined(OPENSSL_THREADS)
    ADD_TEST(test_dgram_conn_lookup_rcu_threads);
#endif
#ifndef OPENSSL_NO_UNIX_SOCK
    ADD_TEST(test_dgram_conn_lookup_key_len);
#endif
    ADD_TEST(test_pending_timeout_clock_step_back);
    ADD_TEST(test_dtls_listener_duplicate_peer_addr_refused);
    ADD_ALL_TESTS(test_dtls_listener_run_queue, 2);
#ifndef OPENSSL_NO_DTLS1_3
    ADD_TEST(test_dtls13_listener_hrr_not_on_timer);
    ADD_ALL_TESTS(test_dtls13_listener_hrr_lost, 2);
    ADD_ALL_TESTS(test_dtls13_listener_no_validate_hrr_deadline, 3);
#endif

    /* Datagram demux tests */
    ADD_ALL_TESTS(test_dgram_demux_route_decline, 2);
    ADD_TEST(test_dgram_demux_batch_pump);
    ADD_TEST(test_dgram_demux_batch_handler);
    ADD_ALL_TESTS(test_dtls_listener_tick_many, 2);
#ifndef OPENSSL_NO_DTLS1_3
    ADD_TEST(test_dtls13_listener_hrr_repeated);
    ADD_ALL_TESTS(test_dtls13_listener_hrr_larger_than_hello, 2);
#endif
    ADD_TEST(test_dtls_listener_stamp_order);
    ADD_TEST(test_dtls_listener_accept_order);
    ADD_TEST(test_dtls_listener_passes_over_orphans);
    ADD_TEST(test_dtls_listener_route_batch);
    ADD_ALL_TESTS(test_dgram_demux_urxe_addr_reuse, 2);
    ADD_ALL_TESTS(test_dgram_demux_yield_batch, 3);
    ADD_TEST(test_dtls_listener_yields_batch_to_pending_cb);
    ADD_ALL_TESTS(test_dtls_listener_frees_detached_pending, 2);
#ifndef OPENSSL_NO_DTLS1_3
    ADD_ALL_TESTS(test_dtls_listener_keeps_orphan_to_end_of_call, 2);
#endif
#if defined(OPENSSL_THREADS)
    ADD_TEST(test_dgram_demux_free_list_stress);
    ADD_TEST(test_dgram_demux_pump_waits_for_non_reader);
    ADD_TEST(test_dgram_demux_reader_rereads_after_skip);
    ADD_TEST(test_dgram_demux_reader_leaves_reread);
    ADD_TEST(test_dgram_demux_reader_fails_after_skip);
    ADD_TEST(test_dgram_demux_reader_rereads_are_limited);
#endif

    /* new_pending_conn_cb tests (DTLS listener) */
    ADD_TEST(test_new_pending_cb_allow_all);
    ADD_TEST(test_new_pending_cb_reject_all);
    ADD_TEST(test_new_pending_cb_blocked_by_cap);
    ADD_TEST(test_new_pending_cb_all_denied_under_cap);
    ADD_TEST(test_new_pending_cb_alternate);
    /* Blocking SSL_poll() wakeup tests */
#if defined(OPENSSL_THREADS)
    ADD_TEST(test_dtls_notifier_signalled_on_accept_queue_push);
    ADD_TEST(test_dtls_poll_listener_enters_blocking_section);
#endif
    ADD_TEST(test_dtls_poll_conn_honours_retransmit_timer);
    ADD_TEST(test_dtls_timer_stopped_when_retransmits_exhausted);

    /* Receive-queue bound regression test */
#ifndef OPENSSL_NO_DTLS1_2
    ADD_TEST(test_dtls_listener_rx_queue_drops_oldest);
#endif
#if !defined(OPENSSL_NO_DTLS1_2) || !defined(OPENSSL_NO_DTLS1_3)
    /*
     * Accept-queue bound regression tests; the first runs every enabled
     * DTLS version, the NO_VALIDATE one runs a single version.
     */
    ADD_TEST(test_dtls_listener_accept_queue_capped);
    ADD_TEST(test_dtls_listener_accept_queue_novalidate_capped);
    /* Demux free-list bound regression test; runs every enabled version */
    ADD_TEST(test_dtls_listener_flood_then_handshake);
    ADD_TEST(test_dtls_listener_idle_pending_not_driven);
    ADD_ALL_TESTS(test_dtls_listener_redrive, 16);
    ADD_ALL_TESTS(test_dtls_listener_redrive_driven_earlier, 4);
    ADD_ALL_TESTS(test_dtls_listener_conn_poll_pending_input, 4);
    ADD_TEST(test_dtls_listener_fatal_no_pending_input);
#endif
#ifndef OPENSSL_NO_DTLS1_3
    ADD_TEST(test_dtls13_listener_conn_read_timeout);
#endif
#ifndef OPENSSL_NO_DTLS1_2
    ADD_TEST(test_dtls12_listener_alert_after_hvr_frees_pending);
#endif

    ADD_TEST(test_dtls_set0_bio_leak);
    return 1;
}
