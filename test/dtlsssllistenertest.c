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
#include <time.h>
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

#if defined(OPENSSL_SYS_WINDOWS)
#include <winsock2.h>
#include <mstcpip.h>
#include <mswsock.h>

#if defined(__MINGW32__) && !defined(SIO_UDP_NETRESET)
#define SIO_UDP_NETRESET _WSAIOW(IOC_VENDOR, 15)
#endif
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

static CRYPTO_malloc_fn demux_oom_base_malloc;
static CRYPTO_realloc_fn demux_oom_base_realloc;
static CRYPTO_free_fn demux_oom_base_free;
static int demux_oom_armed;
static int demux_oom_hits;

/* The smallest allocation the demux makes for a datagram buffer */
#define DEMUX_OOM_MIN_SIZE 1024

/* Fail the next datagram buffer allocation, once, if armed. */
static void *demux_oom_malloc(size_t num, const char *file, int line)
{
    if (demux_oom_armed && num >= DEMUX_OOM_MIN_SIZE) {
        demux_oom_armed = 0;
        demux_oom_hits++;
        return NULL;
    }
    return demux_oom_base_malloc(num, file, line);
}

static void *demux_oom_realloc(void *ptr, size_t num, const char *file,
    int line)
{
    if (demux_oom_armed && num >= DEMUX_OOM_MIN_SIZE) {
        demux_oom_armed = 0;
        demux_oom_hits++;
        return NULL;
    }
    return demux_oom_base_realloc(ptr, num, file, line);
}

/*
 * Raise the demux's MTU, so that its receive buffers have to grow, and pump it
 * with the next datagram buffer allocation made to fail. Returns the result of
 * the pump, or -1 if the fixture could not be set up.
 */
static int demux_pump_with_failed_resize(DGRAM_DEMUX *demux, unsigned int mtu)
{
    int ret;

    if (!ossl_dgram_demux_set_mtu(demux, mtu)
        || !CRYPTO_set_mem_functions(demux_oom_malloc, demux_oom_realloc,
            demux_oom_base_free))
        return -1;

    ERR_clear_error();
    demux_oom_hits = 0;
    demux_oom_armed = 1;
    ret = ossl_dgram_demux_pump(demux);
    demux_oom_armed = 0;
    CRYPTO_set_mem_functions(demux_oom_base_malloc, demux_oom_base_realloc,
        demux_oom_base_free);
    return ret;
}

/*
 * A failure to allocate a datagram buffer says nothing about the socket, and
 * can pass. It must not be kept as the demux's permanent error, which would
 * fail every connection on the listener from then on. This holds when a new
 * buffer is needed and when an existing one has to grow for a larger MTU.
 */
static int test_dtls_demux_alloc_failure_not_permanent(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL;
    BIO_ADDR *client_addr = NULL;
    DTLS_LISTENER *dl;
    int ret, wrapped = 0, testresult = 0;

    if (!mfail_is_installed())
        return TEST_skip("the allocator cannot be replaced without MFAIL");

    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new(DTLS_client_method()))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr)))
        goto end;
    dl = (DTLS_LISTENER *)listener;

    CRYPTO_get_mem_functions(&demux_oom_base_malloc, &demux_oom_base_realloc,
        &demux_oom_base_free);
    if (!TEST_true(CRYPTO_set_mem_functions(demux_oom_malloc,
            demux_oom_realloc, demux_oom_base_free)))
        goto end;
    wrapped = 1;

    ERR_clear_error();
    demux_oom_hits = 0;
    demux_oom_armed = 1;
    ret = ossl_dgram_demux_pump(dl->demux);
    demux_oom_armed = 0;
    CRYPTO_set_mem_functions(demux_oom_base_malloc, demux_oom_base_realloc,
        demux_oom_base_free);
    wrapped = 0;

    if (!TEST_int_eq(demux_oom_hits, 1)
        || !TEST_int_eq(ret, DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL)
        || !TEST_ulong_eq(ossl_dgram_demux_get_error(dl->demux), 0)
        || !TEST_false(ossl_dtls_listener_has_failed(dl))
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    /* The next pump allocates normally and finds nothing to read. */
    ret = ossl_dgram_demux_pump(dl->demux);
    if (!TEST_int_ne(ret, DGRAM_DEMUX_PUMP_RES_PERMANENT_FAIL)
        || !TEST_ulong_eq(ossl_dgram_demux_get_error(dl->demux), 0)
        || !TEST_false(ossl_dtls_listener_has_failed(dl)))
        goto end;

    /* Growing a buffer for a larger MTU must not be a permanent failure. */
    ret = demux_pump_with_failed_resize(dl->demux, 9000);
    if (!TEST_int_eq(demux_oom_hits, 1)
        || !TEST_int_eq(ret, DGRAM_DEMUX_PUMP_RES_TRANSIENT_FAIL)
        || !TEST_ulong_eq(ossl_dgram_demux_get_error(dl->demux), 0)
        || !TEST_false(ossl_dtls_listener_has_failed(dl))
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    testresult = 1;
end:
    demux_oom_armed = 0;
    if (wrapped)
        CRYPTO_set_mem_functions(demux_oom_base_malloc, demux_oom_base_realloc,
            demux_oom_base_free);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    ERR_clear_error();
    return testresult;
}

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
    int translation_started;
    int registered;
};

/* End injection at the last listener's post-registration readiness recheck. */
static long poll_registration_bio_cb(BIO *bio, int oper, const char *argp,
    size_t len, int cmd, long argl, int ret, size_t *processed)
{
    struct poll_registration_test *registration = (void *)BIO_get_callback_arg(bio);

    if (oper == (BIO_CB_CTRL | BIO_CB_RETURN)
        && cmd == BIO_CTRL_GET_RPOLL_DESCRIPTOR && ret > 0)
        registration->translation_started = 1;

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
    BIO *registration_bio[2] = { NULL, NULL };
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
    for (i = 0; i < OSSL_NELEM(listener); ++i) {
        registration_bio[i] = SSL_get_rbio(listener[i]);
        BIO_set_callback_arg(registration_bio[i], (char *)&registration);
        BIO_set_callback_ex(registration_bio[i], poll_registration_bio_cb);
    }
    /* R makes this item's post-registration recheck call BIO_pending(). */
    items[1].events = SSL_POLL_EVENT_R;

    /*
     * Sweep bookkeeping and registration allocations without assuming their
     * number or order. Failure before translation has no failing item to report.
     * A positive timeout exercises blocking translation. The BIO callback
     * ends injection once both listeners are registered, before the later
     * readout can allocate receive buffers or perform other event processing.
     */
    MFAIL_start();
    ret = SSL_poll(items, OSSL_NELEM(items), sizeof(items[0]), &timeout,
        SSL_POLL_FLAG_NO_HANDLE_EVENTS, &count);
    MFAIL_end();
    if (!TEST_int_eq(ret, mfail_was_triggered() ? 0 : 1)
        || !TEST_size_t_eq(count, !ret && registration.translation_started ? 1 : 0))
        goto end;
    if (!ret && !registration.translation_started
        && (!TEST_int_eq(ERR_GET_LIB(ERR_peek_last_error()), ERR_LIB_CRYPTO)
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()), ERR_R_MALLOC_FAILURE)))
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
    for (i = 0; i < OSSL_NELEM(listener); ++i) {
        if (registration_bio[i] != NULL) {
            BIO_set_callback_ex(registration_bio[i], NULL);
            BIO_set_callback_arg(registration_bio[i], NULL);
        }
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

#if defined(OPENSSL_THREADS)
struct nested_poll_cb_data {
    SSL *listener;
    SSL *conn;
    size_t waiters;
    int entered;
    int returned;
};

/*
 * Poll the already-established connection from inside the pending connection
 * callback. The outer SSL_poll() must not hold a listener registration yet,
 * because a nested poll cannot finish waiting for a notifier cycle which the
 * outer registration keeps open. If one is held, signal the notifier first, as
 * another thread's demux would while the outer poll waits, so that a
 * regression deadlocks the nested poll instead of passing unnoticed.
 */
static int nested_poll_pending_cb(SSL_CTX *ctx, SSL *newssl, void *arg)
{
    struct nested_poll_cb_data *data = arg;
    SSL_POLL_ITEM item = { 0 };
    struct timeval timeout = { 0, 10000 };
    size_t count = 0;
    DTLS_LISTENER *dl = (DTLS_LISTENER *)data->listener;

    data->entered++;
    ossl_crypto_mutex_lock(dl->mutex);
    data->waiters = dl->cur_blocking_waiters;
    ossl_crypto_mutex_unlock(dl->mutex);
    if (data->waiters > 0 && !poll_signal_listener(data->listener))
        return 0;
    item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    item.desc.value.ssl = data->conn;
    item.events = SSL_POLL_EVENT_EC;
    if (SSL_poll(&item, 1, sizeof(item), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &count))
        data->returned++;
    return 0; /* Veto the unrelated incoming connection. */
}

/*
 * Calling SSL_poll() from a pending connection callback is not supported; see
 * SSL_poll(3). This only guards against a deadlock should an application do it
 * anyway: the outer poll must have ticked the listener, and so run the
 * callback, before it registered on the listener's notifier. Otherwise the
 * nested poll's cleanup would wait for a registration which cannot be released
 * until the nested poll returns.
 */
static int test_dtls_poll_nested_in_pending_cb(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client = NULL, *server = NULL, *newclient = NULL;
    BIO *cbio;
    BIO_ADDR *addr = NULL, *newaddr = NULL;
    struct in_addr ina;
    SSL_POLL_ITEM items[2] = { 0 };
    struct timeval timeout = { 0, 100000 };
    struct nested_poll_cb_data data = { 0 };
    struct poll_watchdog watchdog = { 0 };
    CRYPTO_THREAD *thread = NULL;
    int ok = 0, ret, i;
    size_t count = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE, &listener, &client, &addr))
        || !TEST_true(drive_until_connection_queued(listener, client))
        || !TEST_ptr(server = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_true(create_ssl_connection(server, client, SSL_ERROR_NONE)))
        goto end;

    data.listener = listener;
    data.conn = server;
    SSL_CTX_set_new_pending_conn_cb(sctx, nested_poll_pending_cb, &data);

    /*
     * A second client on the same datagram pair, from a different source
     * port, is a new peer to the listener. No socket is involved, so its
     * ClientHello is on the listener's side as soon as it is written.
     */
    ina.s_addr = htonl(INADDR_LOOPBACK);
    cbio = SSL_get_wbio(client);
    if (!TEST_ptr(newaddr = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(newaddr, AF_INET, &ina, sizeof(ina),
            htons(12346)))
        || !TEST_int_eq(BIO_dgram_set0_local_addr(cbio, newaddr), 1))
        goto end;

    newaddr = NULL; /* ownership transferred */
    if (!TEST_true(BIO_up_ref(cbio))
        || !TEST_ptr(newclient = SSL_new(cctx)))
        goto end;

    SSL_set_bio(newclient, cbio, cbio);
    SSL_set_connect_state(newclient);
    /* Queues a ClientHello, provoking the callback during translation. */
    ret = SSL_connect(newclient);
    if (!TEST_int_eq(SSL_get_error(newclient, ret), SSL_ERROR_WANT_READ))
        goto end;

    /* The same connection twice: EC registers the listener, R then ticks it. */
    for (i = 0; i < 2; i++) {
        items[i].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        items[i].desc.value.ssl = server;
    }
    items[0].events = SSL_POLL_EVENT_EC;
    items[1].events = SSL_POLL_EVENT_R;

    if (!TEST_ptr(thread = poll_watchdog_start(&watchdog)))
        goto end;
    ok = TEST_true(SSL_poll(items, 2, sizeof(items[0]), &timeout,
             SSL_POLL_FLAG_NO_HANDLE_EVENTS, &count))
        && TEST_int_eq(data.entered, 1)
        && TEST_size_t_eq(data.waiters, 0)
        && TEST_int_eq(data.returned, 1);
end:
    poll_watchdog_stop(&watchdog, thread);
    SSL_free(newclient);
    SSL_free(server);
    SSL_free(client);
    SSL_free(listener);
    BIO_ADDR_free(addr);
    BIO_ADDR_free(newaddr);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return ok;
}
#endif

#if (defined(__linux__) && defined(IP_RECVERR)) || defined(OPENSSL_SYS_WINDOWS)
/*
 * Have the kernel report, or stop reporting, the error caused by a datagram
 * sent to a peer which is no longer there. Linux reports it only when
 * IP_RECVERR is set; Windows reports it unless SIO_UDP_CONNRESET and
 * SIO_UDP_NETRESET are turned off.
 */
static int udp_peer_errors_enable(int fd, int enable)
{
#if defined(OPENSSL_SYS_WINDOWS)
    BOOL behaviour = enable ? TRUE : FALSE;
    DWORD returned = 0;

    return WSAIoctl(fd, SIO_UDP_CONNRESET, &behaviour, sizeof(behaviour), NULL,
               0, &returned, NULL, NULL)
        == 0
        && WSAIoctl(fd, SIO_UDP_NETRESET, &behaviour, sizeof(behaviour), NULL,
               0, &returned, NULL, NULL)
        == 0;
#else
    int on = enable != 0;

    return setsockopt(fd, SOL_IP, IP_RECVERR, &on, sizeof(on)) == 0;
#endif
}

/*
 * An ICMP error concerning one peer, reported on the listener's shared socket
 * (Linux IP_RECVERR, Windows WSAECONNRESET), must not affect other connections
 * of the listener.
 *
 * Two connections are established on one listener. The first peer's socket is
 * closed and a datagram is sent to it, so the kernel queues an error for the
 * shared socket. A read on the unrelated second connection then encounters
 * that error, but the socket itself still works: the second connection must
 * go on to receive its peer's application data.
 *
 * idx 0: DTLS 1.2, the kernel is stopped from reporting the error at all
 * idx 1: DTLS 1.2, the kernel reports the error
 * idx 2: DTLS 1.3, the kernel is stopped from reporting the error at all
 * idx 3: DTLS 1.3, the kernel reports the error
 */
static int test_dtls_listener_peer_udp_error_scope(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client[2] = { NULL, NULL };
    SSL *server[2] = { NULL, NULL };
    BIO_ADDR *addr = NULL;
    int sfd = -1, cfd[2] = { -1, -1 }, ok = 0, ret;
    size_t i, n = 0;
    char buf[256];
    const int version = (idx & 2) != 0 ? DTLS1_3_VERSION : DTLS1_2_VERSION;

#ifdef OPENSSL_NO_DTLS1_3
    if (version == DTLS1_3_VERSION)
        return TEST_skip("DTLS 1.3 disabled");
#endif
#ifdef OPENSSL_NO_DTLS1_2
    if (version == DTLS1_2_VERSION)
        return TEST_skip("DTLS 1.2 disabled");
#endif

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), version, version, &sctx, &cctx, cert,
            privkey))
        || !TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &addr, &sfd))
        || !TEST_true(SSL_set_blocking_mode(listener, 0)))
        goto end;

    for (i = 0; i < OSSL_NELEM(client); i++)
        if (!TEST_true(create_dtls_client_for_addr(cctx, addr, &client[i], &cfd[i]))
            || !TEST_true(drive_until_connection_queued(listener, client[i]))
            || !TEST_ptr(server[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_true(create_ssl_connection(server[i], client[i],
                SSL_ERROR_NONE))
            || !TEST_int_eq(SSL_version(server[i]), version)
            || !TEST_int_eq(SSL_version(client[i]), version))
            goto end;

    if (!TEST_true(udp_peer_errors_enable(sfd, (idx & 1) != 0)))
        goto end;

    /* Close the first peer and write to it, provoking an ICMP port unreachable. */
    BIO_closesocket(cfd[0]);
    cfd[0] = -1;
    if (!TEST_true(SSL_write_ex(server[0], "to-closed-peer", 14, &n)))
        goto end;

    OSSL_sleep(20);

    /* The second connection may see the first peer's error or nothing yet. */
    ERR_set_mark();
    ret = SSL_read_ex(server[1], buf, sizeof(buf), &n);
    if (ERR_peek_last_error() != 0)
        TEST_info("read on the second connection reported error 0x%lx",
            ERR_peek_last_error());
    ERR_pop_to_mark();
    if (!TEST_false(ret))
        goto end;

    /* The shared socket is still usable for the second connection's peer. */
    if (!TEST_true(SSL_write_ex(client[1], "still healthy", 13, &n)))
        goto end;

    OSSL_sleep(10);
    ok = TEST_true(dtls_read_with_retry(server[1], buf, sizeof(buf), &n))
        && TEST_mem_eq(buf, n, "still healthy", 13);
end:
    for (i = 0; i < OSSL_NELEM(client); i++) {
        SSL_free(server[i]);
        SSL_free(client[i]);
        if (cfd[i] >= 0)
            BIO_closesocket(cfd[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(addr);
    if (sfd >= 0)
        BIO_closesocket(sfd);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return ok;
}
#endif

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
    int have_peer = 0, wrapped = 0, ret;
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
    have_peer = 1;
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
    /* Remove any stale entry before freeing the object on a failing run. */
    if (have_peer)
        ossl_dtls_listener_unregister_established_conn(listener, &probe.peer);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    ERR_clear_error();
    return testresult;
}
#endif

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
 * before the poll registers on the listener, so no registration is there to
 * be signalled. Mode 2 also polls S1, so finding its data aborts translation.
 * Modes 1 and 3 use the BIO callback to signal after registration. Run each
 * with the notifier enabled and with SINGLE_THREAD as a control. The watchdog
 * never operates on SSL objects: no trigger needs a second thread using DTLS.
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

    /*
     * The callback must complete a notification cycle. The datagram for S1 is
     * demuxed before the poll registers on the listener, so it must not.
     */
    if (!single_thread
        && !TEST_int_eq(dl->notify_generation != generation,
            mode == 1 || mode == 3))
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

struct demux_sibling_call {
    SSL *sibling;
    int write, in_cb, hits, result;
};

/*
 * Call a sibling connection while the demux is receiving, as a callback on the
 * receive BIO can. The call must not wait for the receive that it is part of.
 */
static long demux_sibling_call_cb(BIO *bio, int oper, const char *argp,
    size_t len, int cmd, long argl, int ret, size_t *processed)
{
    struct demux_sibling_call *c = (void *)BIO_get_callback_arg(bio);
    struct timeval tv;
    size_t written;
    int infinite;

    if (oper != BIO_CB_RECVMMSG || c->in_cb)
        return ret;

    c->in_cb = 1;
    c->hits++;
    if (c->write)
        c->result = SSL_write_ex(c->sibling, "x", 1, &written);
    else
        c->result = SSL_get_event_timeout(c->sibling, &tv, &infinite);
    c->in_cb = 0;
    return ret;
}

/*
 * A call on one connection of a listener, made from a receive BIO callback of
 * the listener while another connection is receiving, must not deadlock on the
 * demux. Reading the listener's retained failure state takes no lock that is
 * held while receiving. The watchdog never operates on SSL objects.
 *
 * idx 0/1: SSL_get_event_timeout() on the sibling, then SSL_write_ex().
 * idx 2/3: the same with SSL_LISTENER_FLAG_SINGLE_THREAD.
 */
static int test_dtls_listener_sibling_call_while_receiving(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *client[2] = { NULL, NULL };
    SSL *server[2] = { NULL, NULL };
    BIO_ADDR *addr = NULL;
    BIO *rbio = NULL;
    int server_fd = -1, client_fd[2] = { -1, -1 };
    struct demux_sibling_call call = { 0 };
    struct poll_watchdog watchdog = { 0 };
    CRYPTO_THREAD *thread = NULL;
    size_t i, readbytes;
    char buf[1];
    int single_thread = idx / 2, ok = 0;

#ifdef OPENSSL_NO_DTLS1_2
    return TEST_skip("DTLS 1.2 disabled");
#endif
    if (!create_ssl_ctx_pair(NULL, DTLS_server_method(), DTLS_client_method(),
            DTLS1_2_VERSION, DTLS1_2_VERSION, &sctx, &cctx, cert, privkey)
        || !create_udp_listener(sctx,
            single_thread ? SSL_LISTENER_FLAG_SINGLE_THREAD : 0,
            &listener, &addr, &server_fd))
        goto end;
    for (i = 0; i < OSSL_NELEM(client); ++i) {
        if (!create_dtls_client_for_addr(cctx, addr, &client[i], &client_fd[i])
            || !drive_until_connection_queued(listener, client[i])
            || !TEST_ptr(server[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_true(create_ssl_connection(server[i], client[i], SSL_ERROR_NONE))
            || !TEST_true(SSL_set_blocking_mode(server[i], 0)))
            goto end;
    }

    call.sibling = server[1];
    call.write = idx % 2;
    if (!TEST_ptr(rbio = SSL_get_rbio(listener)))
        goto end;
    BIO_set_callback_arg(rbio, (char *)&call);
    BIO_set_callback_ex(rbio, demux_sibling_call_cb);

    if (!TEST_ptr(thread = poll_watchdog_start(&watchdog)))
        goto end;

    /* With nothing to read, this receives from the network and finds none. */
    ERR_clear_error();
    if (!TEST_false(SSL_read_ex(server[0], buf, sizeof(buf), &readbytes))
        || !TEST_int_eq(SSL_get_error(server[0], 0), SSL_ERROR_WANT_READ)
        || !TEST_int_ge(call.hits, 1)
        || !TEST_int_eq(call.result, 1))
        goto end;
    ok = 1;
end:
    poll_watchdog_stop(&watchdog, thread);
    if (rbio != NULL) {
        BIO_set_callback_ex(rbio, NULL);
        BIO_set_callback_arg(rbio, NULL);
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
    ERR_clear_error();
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
    struct failing_send_data *arm_on_reject; /* made to fail once a send is rejected */
    SSL *tick_on_reject; /* listener to tick, as another thread would, once a send is rejected */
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
        if (data->arm_on_reject != NULL)
            data->arm_on_reject->fails_remaining = 1;
        if (data->tick_on_reject != NULL) {
            /*
             * Another thread ticking the listener meanwhile. A write waits only
             * for the socket to become writable, so nothing in the wait itself
             * receives. The tick finds the failure the receive filter was just
             * armed with. Its diagnostic is not the caller's.
             */
            SSL_free(SSL_accept_connection(data->tick_on_reject,
                SSL_ACCEPT_CONNECTION_NO_BLOCK));
            ERR_clear_error();
        }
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
    OSSL_TIME start;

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

    /*
     * Read what the client sent after the handshake, then send close_notify.
     * A wait for the silent client should last until its deadline, and the
     * client's own close_notify should wake a wait before its deadline.
     */
    if (!TEST_true(SSL_set_blocking_mode(serverssl, 0)))
        goto end;
    do {
        ret = SSL_read_ex(serverssl, buf, sizeof(buf), &readbytes);
    } while (ret == 1);
    if (!TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ)
        || !TEST_true(SSL_set_blocking_mode(serverssl, 1)))
        goto end;

    SSL_shutdown(serverssl);
    if (!TEST_int_ne(SSL_get_shutdown(serverssl) & SSL_SENT_SHUTDOWN, 0))
        goto end;

    start = ossl_time_now();
    if (!TEST_true(ossl_dtls_block_until_ready(serverssl, SSL_POLL_EVENT_R,
            ossl_time_add(start, ossl_ms2time(60)), 0)))
        goto end;

    if (!TEST_uint64_t_ge(ossl_time2us(ossl_time_subtract(ossl_time_now(), start)),
            30000))
        goto end;

    SSL_shutdown(clientssl);

    start = ossl_time_now();
    if (!TEST_true(ossl_dtls_block_until_ready(serverssl, SSL_POLL_EVENT_R,
            ossl_time_add(start, ossl_seconds2time(30)), 0)))
        goto end;

    if (!TEST_uint64_t_lt(ossl_time2seconds(ossl_time_subtract(ossl_time_now(), start)),
            15))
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
 * Fail the listener's receive permanently with EIO. Accepting ticks the
 * listener, which receives from the socket and so finds the failure. The
 * diagnostic is left for the connection, not the caller.
 */
static int fail_listener_receive(SSL *listener, struct failing_send_data *recv_data)
{
    recv_data->fatal_errno = EIO;
    recv_data->fails_remaining = 1;
    if (!TEST_ptr_null(SSL_accept_connection(listener,
            SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_int_eq(recv_data->fails_remaining, 0))
        return 0;
    ERR_clear_error();
    return 1;
}

/*
 * The write of a connection whose listener has failed must report a permanent
 * failure with the listener's error. The error is a system one, so
 * SSL_get_error() reports SSL_ERROR_SYSCALL.
 */
static int listener_failed_write_is_syscall(int ret, int err)
{
    unsigned long error = ERR_peek_last_error();

    return TEST_int_eq(ret, 0)
        && TEST_int_eq(err, SSL_ERROR_SYSCALL)
        && TEST_int_eq(ERR_GET_LIB(error), ERR_LIB_SYS)
        && TEST_int_eq(ERR_GET_REASON(error), EIO);
}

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
 * uses a real UDP socket, but it never waits on it.
 *
 * idx 0: the listener's receive is made to fail once the send has been
 *        rejected, so the wait fails at once
 * idx 1: the listener has already failed when the write starts, so the write
 *        fails before it sends and the filter is never reached
 */
static int test_dtls_blocking_write_listener_failed(int idx)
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

    if (idx == 1) {
        /*
         * The listener has failed before the write starts, so the write fails
         * at once. The send which would be rejected is never made.
         */
        if (!TEST_true(fail_listener_receive(listener, &recv_data)))
            goto end;
        send_data.fails_remaining = 1;

        ret = SSL_write_ex(serverssl, "msg", 3, &written);
        err = SSL_get_error(serverssl, ret);
        if (!listener_failed_write_is_syscall(ret, err)
            || !TEST_int_eq(send_data.fails_remaining, 1))
            goto end;
    } else {
        /*
         * Reject one send as transient, and fail the listener's receive for
         * good once it has been. The connection is sound when the write starts,
         * so the write sends. The send is rejected, and the filter then ticks
         * the listener, as another thread would, so that the failure is found
         * while the connection waits for the socket.
         */
        recv_data.fatal_errno = EIO;
        send_data.arm_on_reject = &recv_data;
        send_data.tick_on_reject = listener;
        send_data.fails_remaining = 1;
        ERR_clear_error();

        ret = SSL_write_ex(serverssl, "msg", 3, &written);
        err = SSL_get_error(serverssl, ret);
        if (!TEST_int_eq(ret, 0)
            || !TEST_int_ne(err, SSL_ERROR_WANT_WRITE)
            || !TEST_int_ne(err, SSL_ERROR_WANT_READ)
            || !TEST_int_eq(send_data.fails_remaining, 0)
            || !TEST_int_eq(recv_data.fails_remaining, 0))
            goto end;
    }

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
 *        machine flushes. The listener fails once the first send has been
 *        rejected, so the wait for the socket fails
 * idx 1: a ticket with 5200 bytes of application data, larger than the
 *        buffering BIO, which is sent directly by the record layer. The
 *        listener fails as for idx 0
 * idx 2: as idx 0, but the listener has failed before the write starts, so
 *        the write fails before it sends
 * idx 3: as idx 1, but the listener has failed before the write starts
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
    size_t ticket_appdata_len = (idx & 1) == 0 ? 0 : sizeof(ticket_appdata);
    int prefail = (idx & 2) != 0;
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

    if (prefail) {
        /* The send which would be rejected is never made. */
        if (!TEST_true(fail_listener_receive(listener, &recv_data)))
            goto end;
        send_data.fails_remaining = 1;

        ret = SSL_write_ex(serverssl, "msg", 3, &written);
        err = SSL_get_error(serverssl, ret);
        if (!listener_failed_write_is_syscall(ret, err)
            || !TEST_int_eq(send_data.fails_remaining, 1))
            goto end;
    } else {
        /*
         * Reject one send as transient, and fail the listener's receive for
         * good once it has been, by a tick of the listener during the wait for
         * the socket.
         */
        recv_data.fatal_errno = EIO;
        send_data.arm_on_reject = &recv_data;
        send_data.tick_on_reject = listener;
        send_data.fails_remaining = 1;
        ERR_clear_error();

        ret = SSL_write_ex(serverssl, "msg", 3, &written);
        err = SSL_get_error(serverssl, ret);
        if (!TEST_int_eq(ret, 0)
            || !TEST_int_ne(err, SSL_ERROR_WANT_WRITE)
            || !TEST_int_ne(err, SSL_ERROR_WANT_READ)
            || !TEST_int_eq(send_data.fails_remaining, 0)
            || !TEST_int_eq(recv_data.fails_remaining, 0))
            goto end;
    }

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
#define RECV_ERROR_POLL_TIMEOUT_SEC 2
#define RECV_ERROR_POLL_MAX_MS 1000
#define RECV_ERROR_POLL_MAX_QUERIES 8
#define RECV_ERROR_MASKED_POLL_TIMEOUT_US 250000

/* Only the version bytes of a ClientHello: reassembly needs another datagram. */
static const unsigned char recv_error_clienthello_fragment[] = {
    0x16, /* Handshake */
    0xfe, 0xff, /* DTLS 1.0 record version */
    0x00, 0x00, /* Epoch */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* Record sequence */
    0x00, 0x0e, /* Record length: handshake header plus two bytes */
    0x01, /* ClientHello */
    0x00, 0x00, 0x2e, /* Complete message length */
    0x00, 0x00, /* Message sequence */
    0x00, 0x00, 0x00, /* Fragment offset */
    0x00, 0x00, 0x02, /* Fragment length */
    0xfe, 0xfd /* DTLS 1.2 client version */
};

struct failing_recv_data {
    int system_error;
    int transient_only;
    int delayed;
    int bound_poll_queries;
    int transient_remaining;
    int receive_calls;
    int wait_descriptor_seen;
    int poll_queries;
    int escaped;
    int pending_accept;
    int fragment_received;
    int pending_handshake_seen;
    int silent;
    int errno_untouched;
    int pass_calls;
    SSL *pending_conn;
};

static int recv_error_pending_conn_cb(SSL_CTX *ctx, SSL *ssl, void *arg)
{
    struct failing_recv_data *data = arg;

    if (!TEST_ptr_null(data->pending_conn))
        return 0;
    /* Borrowed only for observation during this synchronous accept call. */
    data->pending_conn = ssl;
    return 1;
}

static long failing_recv_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
    struct failing_recv_data *data = BIO_get_data(bio);
    BIO_POLL_DESCRIPTOR *desc = ptr;
    long ret;

    if (cmd != BIO_CTRL_GET_RPOLL_DESCRIPTOR
        || (!data->delayed && !data->bound_poll_queries))
        return failing_send_ctrl(bio, cmd, num, ptr);

    /* Bound retries even if the permanent failure stops ending the wait. */
    if (++data->poll_queries > RECV_ERROR_POLL_MAX_QUERIES) {
        data->escaped = 1;
        desc->type = BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD;
        /* -1 is skipped by poll translation; -2 is rejected by the builder. */
        desc->value.fd = -2;
        return 1;
    }

    /* Only entries raised by this query count, not ones already queued. */
    ERR_set_mark();
    ret = failing_send_ctrl(bio, cmd, num, ptr);
    if (data->delayed && ret > 0 && data->receive_calls == 2
        && desc->type == BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD
        && desc->value.fd >= 0 && ERR_count_to_mark() == 0)
        data->wait_descriptor_seen = 1;
    ERR_clear_last_mark();

    return ret;
}

static int failing_recv_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    struct failing_recv_data *data = BIO_get_data(bio);
    int ret;

    BIO_clear_retry_flags(bio);
    *msgs_processed = 0;
    data->receive_calls++;

    /* Receive normally for the first pass_calls calls, then fail every one. */
    if (data->pass_calls > 0) {
        if (data->receive_calls <= data->pass_calls) {
            ret = BIO_recvmmsg(BIO_next(bio), msg, stride, num_msg, flags,
                msgs_processed);
            BIO_copy_next_retry(bio);
            return ret;
        }
        ERR_raise_data(ERR_LIB_BIO, BIO_R_TRANSFER_ERROR,
            "original-bio-diagnostic");
        return 0;
    }

    if (data->pending_accept) {
        if (data->receive_calls == 1) {
            /* The accept tick receives exactly one fragment successfully. */
            ret = BIO_recvmmsg(BIO_next(bio), msg, stride, 1, flags,
                msgs_processed);
            BIO_copy_next_retry(bio);
            if (ret > 0 && *msgs_processed == 1
                && TEST_mem_eq(msg->data, msg->data_len,
                    recv_error_clienthello_fragment,
                    sizeof(recv_error_clienthello_fragment)))
                data->fragment_received = 1;
            return ret;
        }

        if (data->receive_calls == 2 && data->pending_conn != NULL) {
            SSL_CONNECTION *sc = SSL_CONNECTION_FROM_SSL_ONLY(data->pending_conn);

            /* Observe the later receive inside drive_single_connection(). */
            if (sc != NULL && sc->listener_being_driven
                && sc->listener_force_nonblocking)
                data->pending_handshake_seen = 1;
        }
    }

    /* Recovery mode delegates permanently once the controlled failures end. */
    if (data->transient_only) {
        if (data->transient_remaining > 0) {
            data->transient_remaining--;
            BIO_set_retry_read(bio);
            if (data->system_error) {
#ifdef OPENSSL_SYS_WINDOWS
                ERR_raise(ERR_LIB_SYS, WSAEWOULDBLOCK);
#else
                ERR_raise(ERR_LIB_SYS, EAGAIN);
#endif
            } else {
                ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
            }
            return 0;
        }

        ret = BIO_recvmmsg(BIO_next(bio), msg, stride, num_msg, flags,
            msgs_processed);
        BIO_copy_next_retry(bio);
        return ret;
    }

    /* Let the initial poll readout finish before translation discovers failure. */
    if (data->transient_remaining > 0) {
        data->transient_remaining--;
        ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
        return 0;
    }

    /*
     * Calls 1 and 2 are the record callback and pre-poll translation. The
     * descriptor query after call 2 arms the failure for the wait helper's
     * pump after the OS poll returns (call 3).
     */
    if (data->delayed
        && (data->receive_calls <= 2 || !data->wait_descriptor_seen)) {
        ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
        return 0;
    }

    /* Not allowed by BIO_sendmmsg(3), but a failure must still be retained. */
    if (data->silent)
        return 0;

    if (data->system_error) {
        /*
         * As a failing socket call would: errno holds the failure too. Unless
         * errno is to be left alone, so that the caller's errno has to be
         * restored from the retained error.
         */
        if (!data->errno_untouched)
            set_sys_error(EBADF);
        ERR_raise(ERR_LIB_SYS, EBADF);
    } else {
        ERR_raise(ERR_LIB_BIO, BIO_R_TRANSFER_ERROR);
    }
    return 0;
}

struct poll_waiter_data {
    DTLS_LISTENER *healthy;
    DTLS_LISTENER *failed;
    int queries;
    int bad_registration;
};

/* No worker thread runs in this test, so these waiter snapshots need no lock. */
static long observe_poll_waiters_cb(BIO *bio, int oper, const char *argp,
    size_t len, int argi, long argl, int ret, size_t *processed)
{
    struct poll_waiter_data *data = (struct poll_waiter_data *)BIO_get_callback_arg(bio);

    if (oper == (BIO_CB_CTRL | BIO_CB_RETURN)
        && argi == BIO_CTRL_GET_RPOLL_DESCRIPTOR && ret > 0) {
        data->queries++;
        if (data->healthy->cur_blocking_waiters != 1
            || data->failed->cur_blocking_waiters != 0)
            data->bad_registration = 1;
    }
    return ret;
}

struct blocking_alert_data {
    SSL *listener;
    int sends;
    int after_write;
    int passthrough;
    /* The record type of the first datagram that went through */
    unsigned char first_type;
};

/*
 * Have the listener find its receive failure, as another thread would.
 * Whatever the discovering call raises is left off the error queue.
 */
static void listener_find_failure(SSL *listener)
{
    ERR_set_mark();
    SSL_free(SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK));
    ERR_pop_to_mark();
}

/*
 * Reject the first send as retryable, after having the listener find its
 * receive failure, as another thread would while the writer waits. Later sends
 * go through. With after_write, the send goes through and the listener finds
 * its failure only once the datagram has been sent. With passthrough, every
 * send goes through unchanged. The first datagram's record type is kept.
 */
static int blocking_alert_sendmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    struct blocking_alert_data *data = BIO_get_data(bio);
    int ret;

    BIO_clear_retry_flags(bio);
    *msgs_processed = 0;

    if (data->after_write || data->passthrough) {
        if (data->sends++ == 0 && num_msg > 0 && msg[0].data_len > 0)
            data->first_type = ((const unsigned char *)msg[0].data)[0];
        ret = BIO_sendmmsg(BIO_next(bio), msg, stride, num_msg, flags,
            msgs_processed);
        BIO_copy_next_retry(bio);
        if (ret > 0 && data->after_write)
            listener_find_failure(data->listener);
        return ret;
    }

    if (++data->sends == 1) {
        listener_find_failure(data->listener);
        BIO_set_retry_write(bio);
        ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
        return 0;
    }

    ret = BIO_sendmmsg(BIO_next(bio), msg, stride, num_msg, flags,
        msgs_processed);
    BIO_copy_next_retry(bio);
    return ret;
}

enum recv_error_scenario {
    RECV_ERROR_NONBLOCKING,
    RECV_ERROR_BLOCKING,
    RECV_ERROR_DELAYED,
    RECV_ERROR_POLL_TRANSLATION_NO_EVENTS,
    RECV_ERROR_POLL_TRANSLATION,
    RECV_ERROR_NOTIFIER,
    RECV_ERROR_BUFFERED_READ,
    RECV_ERROR_WRITE,
    RECV_ERROR_ACCEPT_QUEUED,
    RECV_ERROR_ACCEPT_TICK,
    RECV_ERROR_ACCEPT_PENDING,
    RECV_ERROR_SILENT,
    RECV_ERROR_BLOCKING_TRANSLATION,
    RECV_ERROR_BLOCKING_ALERT,
    RECV_ERROR_ALERT_WRITTEN,
    RECV_ERROR_ALERT_REMOVE_CB,
    RECV_ERROR_NUM_SCENARIOS
};

/* The listener that finds its failure while a session is being removed. */
static SSL *alert_remove_listener;
static int alert_remove_hits;

static void alert_remove_session_cb(SSL_CTX *ctx, SSL_SESSION *sess)
{
    if (alert_remove_listener == NULL)
        return;
    alert_remove_hits++;
    listener_find_failure(alert_remove_listener);
}

/*
 * Leave an entry of the opposite kind to the expected failure on the queue:
 * a system error when a BIO error is expected, and a non-system error when a
 * system error is expected. SSL_get_error() must not classify from it.
 */
static void raise_unrelated_error(int system_error)
{
    if (system_error)
        ERR_raise(ERR_LIB_USER, ERR_R_PASSED_INVALID_ARGUMENT);
    else
        ERR_raise(ERR_LIB_SYS, ENOENT);
}

/*
 * A permanent receive failure on the listener must be reported as fatal by
 * the accepted connection's first read that encounters it, not as WANT_READ.
 * The reads that discover the failure run with an unrelated entry already on
 * the error queue, which must not change the reported category.
 * It must also remain fatal for another connection after the error queue
 * is cleared and the working transport is restored. Repeated accept calls
 * must report the same failure rather than look like an empty accept queue.
 * Subsequent reads must retain the original diagnostic and classification.
 *
 * idx 0/1: nonblocking reads with full masked and mixed poll checks.
 * idx 2/3: blocking reads with the same errors before waiting.
 * idx 4/5: blocking reads with the same errors after the OS poll returns.
 * idx 6/7: receive failure during poll translation with NO_HANDLE_EVENTS.
 * idx 8/9: the same translation failure with normal poll event handling.
 * idx 10/11: full masked and mixed polls with notifier registration enabled.
 * idx 12/13: a healthy child's decrypted buffered data cannot bypass failure.
 * idx 14/15: a healthy child's first write must observe shared receive failure.
 * idx 16/17: shared failure takes precedence over an already-queued accept.
 * idx 18/19: an empty-queue accept discovers failure during its own tick.
 * idx 20/21: the initial pump succeeds, then pending-handshake receive fails.
 * idx 22/23: the receive fails without raising anything, so the retained
 *             diagnostic is the pump's own ERR_LIB_BIO internal error. The
 *             unrelated entry queued before the discovering read is a system
 *             error for idx 22 and a non-system error for idx 23.
 * idx 24/25: blocking read whose own receive is transient, so the wait it
 *             then performs discovers the failure while translating the poll.
 * idx 26/27: a blocking fatal alert whose first write waits and finds the
 *             failure, and so must not write the alert in a second attempt.
 * idx 28/29: the listener finds the failure only after the fatal alert has
 *             been written, so the alert must be reported as sent.
 * idx 30/31: the listener finds the failure while the session is removed
 *             from the cache, which is inside the call but before the alert
 *             is written. It is too late to stop the alert, so it is sent
 *             and must be reported as sent.
 * Each pair injects BIO_R_TRANSFER_ERROR / EBADF, respectively. The EBADF
 * injection of idx 1 does not set errno, as a filter BIO need not, so the read
 * which finds it must restore errno from the retained error.
 * All scenarios check unmasked listener EL / connection EC polls.
 * Masked and mixed polls cover both the failed listener and connection,
 * with an unread socket datagram and an independent healthy connection.
 * Mixed polls exercise both item orders, with ready data and with an idle wait.
 * Infinite masked polls cover the listener and second connection alone, then
 * all three failed objects together.
 * BIO errors must report SSL_ERROR_SSL, system errors SSL_ERROR_SYSCALL.
 */
static int test_dtls_listener_permanent_recv_error(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *accepted = NULL;
    SSL *queued_client = NULL;
    SSL *clientssl[2] = { NULL, NULL }, *serverssl[2] = { NULL, NULL };
    SSL *healthy_listener = NULL, *healthy_client = NULL, *healthy_server = NULL;
    BIO_ADDR *healthy_addr = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *rbio;
    BIO *send_filter = NULL, *wbio;
    BIO *observed_bio = NULL;
    struct poll_waiter_data waiter_data = { 0 };
    struct failing_recv_data data = { 0 };
    BIO_METHOD *send_method = NULL;
    struct blocking_alert_data send_data = { NULL, 0, 0, 0, 0 };
    SSL_POLL_ITEM items[3];
    struct timeval timeout = { 0, 0 };
    struct timeval poll_timeout = { RECV_ERROR_POLL_TIMEOUT_SEC, 0 }, timer_left;
    OSSL_TIME started, elapsed;
    unsigned char buf[1];
    unsigned long error, saved_error;
    size_t readbytes = 0, written = 0, result_count;
    int server_fd = -1, client_fd[2] = { -1, -1 };
    int queued_client_fd = -1;
    int healthy_server_fd = -1, healthy_client_fd = -1;
    int i, j, ret, ssl_error, read_errno, testresult = 0;
    enum recv_error_scenario scenario = idx / 2;
    int system_error = idx % 2;
    int blocking = scenario == RECV_ERROR_BLOCKING || scenario == RECV_ERROR_DELAYED
        || scenario == RECV_ERROR_BLOCKING_TRANSLATION
        || scenario == RECV_ERROR_BLOCKING_ALERT;
    int alert_send_filter = scenario == RECV_ERROR_BLOCKING_ALERT
        || scenario == RECV_ERROR_ALERT_WRITTEN
        || scenario == RECV_ERROR_ALERT_REMOVE_CB;
    int poll_translation = scenario == RECV_ERROR_POLL_TRANSLATION_NO_EVENTS
        || scenario == RECV_ERROR_POLL_TRANSLATION;
    int poll_checks = scenario == RECV_ERROR_NONBLOCKING || scenario == RECV_ERROR_NOTIFIER;
    int notifier_poll = scenario == RECV_ERROR_NOTIFIER;
    int failed_listener;
    uint64_t listener_flags = SSL_LISTENER_FLAG_NO_VALIDATE;
    int is_infinite = 0;
    int expected_ssl_error = system_error ? SSL_ERROR_SYSCALL : SSL_ERROR_SSL;
    int expected_lib = system_error ? ERR_LIB_SYS : ERR_LIB_BIO;
    int expected_reason = system_error ? EBADF : BIO_R_TRANSFER_ERROR;

    data.system_error = system_error;
    data.delayed = scenario == RECV_ERROR_DELAYED;
    data.transient_remaining = scenario == RECV_ERROR_POLL_TRANSLATION
            || scenario == RECV_ERROR_BLOCKING_TRANSLATION
        ? 1
        : 0;
    data.pending_accept = scenario == RECV_ERROR_ACCEPT_PENDING;
    data.silent = scenario == RECV_ERROR_SILENT;
    data.errno_untouched = scenario == RECV_ERROR_NONBLOCKING && system_error;
    if (data.silent) {
        /* The pump raises its own fallback, and system_error picks the stale entry. */
        expected_ssl_error = SSL_ERROR_SSL;
        expected_lib = ERR_LIB_BIO;
        expected_reason = ERR_R_INTERNAL_ERROR;
    }

#ifndef OPENSSL_THREADS
    if (notifier_poll) {
        TEST_skip("Notifier registration requires thread support");
        return 1;
    }
#endif
    if (!notifier_poll)
        listener_flags |= SSL_LISTENER_FLAG_SINGLE_THREAD;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    if (scenario == RECV_ERROR_ALERT_REMOVE_CB) {
        /* Without a ticket the session is cached, and removed by the alert. */
        SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
        SSL_CTX_sess_set_remove_cb(sctx, alert_remove_session_cb);
    }

    if (!TEST_true(create_udp_listener(sctx, listener_flags,
            &listener, &server_addr, &server_fd))
        || !TEST_true(SSL_set_blocking_mode(listener, 0)))
        goto end;

    for (i = 0; i < 2; i++) {
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &clientssl[i], &client_fd[i])))
            goto end;

        if (!TEST_true(drive_until_connection_queued(listener, clientssl[i]))
            || !TEST_ptr(serverssl[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_int_eq(SSL_get_blocking_mode(serverssl[i]), 0))
            goto end;

        if (!TEST_true(create_ssl_connection(serverssl[i], clientssl[i],
                SSL_ERROR_NONE)))
            goto end;
    }

    if (poll_checks) {
        /* A separate listener is required: both original children share failure. */
        if (!TEST_true(create_udp_listener(sctx, listener_flags,
                &healthy_listener, &healthy_addr, &healthy_server_fd))
            || !TEST_true(SSL_set_blocking_mode(healthy_listener, 0))
            || !TEST_true(create_dtls_client_for_addr(cctx, healthy_addr,
                &healthy_client, &healthy_client_fd))
            || !TEST_true(drive_until_connection_queued(healthy_listener,
                healthy_client))
            || !TEST_ptr(healthy_server = SSL_accept_connection(healthy_listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_true(SSL_set_blocking_mode(healthy_server, 0))
            || !TEST_true(create_ssl_connection(healthy_server, healthy_client,
                SSL_ERROR_NONE)))
            goto end;
    }

    if (notifier_poll) {
        waiter_data.healthy = (DTLS_LISTENER *)healthy_listener;
        waiter_data.failed = (DTLS_LISTENER *)listener;
        if (!TEST_true(waiter_data.healthy->have_notifier)
            || !TEST_true(waiter_data.failed->have_notifier)
            || !TEST_int_ge(ossl_rio_notifier_as_fd(&waiter_data.healthy->notifier), 0)
            || !TEST_int_ge(ossl_rio_notifier_as_fd(&waiter_data.failed->notifier), 0)
            || !TEST_size_t_eq(waiter_data.healthy->cur_blocking_waiters, 0)
            || !TEST_size_t_eq(waiter_data.failed->cur_blocking_waiters, 0))
            goto end;
    }

    /* Drive the handshakes nonblocking; only the accepted reads change mode. */
    for (i = 0; i < 2; i++) {
        if (!TEST_true(SSL_set_blocking_mode(serverssl[i], blocking))
            || !TEST_int_eq(SSL_get_blocking_mode(serverssl[i]), blocking))
            goto end;
    }

    if (poll_translation) {
        /* No queued data or retransmission timer may wake the idle socket wait. */
        items[0].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        items[0].desc.value.ssl = serverssl[0];
        items[0].events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_EC;
        items[0].revents = 0;

        ERR_clear_error();
        if (!TEST_true(SSL_poll(items, 1, sizeof(items[0]), &timeout,
                SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
            || !TEST_size_t_eq(result_count, 0)
            || !TEST_uint64_t_eq(items[0].revents, 0)
            || !TEST_int_eq(BIO_socket_ready(server_fd, 1), 0)
            || !TEST_true(SSL_get_event_timeout(serverssl[0], &timer_left,
                &is_infinite))
            || !TEST_true(is_infinite))
            goto end;
    }

    if (scenario == RECV_ERROR_BUFFERED_READ) {
        /* Leave decrypted plaintext in B before installing the fault filter. */
        if (!TEST_true(SSL_write_ex(clientssl[1], "xy", 2, &written))
            || !TEST_size_t_eq(written, 2)
            || !TEST_true(dtls_read_with_retry(serverssl[1], buf, sizeof(buf),
                &readbytes))
            || !TEST_mem_eq(buf, readbytes, "x", 1)
            || !TEST_int_ge(SSL_pending(serverssl[1]), 1))
            goto end;
    }

    if (scenario == RECV_ERROR_ACCEPT_QUEUED) {
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &queued_client, &queued_client_fd))
            || !TEST_true(drive_until_connection_queued(listener, queued_client))
            || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 1))
            goto end;
    }

    if (data.pending_accept) {
        /* Use a new peer, but send only the first ClientHello fragment. */
        SSL_CTX_set_new_pending_conn_cb(sctx, recv_error_pending_conn_cb, &data);
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &queued_client, &queued_client_fd)))
            goto end;

        if (!TEST_true(BIO_write_ex(SSL_get_wbio(queued_client),
                recv_error_clienthello_fragment,
                sizeof(recv_error_clienthello_fragment), &written))
            || !TEST_size_t_eq(written, sizeof(recv_error_clienthello_fragment))
            || !TEST_int_eq(BIO_socket_wait(server_fd, 1, time(NULL) + 2), 1))
            goto end;
    }

    if (alert_send_filter) {
        /* A blocking alert's first send is rejected, so its write has to wait. */
        if (!TEST_ptr(send_method = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_FILTER,
                          "Blocking alert send filter"))
            || !TEST_true(BIO_meth_set_ctrl(send_method, failing_send_ctrl))
            || !TEST_true(BIO_meth_set_sendmmsg(send_method,
                blocking_alert_sendmmsg))
            || !TEST_ptr(send_filter = BIO_new(send_method))
            || !TEST_ptr(wbio = SSL_get_wbio(serverssl[0]))
            || !TEST_true(BIO_up_ref(wbio)))
            goto end;

        send_data.listener = listener;
        send_data.after_write = scenario == RECV_ERROR_ALERT_WRITTEN;
        send_data.passthrough = scenario == RECV_ERROR_ALERT_REMOVE_CB;
        BIO_set_data(send_filter, &send_data);
        BIO_set_init(send_filter, 1);
        BIO_push(send_filter, wbio);
        SSL_set0_wbio(serverssl[0], send_filter);
        send_filter = NULL;
    }

    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Failing datagram receive filter"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);

    /* The filter chain needs its own reference to the shared network BIO. */
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    BIO_push(filter, rbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    if (data.delayed || poll_checks) {
        /*
         * Keep the socket readable throughout the wait: the filter never
         * consumes this application record. It supplies readiness for the
         * delayed-error test and stale readiness for the masked-error tests,
         * without requiring another thread.
         */
        if (!TEST_true(SSL_write_ex(clientssl[0], "x", 1, &written))
            || !TEST_size_t_eq(written, 1)
            || !TEST_int_eq(BIO_socket_wait(server_fd, 1, time(NULL) + 2), 1))
            goto end;
    }

    if (poll_translation) {
        /*
         * NO_HANDLE_EVENTS skips the initial readout tick, so receive call 1
         * fails inside translation. With normal flags, call 1 is transient
         * during readout and call 2 fails inside translation instead.
         *
         * Failure must be reported without waiting for socket readiness. The
         * finite deadline bounds the broken path; allow a generous scheduling
         * margin, but require a return well before that deadline. Checking EC
         * alone would miss a poll that reports the error only after sleeping.
         */
        ERR_clear_error();
        started = ossl_time_now();
        ret = SSL_poll(items, 1, sizeof(items[0]), &poll_timeout,
            scenario == RECV_ERROR_POLL_TRANSLATION_NO_EVENTS
                ? SSL_POLL_FLAG_NO_HANDLE_EVENTS
                : 0,
            &result_count);
        elapsed = ossl_time_subtract(ossl_time_now(), started);

        if (!TEST_int_eq(ret, 1)
            || !TEST_size_t_eq(result_count, 1)
            || !TEST_uint64_t_eq(items[0].revents, SSL_POLL_EVENT_EC)
            || !TEST_int_eq(data.receive_calls,
                scenario == RECV_ERROR_POLL_TRANSLATION_NO_EVENTS ? 1 : 2)
            || !TEST_int_eq(data.transient_remaining, 0)
            || !TEST_uint64_t_lt(ossl_time2ms(elapsed), RECV_ERROR_POLL_MAX_MS))
            goto end;
    }

    if (scenario == RECV_ERROR_ACCEPT_TICK || data.pending_accept) {
        /* The entry guard sees no failure; accept itself must discover it. */
        if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 0)
            || !TEST_int_eq(data.receive_calls, 0)
            || !TEST_ulong_eq(ossl_dgram_demux_get_error(
                                  ((DTLS_LISTENER *)listener)->demux),
                0))
            goto end;

        ERR_clear_error();
        accepted = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        data.pending_conn = NULL;
        error = ERR_peek_error();

        if (data.pending_accept
            && (!TEST_true(data.fragment_received)
                || !TEST_true(data.pending_handshake_seen)
                || !TEST_int_eq(data.receive_calls, 2)))
            goto end;

        if (!TEST_ptr_null(accepted)
            || !TEST_int_eq(data.receive_calls, data.pending_accept ? 2 : 1)
            || !TEST_int_eq(ERR_GET_LIB(error), expected_lib)
            || !TEST_int_eq(ERR_GET_REASON(error), expected_reason)
            || !TEST_ulong_eq(ERR_peek_last_error(), error))
            goto end;
    }

    if (scenario == RECV_ERROR_BLOCKING_ALERT) {
        /*
         * The listener's failure is found while the alert's first write waits,
         * as another thread would. No second attempt may then write the alert.
         */
        ERR_clear_error();
        ret = SSL_send_fatal_alert(serverssl[0], SSL_AD_INTERNAL_ERROR);
        ssl_error = SSL_get_error(serverssl[0], ret);
        error = ERR_peek_last_error();

        if (!TEST_int_eq(ret, -1)
            || !TEST_int_eq(ssl_error, expected_ssl_error)
            || !TEST_int_eq(ERR_GET_LIB(error), expected_lib)
            || !TEST_int_eq(ERR_GET_REASON(error), expected_reason)
            || !TEST_int_eq(send_data.sends, 1))
            goto end;
    }

    if (scenario == RECV_ERROR_ALERT_WRITTEN
        || scenario == RECV_ERROR_ALERT_REMOVE_CB) {
        alert_remove_listener = listener;
        alert_remove_hits = 0;
        ERR_clear_error();
        ret = SSL_send_fatal_alert(serverssl[0], SSL_AD_INTERNAL_ERROR);
        alert_remove_listener = NULL;

        /*
         * The failure was first recorded while the call was running, so it
         * is too late to stop the alert. The result must say that it was sent.
         */
        if (!TEST_int_eq(ret, 1)
            || !TEST_int_eq(send_data.sends, 1)
            || !TEST_int_eq(send_data.first_type, SSL3_RT_ALERT)
            || !TEST_int_eq(alert_remove_hits,
                scenario == RECV_ERROR_ALERT_REMOVE_CB ? 1 : 0)
            || !TEST_ulong_ne(ossl_dgram_demux_get_error(
                                  ((DTLS_LISTENER *)listener)->demux),
                0))
            goto end;

        testresult = 1;
        goto end;
    }

    /* An unrelated older entry must not decide the category of the failure. */
    ERR_clear_error();
    raise_unrelated_error(system_error);
    readbytes = 0;
    /* The caller's errno is unrelated to the failure the read finds. */
    set_sys_error(ENOENT);
    ret = SSL_read_ex(serverssl[0], buf, sizeof(buf), &readbytes);
    read_errno = get_last_sys_error();
    ssl_error = SSL_get_error(serverssl[0], ret);
    saved_error = ERR_peek_last_error();

    if (data.delayed
        && (!TEST_true(data.wait_descriptor_seen)
            || !TEST_int_eq(data.receive_calls, 3)
            || !TEST_false(data.escaped)))
        goto end;

    /* The read's own receive was transient, so the wait's translation failed. */
    if (scenario == RECV_ERROR_BLOCKING_TRANSLATION
        && !TEST_int_eq(data.transient_remaining, 0))
        goto end;

    if (!TEST_int_eq(ret, 0)
        || !TEST_int_eq(ssl_error, expected_ssl_error)
        || !TEST_int_eq(ERR_GET_LIB(saved_error), expected_lib)
        || !TEST_int_eq(ERR_GET_REASON(saved_error), expected_reason)
        || !TEST_false(BIO_should_retry(SSL_get_rbio(listener))))
        goto end;

    /* SSL_ERROR_SYSCALL tells the caller to consult errno for the failure. */
    if (expected_lib == ERR_LIB_SYS
        && !TEST_int_eq(read_errno, expected_reason))
        goto end;

    /*
     * A failure found while the wait translates its poll is not an error of the
     * poll itself: nothing from the poll may be left on the queue.
     */
    if (scenario == RECV_ERROR_BLOCKING_TRANSLATION) {
        while ((error = ERR_get_error()) != 0) {
            if (!TEST_false(ERR_GET_LIB(error) == ERR_LIB_SSL
                    && ERR_GET_REASON(error) == SSL_R_POLL_REQUEST_NOT_SUPPORTED))
                goto end;
        }
    }

    /*
     * An alert cannot be sent on a failed shared transport. The retained
     * failure must stay the newest diagnostic and agree with SSL_get_error(),
     * not have SSL_R_PROTOCOL_IS_SHUTDOWN stacked on top of it.
     */
    ERR_clear_error();
    ret = SSL_send_fatal_alert(serverssl[1], SSL_AD_INTERNAL_ERROR);
    ssl_error = SSL_get_error(serverssl[1], ret);
    saved_error = ERR_peek_last_error();

    if (!TEST_int_eq(ret, -1)
        || !TEST_int_eq(ssl_error, expected_ssl_error)
        || !TEST_int_eq(ERR_GET_LIB(saved_error), expected_lib)
        || !TEST_int_eq(ERR_GET_REASON(saved_error), expected_reason))
        goto end;

    ERR_clear_error();

    if (poll_checks) {
        /*
         * The retained receive failure prevents this datagram from ever being
         * consumed. With EL/EC masked, the socket must not cause repeated
         * wakeups for events the failed object cannot report. A finite timeout
         * bounds the wait; the descriptor escape also bounds a busy loop.
         */
        if (!TEST_int_eq(BIO_socket_ready(server_fd, 1), 1)
            || !TEST_true(SSL_get_event_timeout(serverssl[1], &timer_left,
                &is_infinite))
            || !TEST_true(is_infinite))
            goto end;

        data.bound_poll_queries = 1;

        /*
         * With no deadline and only masked terminal items, nothing can wake
         * the poll. Reject the request without reporting EL/EC or registering
         * waiters. The unread socket and descriptor escape above bound repeated
         * wakeups if translation incorrectly watches the failed transport.
         */
        for (i = 0; i < 2; i++) {
            for (j = 0; j < 3; j++) {
                items[j].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
                items[j].desc.value.ssl = j == 0 ? listener : serverssl[j - 1];
                items[j].events = j == 0
                    ? SSL_POLL_EVENT_R | SSL_POLL_EVENT_IC
                    : SSL_POLL_EVENT_R;
                items[j].revents = 0;
            }

            /*
             * Poll the listener alone, the second connection alone, then all.
             * Then each of those two with a NULL item before it. The NULL item
             * is a no-op which can never wake the poll either.
             */
            for (j = 0; j < 5; j++) {
                SSL_POLL_ITEM *first = j == 1 ? &items[2] : items;
                size_t num_items = j == 2 ? 3 : j >= 3 ? 2
                                                       : 1;

                if (j >= 3) {
                    items[0].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
                    items[0].desc.value.ssl = NULL;
                    items[0].events = SSL_POLL_EVENT_R;
                    items[1].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
                    items[1].desc.value.ssl = j == 3 ? listener : serverssl[1];
                    items[1].events = j == 3
                        ? SSL_POLL_EVENT_R | SSL_POLL_EVENT_IC
                        : SSL_POLL_EVENT_R;
                }

                data.poll_queries = 0;
                data.escaped = 0;
                items[0].revents = 0;
                items[1].revents = 0;
                items[2].revents = 0;
                result_count = 1;
                ERR_clear_error();
                started = ossl_time_now();
                ret = SSL_poll(first, num_items, sizeof(items[0]), NULL,
                    i == 0 ? SSL_POLL_FLAG_NO_HANDLE_EVENTS : 0, &result_count);
                elapsed = ossl_time_subtract(ossl_time_now(), started);
                error = ERR_peek_last_error();

                if (!TEST_int_eq(ret, 0)
                    || !TEST_int_eq(ERR_GET_LIB(error), ERR_LIB_SSL)
                    || !TEST_int_eq(ERR_GET_REASON(error), SSL_R_POLL_REQUEST_NOT_SUPPORTED)
                    || !TEST_size_t_eq(result_count, 0)
                    || !TEST_uint64_t_eq(items[0].revents, 0)
                    || !TEST_uint64_t_eq(items[1].revents, 0)
                    || !TEST_uint64_t_eq(items[2].revents, 0)
                    || !TEST_int_eq(data.poll_queries, 0)
                    || !TEST_int_eq(data.receive_calls, 1)
                    || !TEST_false(data.escaped)
                    || !TEST_uint64_t_lt(ossl_time2ms(elapsed), RECV_ERROR_POLL_MAX_MS)
                    || !TEST_size_t_eq(((DTLS_LISTENER *)listener)->cur_blocking_waiters, 0))
                    goto end;

                ERR_clear_error();
            }
        }

        for (failed_listener = 1; failed_listener >= 0; failed_listener--) {
            poll_timeout.tv_sec = 0;
            poll_timeout.tv_usec = RECV_ERROR_MASKED_POLL_TIMEOUT_US;
            for (i = 0; i < 2; i++) {
                data.poll_queries = 0;
                data.escaped = 0;
                items[0].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
                items[0].desc.value.ssl = failed_listener ? listener : serverssl[1];
                items[0].events = failed_listener
                    ? SSL_POLL_EVENT_R | SSL_POLL_EVENT_IC
                    : SSL_POLL_EVENT_R;
                items[0].revents = 0;
                result_count = 1;

                ERR_clear_error();
                ret = SSL_poll(items, 1, sizeof(items[0]), &poll_timeout,
                    i == 0 ? SSL_POLL_FLAG_NO_HANDLE_EVENTS : 0, &result_count);

                if (!TEST_false(data.escaped)
                    || !TEST_int_eq(ret, 1)
                    || !TEST_size_t_eq(result_count, 0)
                    || !TEST_uint64_t_eq(items[0].revents, 0)
                    || !TEST_int_eq(data.receive_calls, 1))
                    goto end;
            }
            if (notifier_poll
                && !TEST_size_t_eq(waiter_data.failed->cur_blocking_waiters, 0))
                goto end;

            for (i = 0; i < 2; i++) {
                /* i is the failed item's index; the other item stays healthy. */
                items[i].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
                items[i].desc.value.ssl = failed_listener ? listener : serverssl[1];
                items[i].events = failed_listener
                    ? SSL_POLL_EVENT_R | SSL_POLL_EVENT_IC
                    : SSL_POLL_EVENT_R;
                items[1 - i].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
                items[1 - i].desc.value.ssl = healthy_server;
                items[1 - i].events = SSL_POLL_EVENT_R;
                items[0].revents = 0;
                items[1].revents = 0;
                result_count = 1;
                data.poll_queries = 0;
                data.escaped = 0;

                /* No timer or buffered data may bypass the translation phase. */
                ERR_clear_error();
                if (!TEST_true(SSL_get_event_timeout(healthy_server, &timer_left,
                        &is_infinite))
                    || !TEST_true(is_infinite)
                    || !TEST_int_eq(BIO_socket_ready(healthy_server_fd, 1), 0))
                    goto end;

                /* Put data on the healthy socket without pumping its listener. */
                if (!TEST_true(SSL_write_ex(healthy_client, "h", 1, &written))
                    || !TEST_size_t_eq(written, 1)
                    || !TEST_int_eq(BIO_socket_wait(healthy_server_fd, 1,
                                        time(NULL) + 2),
                        1)
                    || !TEST_true(SSL_poll(items, 2, sizeof(items[0]), &timeout,
                        SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
                    || !TEST_size_t_eq(result_count, 0)
                    || !TEST_uint64_t_eq(items[0].revents, 0)
                    || !TEST_uint64_t_eq(items[1].revents, 0))
                    goto end;

                data.poll_queries = 0;
                data.escaped = 0;
                items[0].revents = 0;
                items[1].revents = 0;
                result_count = 0;
                poll_timeout.tv_sec = RECV_ERROR_POLL_TIMEOUT_SEC;
                poll_timeout.tv_usec = 0;
                ERR_clear_error();
                started = ossl_time_now();
                ret = SSL_poll(items, 2, sizeof(items[0]), &poll_timeout,
                    SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count);
                elapsed = ossl_time_subtract(ossl_time_now(), started);

                if (!TEST_int_eq(ret, 1)
                    || !TEST_size_t_eq(result_count, 1)
                    || !TEST_uint64_t_eq(items[i].revents, 0)
                    || !TEST_uint64_t_eq(items[1 - i].revents, SSL_POLL_EVENT_R)
                    || !TEST_uint64_t_lt(ossl_time2ms(elapsed), RECV_ERROR_POLL_MAX_MS)
                    || !TEST_int_eq(data.poll_queries, 0)
                    || !TEST_false(data.escaped)
                    || !TEST_true(SSL_read_ex(healthy_server, buf, sizeof(buf),
                        &readbytes))
                    || !TEST_mem_eq(buf, readbytes, "h", 1))
                    goto end;

                if (notifier_poll
                    && (!TEST_size_t_eq(waiter_data.healthy->cur_blocking_waiters, 0)
                        || !TEST_size_t_eq(waiter_data.failed->cur_blocking_waiters, 0)))
                    goto end;

                /* With the healthy data consumed, exercise full-array cleanup. */
                poll_timeout.tv_sec = 0;
                poll_timeout.tv_usec = RECV_ERROR_MASKED_POLL_TIMEOUT_US;
                for (j = 0; j < 2; j++) {
                    data.poll_queries = 0;
                    data.escaped = 0;
                    items[0].revents = 0;
                    items[1].revents = 0;
                    result_count = 1;
                    if (notifier_poll) {
                        /* Translation registers before querying this descriptor. */
                        waiter_data.queries = 0;
                        waiter_data.bad_registration = 0;
                        observed_bio = SSL_get_rbio(healthy_listener);
                        BIO_set_callback_arg(observed_bio, (char *)&waiter_data);
                        BIO_set_callback_ex(observed_bio, observe_poll_waiters_cb);
                    }

                    ERR_clear_error();
                    if (!TEST_int_eq(BIO_socket_ready(healthy_server_fd, 1), 0)
                        || !TEST_true(SSL_poll(items, 2, sizeof(items[0]),
                            &poll_timeout,
                            j == 0 ? SSL_POLL_FLAG_NO_HANDLE_EVENTS : 0,
                            &result_count))
                        || !TEST_size_t_eq(result_count, 0)
                        || !TEST_uint64_t_eq(items[0].revents, 0)
                        || !TEST_uint64_t_eq(items[1].revents, 0)
                        || !TEST_int_eq(data.poll_queries, 0)
                        || !TEST_int_eq(data.receive_calls, 1)
                        || !TEST_false(data.escaped))
                        goto end;

                    if (notifier_poll) {
                        BIO_set_callback_ex(observed_bio, NULL);
                        BIO_set_callback_arg(observed_bio, NULL);
                        observed_bio = NULL;
                        if (!TEST_int_gt(waiter_data.queries, 0)
                            || !TEST_false(waiter_data.bad_registration)
                            || !TEST_size_t_eq(waiter_data.healthy->cur_blocking_waiters, 0)
                            || !TEST_size_t_eq(waiter_data.failed->cur_blocking_waiters, 0))
                            goto end;
                    }
                }
            }
        }
        data.bound_poll_queries = 0;
        ERR_clear_error();
    }

    /* Retain the original BIO before replacing and freeing the filter chain. */
    if (!TEST_true(BIO_up_ref(rbio)))
        goto end;

    SSL_set0_rbio(listener, rbio);

    if (scenario == RECV_ERROR_BUFFERED_READ || scenario == RECV_ERROR_WRITE) {
        /* Exercise B directly, before any other operation can observe failure. */
        ERR_clear_error();
        readbytes = written = 0;
        if (scenario == RECV_ERROR_BUFFERED_READ)
            ret = SSL_read_ex(serverssl[1], buf, sizeof(buf), &readbytes);
        else
            ret = SSL_write_ex(serverssl[1], "w", 1, &written);
        ssl_error = SSL_get_error(serverssl[1], ret);
        error = ERR_peek_error();

        if (!TEST_int_eq(ret, 0)
            || !TEST_int_eq(ssl_error, expected_ssl_error)
            || !TEST_int_eq(ERR_GET_LIB(error), expected_lib)
            || !TEST_int_eq(ERR_GET_REASON(error), expected_reason)
            || !TEST_ulong_eq(ERR_peek_last_error(), error))
            goto end;
    }

    if (scenario == RECV_ERROR_ACCEPT_QUEUED) {
        /* A nonempty queue must not bypass the retained transport failure. */
        if (!TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 1))
            goto end;

        ERR_clear_error();
        accepted = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        error = ERR_peek_error();
        if (!TEST_ptr_null(accepted)
            || !TEST_int_eq(ERR_GET_LIB(error), expected_lib)
            || !TEST_int_eq(ERR_GET_REASON(error), expected_reason)
            || !TEST_ulong_eq(ERR_peek_last_error(), error))
            goto end;
    }

    /* Check shared failure, including B before its first read in other cases. */
    for (i = 0; i < 2; i++) {
        for (j = 0; j < 3; j++) {
            items[j].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
            items[j].desc.value.ssl = j == 0 ? listener : serverssl[j - 1];
            items[j].events = j == 0 ? SSL_POLL_EVENT_EL : SSL_POLL_EVENT_EC;
            items[j].revents = 0;
        }

        result_count = 0;
        ERR_clear_error();
        if (!TEST_true(SSL_poll(items, 3, sizeof(items[0]), &timeout,
                i == 0 ? SSL_POLL_FLAG_NO_HANDLE_EVENTS : 0, &result_count)))
            goto end;

        /* Exact event masks also exclude SSL_POLL_EVENT_F. */
        for (j = 0; j < 3; j++) {
            if (!TEST_uint64_t_eq(items[j].revents, items[j].events))
                goto end;
        }
        if (!TEST_size_t_eq(result_count, 3))
            goto end;
    }
    ERR_clear_error();
    raise_unrelated_error(system_error);

    readbytes = 0;
    ret = SSL_read_ex(serverssl[1], buf, sizeof(buf), &readbytes);
    ssl_error = SSL_get_error(serverssl[1], ret);
    error = ERR_peek_last_error();

    if (!TEST_int_eq(ret, 0)
        || !TEST_int_eq(ssl_error, expected_ssl_error)
        || !TEST_int_eq(ERR_GET_LIB(error), ERR_GET_LIB(saved_error))
        || !TEST_int_eq(ERR_GET_REASON(error), ERR_GET_REASON(saved_error)))
        goto end;

    /* Clearing diagnostics must not hide the failure from later accepts. */
    for (i = 0; i < 2; i++) {
        ERR_clear_error();
        accepted = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        error = ERR_peek_error();

        if (!TEST_ptr_null(accepted)
            || !TEST_int_eq(ERR_GET_LIB(error), ERR_GET_LIB(saved_error))
            || !TEST_int_eq(ERR_GET_REASON(error), ERR_GET_REASON(saved_error))
            || !TEST_ulong_eq(ERR_peek_last_error(), error))
            goto end;
    }

    /* Both connections must preserve the error on subsequent reads too. */
    for (i = 0; i < 2; i++) {
        ERR_clear_error();
        readbytes = 0;
        ret = SSL_read_ex(serverssl[i], buf, sizeof(buf), &readbytes);
        ssl_error = SSL_get_error(serverssl[i], ret);
        error = ERR_peek_error();

        if (!TEST_int_eq(ret, 0)
            || !TEST_int_eq(ssl_error, expected_ssl_error)
            || !TEST_int_eq(ERR_GET_LIB(error), expected_lib)
            || !TEST_int_eq(ERR_GET_REASON(error), expected_reason)
            || !TEST_ulong_eq(ERR_peek_last_error(), error))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(accepted);
    SSL_free(queued_client);
    if (queued_client_fd >= 0)
        BIO_closesocket(queued_client_fd);

    if (observed_bio != NULL) {
        BIO_set_callback_ex(observed_bio, NULL);
        BIO_set_callback_arg(observed_bio, NULL);
    }
    BIO_free_all(filter);
    BIO_free_all(send_filter);
    SSL_free(healthy_server);
    SSL_free(healthy_client);
    SSL_free(healthy_listener);
    BIO_ADDR_free(healthy_addr);
    if (healthy_server_fd >= 0)
        BIO_closesocket(healthy_server_fd);
    if (healthy_client_fd >= 0)
        BIO_closesocket(healthy_client_fd);
    for (i = 0; i < 2; i++) {
        SSL_free(serverssl[i]);
        SSL_free(clientssl[i]);
        if (client_fd[i] >= 0)
            BIO_closesocket(client_fd[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    BIO_meth_free(send_method);
    ERR_clear_error();
    return testresult;
}

struct fatal_alert_gate {
    int block_send;
};

/* Reject sends as retryable until the gate is opened. */
static int fatal_alert_gate_sendmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    struct fatal_alert_gate *gate = BIO_get_data(bio);
    int ret;

    BIO_clear_retry_flags(bio);
    if (gate->block_send) {
        *msgs_processed = 0;
        BIO_set_retry_write(bio);
        ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
        return 0;
    }

    ret = BIO_sendmmsg(BIO_next(bio), msg, stride, num_msg, flags,
        msgs_processed);
    BIO_copy_next_retry(bio);
    return ret;
}

/*
 * Retrying a fatal alert which could not be fully written must not succeed,
 * leaving the listener's retained failure on the error queue, once the shared
 * transport has failed. It must fail with the retained failure instead.
 *
 * The first SSL_send_fatal_alert() is held back by a send filter and reports
 * SSL_ERROR_WANT_WRITE. The listener then retains a permanent receive failure
 * and the send filter is opened before the alert is retried. Memory BIOs carry
 * the traffic, so the failure and the held back send are both injected.
 */
static int test_dtls_listener_fatal_alert_retry_after_failure(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL, *accepted;
    BIO_ADDR *client_addr = NULL;
    BIO_METHOD *recv_method = NULL, *send_method = NULL;
    BIO *recv_filter = NULL, *send_filter = NULL, *bio;
    struct failing_recv_data recv_data = { 0 };
    struct fatal_alert_gate gate = { 1 };
    SSL_POLL_ITEM item;
    struct timeval poll_timeout = { 0, 0 };
    size_t result_count = 0;
    unsigned long error;
    int i, ret, ssl_error, testresult = 0;

    recv_data.system_error = 1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !TEST_true(drive_until_connection_queued(listener, clientssl))
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    /* Hold back the connection's sends. */
    if (!TEST_ptr(send_method = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_FILTER,
                      "Gated datagram send filter"))
        || !TEST_true(BIO_meth_set_ctrl(send_method, failing_send_ctrl))
        || !TEST_true(BIO_meth_set_sendmmsg(send_method,
            fatal_alert_gate_sendmmsg))
        || !TEST_ptr(send_filter = BIO_new(send_method))
        || !TEST_ptr(bio = SSL_get_wbio(serverssl))
        || !TEST_true(BIO_up_ref(bio)))
        goto end;

    BIO_set_data(send_filter, &gate);
    BIO_set_init(send_filter, 1);
    BIO_push(send_filter, bio);
    SSL_set0_wbio(serverssl, send_filter);
    send_filter = NULL;

    /* The alert is queued but cannot be written. */
    ERR_clear_error();
    ret = SSL_send_fatal_alert(serverssl, SSL_AD_INTERNAL_ERROR);
    if (!TEST_int_eq(ret, -1)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_WRITE))
        goto end;

    /*
     * The connection has failed, but the application can still finish writing
     * its alert, so it is writable. Polling must not take the failure for a
     * terminal one, with or without handling events.
     */
    for (i = 0; i < 2; i++) {
        memset(&item, 0, sizeof(item));
        item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        item.desc.value.ssl = serverssl;
        item.events = SSL_POLL_EVENT_W | SSL_POLL_EVENT_EC;
        ERR_clear_error();
        if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &poll_timeout,
                i == 0 ? 0 : SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
            || !TEST_uint64_t_eq(item.revents & SSL_POLL_EVENT_W,
                SSL_POLL_EVENT_W))
            goto end;
    }

    /* Have the listener retain a permanent receive failure. */
    if (!TEST_ptr(recv_method = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_FILTER,
                      "Failing datagram receive filter"))
        || !TEST_true(BIO_meth_set_ctrl(recv_method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(recv_method, failing_recv_recvmmsg))
        || !TEST_ptr(recv_filter = BIO_new(recv_method))
        || !TEST_ptr(bio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(bio)))
        goto end;

    BIO_set_data(recv_filter, &recv_data);
    BIO_set_init(recv_filter, 1);
    BIO_push(recv_filter, bio);
    SSL_set0_rbio(listener, recv_filter);
    recv_filter = NULL;

    /* An accept ticks the listener, which finds and retains the failure. */
    ERR_clear_error();
    accepted = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    if (!TEST_ptr_null(accepted)) {
        SSL_free(accepted);
        goto end;
    }

    /* The shared failure ends the pending alert's writability too. */
    ERR_clear_error();
    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &poll_timeout, 0,
            &result_count))
        || !TEST_uint64_t_eq(item.revents, SSL_POLL_EVENT_EC))
        goto end;
    ERR_clear_error();

    /* The transport can send again, but the shared failure still applies. */
    gate.block_send = 0;
    ERR_clear_error();
    ret = SSL_send_fatal_alert(serverssl, SSL_AD_INTERNAL_ERROR);
    ssl_error = SSL_get_error(serverssl, ret);
    error = ERR_peek_last_error();

    if (!TEST_int_eq(ret, -1)
        || !TEST_int_eq(ssl_error, SSL_ERROR_SYSCALL)
        || !TEST_int_eq(ERR_GET_LIB(error), ERR_LIB_SYS)
        || !TEST_int_eq(ERR_GET_REASON(error), EBADF))
        goto end;

    testresult = 1;
end:
    BIO_free_all(recv_filter);
    BIO_free_all(send_filter);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(recv_method);
    BIO_meth_free(send_method);
    ERR_clear_error();
    return testresult;
}

/*
 * BIO_R_NON_FATAL and retryable system errors must not poison shared receive
 * state. Exercise both children, an empty accept and polling, then keep the
 * same filter installed while exchanging data and accepting a new connection.
 */
static int test_dtls_listener_transient_recv_error(int system_error)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *accepted = NULL;
    SSL *clientssl[3] = { NULL, NULL, NULL };
    SSL *serverssl[3] = { NULL, NULL, NULL };
    BIO_ADDR *server_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *rbio;
    struct failing_recv_data data = { 0 };
    SSL_POLL_ITEM items[3];
    struct timeval timeout = { 0, 0 };
    unsigned char buf[1];
    size_t readbytes = 0, written = 0, result_count;
    int server_fd = -1, client_fd[3] = { -1, -1, -1 };
    int i, ret, ssl_error, receive_calls, testresult = 0;

    data.system_error = system_error;
    data.transient_only = 1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    for (i = 0; i < 2; i++) {
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &clientssl[i], &client_fd[i]))
            || !TEST_true(drive_until_connection_queued(listener, clientssl[i]))
            || !TEST_ptr(serverssl[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_int_eq(SSL_get_blocking_mode(serverssl[i]), 0)
            || !TEST_true(create_ssl_connection(serverssl[i], clientssl[i],
                SSL_ERROR_NONE)))
            goto end;
    }

    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Transient datagram receive filter"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    BIO_push(filter, rbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    /* Inject one retryable receive error into each operation in turn. */
    for (i = 0; i < 4; i++) {
        data.transient_remaining = 1;
        receive_calls = data.receive_calls;
        ERR_clear_error();
        if (i < 2) {
            readbytes = 0;
            ret = SSL_read_ex(serverssl[i], buf, sizeof(buf), &readbytes);
            ssl_error = SSL_get_error(serverssl[i], ret);
            if (!TEST_int_eq(ret, 0)
                || !TEST_int_eq(ssl_error, SSL_ERROR_WANT_READ))
                goto end;

        } else if (i == 2) {
            accepted = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
            if (!TEST_ptr_null(accepted))
                goto end;

        } else {
            items[0].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
            items[0].desc.value.ssl = listener;
            items[0].events = SSL_POLL_EVENT_IC | SSL_POLL_EVENT_EL;
            items[0].revents = 0;
            result_count = 0;
            if (!TEST_true(SSL_poll(items, 1, sizeof(items[0]), &timeout, 0,
                    &result_count))
                || !TEST_size_t_eq(result_count, 0)
                || !TEST_uint64_t_eq(items[0].revents, 0))
                goto end;
        }
        if (!TEST_int_eq(data.transient_remaining, 0)
            || !TEST_int_gt(data.receive_calls, receive_calls)
            || !TEST_ulong_eq(ERR_peek_error(), 0))
            goto end;
    }

    /* Neither the listener nor either child may have acquired terminal state. */
    for (i = 0; i < 3; i++) {
        items[i].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        items[i].desc.value.ssl = i == 0 ? listener : serverssl[i - 1];
        items[i].events = i == 0 ? SSL_POLL_EVENT_EL : SSL_POLL_EVENT_EC;
        items[i].revents = 0;
    }
    if (!TEST_true(SSL_poll(items, 3, sizeof(items[0]), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
        || !TEST_size_t_eq(result_count, 0))
        goto end;

    for (i = 0; i < 3; i++) {
        if (!TEST_uint64_t_eq(items[i].revents, 0))
            goto end;
    }

    receive_calls = data.receive_calls;
    for (i = 0; i < 3; i++) {
        if (i == 2) {
            /* The listener must still accept new peers after transient errors. */
            ERR_clear_error();
            if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                    &clientssl[i], &client_fd[i]))
                || !TEST_true(drive_until_connection_queued(listener, clientssl[i]))
                || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 1)
                || !TEST_ptr(serverssl[i] = SSL_accept_connection(listener,
                                 SSL_ACCEPT_CONNECTION_NO_BLOCK))
                || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 0)
                || !TEST_int_eq(SSL_get_blocking_mode(serverssl[i]), 0)
                || !TEST_true(create_ssl_connection(serverssl[i], clientssl[i],
                    SSL_ERROR_NONE)))
                goto end;
        }

        ERR_clear_error();
        readbytes = written = 0;
        if (!TEST_true(SSL_write_ex(clientssl[i], "x", 1, &written))
            || !TEST_size_t_eq(written, 1)
            || !TEST_true(dtls_read_with_retry(serverssl[i], buf, sizeof(buf),
                &readbytes))
            || !TEST_mem_eq(buf, readbytes, "x", 1))
            goto end;

        ERR_clear_error();
        readbytes = written = 0;
        if (!TEST_true(SSL_write_ex(serverssl[i], "y", 1, &written))
            || !TEST_size_t_eq(written, 1)
            || !TEST_true(dtls_read_with_retry(clientssl[i], buf, sizeof(buf),
                &readbytes))
            || !TEST_mem_eq(buf, readbytes, "y", 1))
            goto end;
    }
    if (!TEST_int_eq(data.transient_remaining, 0)
        || !TEST_int_gt(data.receive_calls, receive_calls))
        goto end;

    testresult = 1;
end:
    SSL_free(accepted);
    BIO_free_all(filter);
    for (i = 0; i < 3; i++) {
        SSL_free(serverssl[i]);
        SSL_free(clientssl[i]);
        if (client_fd[i] >= 0)
            BIO_closesocket(client_fd[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    ERR_clear_error();
    return testresult;
}

enum poll_error_scenario {
    POLL_ERR_ERRNO,
    POLL_ERR_F_ORDER,
    POLL_ERR_F_TRANSLATE,
    POLL_ERR_NUM_SCENARIOS
};

/*
 * Ticks run by SSL_poll() to discover receive failures must not leave their
 * diagnostics on the caller's error queue or change errno: the poll itself
 * succeeded, and the failure is reported through SSL_POLL_EVENT_EC and
 * SSL_POLL_EVENT_EL.
 *
 * POLL_ERR_ERRNO   EC is reported and errno is the caller's, not the
 *                  failure's.
 * POLL_ERR_F_ORDER A later item failing with SSL_POLL_EVENT_F supplies the
 *                  first diagnostic, not a transport error from an earlier
 *                  item's tick.
 * POLL_ERR_F_TRANSLATE
 *                  As F_ORDER, but the item failing is at index 0 and fails
 *                  during translation, before the failed child at index 1.
 */
static int test_dtls_poll_failure_leaves_error_queue(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    SSL *mem_listener = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *rbio, *mem_bio1 = NULL, *mem_bio2 = NULL;
    struct failing_recv_data data = { 0 };
    SSL_POLL_ITEM items[2];
    struct timeval timeout = { 0, 20000 };
    size_t result_count = 0;
    unsigned long err;
    int testresult = 0;

    data.system_error = idx == POLL_ERR_ERRNO;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !TEST_true(drive_until_connection_queued(listener, clientssl))
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Poll failure receive filter"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    BIO_push(filter, rbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    memset(items, 0, sizeof(items));
    items[0].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    items[0].desc.value.ssl = serverssl;
    items[0].events = SSL_POLL_EVENT_R;
    ERR_clear_error();

    switch (idx) {
    case POLL_ERR_ERRNO:
        items[0].events |= SSL_POLL_EVENT_EC;
        timeout.tv_usec = 0;
        set_sys_error(ENOENT);
        if (!TEST_true(SSL_poll(items, 1, sizeof(items[0]), &timeout, 0,
                &result_count))
            || !TEST_size_t_eq(result_count, 1)
            || !TEST_uint64_t_eq(items[0].revents, SSL_POLL_EVENT_EC)
            || !TEST_int_eq(get_last_sys_error(), ENOENT))
            goto end;
        break;

    case POLL_ERR_F_ORDER:
        items[1].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD;
        items[1].desc.value.fd = 0;
        items[1].events = SSL_POLL_EVENT_R;
        timeout.tv_usec = 0;
        if (!TEST_false(SSL_poll(items, 2, sizeof(items[0]), &timeout, 0,
                &result_count))
            || !TEST_size_t_eq(result_count, 1)
            || !TEST_uint64_t_eq(items[0].revents, 0)
            || !TEST_uint64_t_eq(items[1].revents, SSL_POLL_EVENT_F))
            goto end;

        err = ERR_peek_error();
        if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_SSL)
            || !TEST_int_eq(ERR_GET_REASON(err), SSL_R_POLL_REQUEST_NOT_SUPPORTED))
            goto end;
        break;

    case POLL_ERR_F_TRANSLATE:
        /*
         * A listener on a memory datagram pair passes readout but fails
         * translation, which needs a socket to wait on.
         */
        if (!TEST_true(BIO_new_bio_dgram_pair(&mem_bio1, 0, &mem_bio2, 0))
            || !TEST_ptr(mem_listener = SSL_new_listener(sctx,
                             SSL_LISTENER_FLAG_NO_VALIDATE
                                 | SSL_LISTENER_FLAG_SINGLE_THREAD)))
            goto end;
        SSL_set_bio(mem_listener, mem_bio1, mem_bio1);
        mem_bio1 = NULL;
        if (!TEST_true(SSL_listen(mem_listener)))
            goto end;

        items[1] = items[0];
        items[0].desc.value.ssl = mem_listener;
        items[0].events = SSL_POLL_EVENT_IC;
        if (!TEST_false(SSL_poll(items, 2, sizeof(items[0]), &timeout,
                SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
            || !TEST_size_t_eq(result_count, 1)
            || !TEST_uint64_t_eq(items[0].revents, SSL_POLL_EVENT_F)
            || !TEST_uint64_t_eq(items[1].revents, 0))
            goto end;

        err = ERR_peek_error();
        if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_SSL)
            || !TEST_int_eq(ERR_GET_REASON(err), SSL_R_POLL_REQUEST_NOT_SUPPORTED))
            goto end;
        break;
    }

    /* The poll succeeded or failed on its own terms, whatever the transport did. */
    if (idx != POLL_ERR_F_ORDER && idx != POLL_ERR_F_TRANSLATE
        && !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    testresult = 1;
end:
    BIO_free_all(filter);
    SSL_free(mem_listener);
    BIO_free(mem_bio1);
    BIO_free(mem_bio2);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    ERR_clear_error();
    return testresult;
}

static int tiny_retransmit_timer_pending_cb(SSL_CTX *ctx, SSL *newssl, void *arg)
{
    DTLS_set_timer_cb(newssl, tiny_timer_cb);
    return 1;
}

/*
 * Polling items of one listener must read the transport once for the whole
 * call, and every item must be told what that one read found.
 *
 * Two items belong to the listener here: its connection and the listener
 * itself. Both are polled with the default flags, so each would tick the
 * listener on its own if ticking were done per item. A tick cannot be counted
 * directly, so the receives it makes are counted by a filter on the listener's
 * BIO, as test_dtls_poll_ticks_listener_once() does for the part of the poll
 * which waits.
 *
 * First, polling both items must make no more receives than polling the
 * connection alone.
 *
 * Then the first receive delivers application data and every later one fails
 * for good. A poll of the connection and then the listener must not report the
 * connection as readable or writable while reporting the listener as failed:
 * either both see the failure or neither does, and the connection, when it has
 * failed, is not readable or writable.
 */
static int test_dtls_poll_readout_ticks_once(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *rbio;
    struct failing_recv_data data = { 0 };
    SSL_POLL_ITEM items[2];
    struct timeval timeout = { 0, 0 };
    size_t result_count = 0, written = 0;
    int i, receive_calls, calls_one, calls_two, conn_failed = 0;
    int listener_failed = 0, testresult = 0;

    /* The filter only counts: no receive is made to fail yet. */
    data.transient_only = 1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_mem_listener_conn(sctx, cctx, NULL, &listener,
            &clientssl, &serverssl, &client_addr)))
        goto end;

    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Poll readout counting filter"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    BIO_push(filter, rbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    memset(items, 0, sizeof(items));
    items[0].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    items[0].desc.value.ssl = serverssl;
    items[0].events = SSL_POLL_EVENT_R;
    items[1].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    items[1].desc.value.ssl = listener;
    items[1].events = SSL_POLL_EVENT_IC;

    receive_calls = data.receive_calls;
    if (!TEST_true(SSL_poll(items, 1, sizeof(items[0]), &timeout, 0,
            &result_count)))
        goto end;
    calls_one = data.receive_calls - receive_calls;

    receive_calls = data.receive_calls;
    if (!TEST_true(SSL_poll(items, 2, sizeof(items[0]), &timeout, 0,
            &result_count)))
        goto end;
    calls_two = data.receive_calls - receive_calls;

    /* The tick must have received something, or the comparison proves nothing. */
    if (!TEST_int_gt(calls_one, 0)
        || !TEST_int_eq(calls_two, calls_one))
        goto end;

    /* Application data for the connection, then a failure of the next receive. */
    if (!TEST_true(SSL_write_ex(clientssl, "hello", 5, &written))
        || !TEST_size_t_eq(written, 5))
        goto end;

    data.transient_only = 0;
    data.receive_calls = 0;
    data.pass_calls = 1;

    items[0].events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_W | SSL_POLL_EVENT_EC;
    items[1].events = SSL_POLL_EVENT_EL;

    for (i = 0; i < 2; i++) {
        items[0].revents = items[1].revents = 0;
        if (!TEST_true(SSL_poll(items, 2, sizeof(items[0]), &timeout, 0,
                &result_count)))
            goto end;

        conn_failed = (items[0].revents & SSL_POLL_EVENT_EC) != 0;
        listener_failed = (items[1].revents & SSL_POLL_EVENT_EL) != 0;

        /* One snapshot of the transport: both items see it, or neither does. */
        if (!TEST_int_eq(conn_failed, listener_failed)
            || (conn_failed
                && !TEST_uint64_t_eq(items[0].revents, SSL_POLL_EVENT_EC)))
            goto end;
    }

    /* A later receive has failed by now, whichever poll first found it. */
    if (!TEST_true(listener_failed))
        goto end;

    testresult = 1;
end:
    BIO_free_all(filter);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    ERR_clear_error();
    return testresult;
}

/*
 * A child which has failed on its own, with the listener healthy, is neither
 * readable nor writable: SSL_poll() must report SSL_POLL_EVENT_EC alone, and
 * must not leave an error on the caller's queue.
 *
 * That holds with and without SSL_POLL_FLAG_NO_HANDLE_EVENTS, which must agree.
 * It also holds while the peer's datagram is queued for the child: the first
 * poll ticks the listener, which queues it, and the second poll, which does not
 * tick, must not report it as readable.
 *
 * The failure is made by a timeout which is always expired, so the child
 * exhausts its retransmissions in one call and nothing here waits for a timer.
 */
static int test_dtls_poll_failed_conn(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    SSL_POLL_ITEM item;
    struct timeval timeout = { 0, 0 };
    size_t result_count = 0;
    int i, ret = 0, testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    SSL_CTX_set_new_pending_conn_cb(sctx, tiny_retransmit_timer_pending_cb, NULL);

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !TEST_true(drive_until_connection_queued(listener, clientssl))
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    /*
     * The client is never driven again, so no flight is ever acknowledged. The
     * first call sends the flight, and each later one retransmits it at once,
     * so the budget is spent after a fixed number of calls.
     */
    for (i = 0; i < 16; i++) {
        ret = SSL_accept(serverssl);
        if (SSL_get_error(serverssl, ret) != SSL_ERROR_WANT_READ)
            break;
    }
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_SSL))
        goto end;

    memset(&item, 0, sizeof(item));
    item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    item.desc.value.ssl = serverssl;
    item.events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_W | SSL_POLL_EVENT_EC;

    /*
     * The peer answers the flight, so that a datagram is queued for the child.
     * It either has finished, or is waiting for the child.
     */
    ret = SSL_connect(clientssl);
    if (!TEST_true(ret == 1
            || SSL_get_error(clientssl, ret) == SSL_ERROR_WANT_READ))
        goto end;
    ERR_clear_error();
    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout, 0, &result_count))
        || !TEST_uint64_t_eq(item.revents, SSL_POLL_EVENT_EC)
        || !TEST_size_t_eq(result_count, 1)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    /* Without handling events, the same child is just as terminal. */
    item.revents = 0;
    result_count = 0;
    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
        || !TEST_uint64_t_eq(item.revents, SSL_POLL_EVENT_EC)
        || !TEST_size_t_eq(result_count, 1)
        || !TEST_ulong_eq(ERR_peek_error(), 0))
        goto end;

    /* Nor is it writable, or readable, when polled for those alone. */
    item.events = SSL_POLL_EVENT_W;
    item.revents = 0;
    result_count = 0;
    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
        || !TEST_uint64_t_eq(item.revents, 0)
        || !TEST_size_t_eq(result_count, 0))
        goto end;

    item.events = SSL_POLL_EVENT_R;
    item.revents = 0;
    result_count = 0;
    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count))
        || !TEST_uint64_t_eq(item.revents, 0)
        || !TEST_size_t_eq(result_count, 0))
        goto end;

    testresult = 1;
end:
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
 * A retransmission which meets a transient send failure is not a failure of the
 * child. SSL_handle_events() reports it as not handled, but the connection is
 * not in an error state, so a datagram already queued for it is still readable.
 *
 * The timeout is always expired, so polling retransmits at once, and the send
 * filter rejects every send as transient.
 */
static int test_dtls_poll_transient_retransmit_keeps_read(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO *filter = NULL;
    struct failing_send_data send_data;
    SSL_POLL_ITEM item;
    struct timeval timeout = { 0, 0 };
    size_t result_count = 0;
    int ret, testresult = 0;

    memset(&send_data, 0, sizeof(send_data));

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    SSL_CTX_set_new_pending_conn_cb(sctx, tiny_retransmit_timer_pending_cb, NULL);

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !TEST_true(drive_until_connection_queued(listener, clientssl))
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    /* The server's flight goes out, and the peer answers it. */
    ret = SSL_accept(serverssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_READ))
        goto end;
    ret = SSL_connect(clientssl);
    if (!TEST_true(ret == 1
            || SSL_get_error(clientssl, ret) == SSL_ERROR_WANT_READ))
        goto end;
    ERR_clear_error();

    /* From here on every send is rejected as transient. */
    if (!TEST_ptr(filter = push_failing_filter(SSL_get_wbio(serverssl),
                      &send_data)))
        goto end;
    SSL_set0_wbio(serverssl, filter);
    filter = NULL;
    send_data.fails_remaining = 1000;

    memset(&item, 0, sizeof(item));
    item.desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    item.desc.value.ssl = serverssl;
    item.events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_W | SSL_POLL_EVENT_EC;

    ERR_clear_error();
    if (!TEST_true(SSL_poll(&item, 1, sizeof(item), &timeout, 0, &result_count))
        /* The retransmission was tried, or the poll proves nothing. */
        || !TEST_int_gt(send_data.sends, 0)
        || !TEST_uint64_t_eq(item.revents & SSL_POLL_EVENT_EC, 0)
        || !TEST_uint64_t_eq(item.revents & SSL_POLL_EVENT_R, SSL_POLL_EVENT_R))
        goto end;

    testresult = 1;
end:
    BIO_free_all(filter);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    ERR_clear_error();
    return testresult;
}

/*
 * Connections of one listener share its socket, so polling several of them must
 * tick the listener once, not once per connection.
 *
 * What is checked: polling two children of a listener makes no more receives
 * on the listener's socket than polling one. A tick cannot be counted directly,
 * so the receives it makes are counted by a filter on the listener's BIO. How
 * many receives one tick makes is not relied on, only that a second child adds
 * none.
 *
 * Both polls end with a listener on a memory BIO, which has no socket and so
 * fails translation before any wait, and SSL_POLL_FLAG_NO_HANDLE_EVENTS keeps
 * the readout from ticking. The receives counted are therefore only those of
 * the tick that translation makes first.
 */
static int test_dtls_poll_ticks_listener_once(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *mem_listener = NULL;
    SSL *clientssl[2] = { NULL, NULL };
    SSL *serverssl[2] = { NULL, NULL };
    BIO_ADDR *server_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *rbio, *mem_bio1 = NULL, *mem_bio2 = NULL;
    struct failing_recv_data data = { 0 };
    SSL_POLL_ITEM one_child[2], two_children[3];
    struct timeval timeout = { 0, 20000 };
    size_t result_count = 0;
    int server_fd = -1, client_fd[2] = { -1, -1 };
    int i, receive_calls, calls_one_child, calls_two_children, testresult = 0;

    /* The filter only counts: no receive is made to fail. */
    data.transient_only = 1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd)))
        goto end;

    for (i = 0; i < 2; i++) {
        if (!TEST_true(create_dtls_client_for_addr(cctx, server_addr,
                &clientssl[i], &client_fd[i]))
            || !TEST_true(drive_until_connection_queued(listener, clientssl[i]))
            || !TEST_ptr(serverssl[i] = SSL_accept_connection(listener,
                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
            || !TEST_true(create_ssl_connection(serverssl[i], clientssl[i],
                SSL_ERROR_NONE)))
            goto end;
    }

    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Poll tick counting filter"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    BIO_push(filter, rbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    /* A listener on a memory BIO has no socket to wait on, so translation fails. */
    if (!TEST_true(BIO_new_bio_dgram_pair(&mem_bio1, 0, &mem_bio2, 0))
        || !TEST_ptr(mem_listener = SSL_new_listener(sctx,
                         SSL_LISTENER_FLAG_NO_VALIDATE
                             | SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto end;
    SSL_set_bio(mem_listener, mem_bio1, mem_bio1);
    mem_bio1 = NULL;
    if (!TEST_true(SSL_listen(mem_listener)))
        goto end;

    /* Both children, then the item which fails translation. */
    memset(two_children, 0, sizeof(two_children));
    for (i = 0; i < 2; i++) {
        two_children[i].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
        two_children[i].desc.value.ssl = serverssl[i];
        two_children[i].events = SSL_POLL_EVENT_R;
    }
    two_children[2].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    two_children[2].desc.value.ssl = mem_listener;
    two_children[2].events = SSL_POLL_EVENT_IC;

    /* The first child only, then the same item which fails translation. */
    one_child[0] = two_children[0];
    one_child[1] = two_children[2];

    receive_calls = data.receive_calls;
    if (!TEST_false(SSL_poll(one_child, 2, sizeof(one_child[0]), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count)))
        goto end;
    calls_one_child = data.receive_calls - receive_calls;

    receive_calls = data.receive_calls;
    if (!TEST_false(SSL_poll(two_children, 3, sizeof(two_children[0]), &timeout,
            SSL_POLL_FLAG_NO_HANDLE_EVENTS, &result_count)))
        goto end;
    calls_two_children = data.receive_calls - receive_calls;

    /* The tick must have received something, or the comparison proves nothing. */
    if (!TEST_int_gt(calls_one_child, 0)
        || !TEST_int_eq(calls_two_children, calls_one_child))
        goto end;

    testresult = 1;
end:
    BIO_free_all(filter);
    SSL_free(mem_listener);
    BIO_free(mem_bio1);
    BIO_free(mem_bio2);
    for (i = 0; i < 2; i++) {
        SSL_free(serverssl[i]);
        SSL_free(clientssl[i]);
        if (client_fd[i] >= 0)
            BIO_closesocket(client_fd[i]);
    }
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    ERR_clear_error();
    return testresult;
}

/*
 * A connection polled only for SSL_POLL_EVENT_EC has no read interest of its
 * own, but a failure of the shared transport is found by reading it, so the
 * poll has to watch the listener's socket. Without it the poll waits on
 * nothing, or only on the notifier, and sleeps through the failure.
 *
 * What is checked: translating such an item asks the listener's read BIO for
 * its poll descriptor. The query is counted by a filter on that BIO, so this
 * does not depend on the BIO having a socket.
 *
 * The last item is a listener on a memory BIO, which fails translation after
 * the connection has been translated, so the poll returns without waiting.
 */
static int test_dtls_poll_ec_only_watches_listener_socket(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    SSL *mem_listener = NULL;
    BIO_ADDR *client_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *rbio, *mem_bio1 = NULL, *mem_bio2 = NULL;
    struct failing_recv_data data = { 0 };
    SSL_POLL_ITEM items[2];
    struct timeval timeout = { 1, 0 };
    size_t result_count = 0;
    int testresult = 0;

    /* The filter only counts receives and descriptor queries. */
    data.transient_only = 1;
    data.bound_poll_queries = 1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !TEST_true(drive_until_connection_queued(listener, clientssl))
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;

    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Poll descriptor counting filter"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    BIO_push(filter, rbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    /* A listener on a memory BIO has no socket to wait on, so translation fails. */
    if (!TEST_true(BIO_new_bio_dgram_pair(&mem_bio1, 0, &mem_bio2, 0))
        || !TEST_ptr(mem_listener = SSL_new_listener(sctx,
                         SSL_LISTENER_FLAG_NO_VALIDATE
                             | SSL_LISTENER_FLAG_SINGLE_THREAD)))
        goto end;
    SSL_set_bio(mem_listener, mem_bio1, mem_bio1);
    mem_bio1 = NULL;
    if (!TEST_true(SSL_listen(mem_listener)))
        goto end;

    memset(items, 0, sizeof(items));
    items[0].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    items[0].desc.value.ssl = serverssl;
    items[0].events = SSL_POLL_EVENT_EC;
    items[1].desc.type = BIO_POLL_DESCRIPTOR_TYPE_SSL;
    items[1].desc.value.ssl = mem_listener;
    items[1].events = SSL_POLL_EVENT_IC;

    if (!TEST_false(SSL_poll(items, 2, sizeof(items[0]), &timeout, 0,
            &result_count))
        || !TEST_int_gt(data.poll_queries, 0))
        goto end;

    testresult = 1;
end:
    BIO_free_all(filter);
    SSL_free(mem_listener);
    BIO_free(mem_bio1);
    BIO_free(mem_bio2);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    ERR_clear_error();
    return testresult;
}

/*
 * A peer whose handshake fails is not a connection to accept. The listener is
 * healthy, so accepting must not hand it back, nor leave the peer's handshake
 * error on the caller's error queue.
 *
 * idx 0: a malformed ClientHello, sent to a listener which validates cookies,
 *        and which therefore refuses it before the cookie
 * idx 1: the same ClientHello, sent to a listener which does not validate, so
 *        the connection is created and its first handshake call fails
 * idx 2: a listener which validates cookies, and a peer which returns a valid
 *        cookie but shares no cipher with it, so the handshake fails after the
 *        cookie has been verified
 */
static int test_dtls_listener_bad_peer_leaves_no_error(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *accepted = NULL;
    BIO_ADDR *client_addr = NULL, *server_addr = NULL;
    struct in_addr ina;
    BIO_MSG msg;
    size_t sent = 0;
    uint64_t flags = SSL_LISTENER_FLAG_SINGLE_THREAD;
    int i, testresult = 0;
    /* A DTLS 1.2 ClientHello whose body is shorter than its fields need. */
    unsigned char bad_clienthello[] = {
        /* Record: handshake, DTLS 1.0, epoch 0, sequence 0, length 16 */
        0x16, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        /* Handshake: ClientHello, length 4, sequence 0, offset 0, fragment 4 */
        0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        /* Truncated body */
        0xfe, 0xfd, 0x00, 0x00
    };

    if (idx == 1)
        flags |= SSL_LISTENER_FLAG_NO_VALIDATE;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;

    /* The two sides have no cipher in common, whatever the certificate. */
    if (idx == 2
        && (!TEST_true(SSL_CTX_set_cipher_list(sctx,
                "ECDHE-ECDSA-AES128-GCM-SHA256"))
            || !TEST_true(SSL_CTX_set_cipher_list(cctx,
                "ECDHE-RSA-AES128-GCM-SHA256"))))
        goto end;

    if (!TEST_true(create_dtls_listener_and_client_mem(sctx, cctx, flags,
            &listener, &clientssl, &client_addr)))
        goto end;

    if (idx == 2) {
        /*
         * The client answers the cookie request, then the listener's handshake
         * with it fails. Nothing may ever be accepted.
         */
        for (i = 0; i < 20; i++) {
            /* The handshake can never complete. */
            if (!TEST_int_le(SSL_connect(clientssl), 0))
                goto end;
            ERR_clear_error();
            accepted = SSL_accept_connection(listener,
                SSL_ACCEPT_CONNECTION_NO_BLOCK);
            if (!TEST_ptr_null(accepted)
                || !TEST_ulong_eq(ERR_peek_error(), 0)
                || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener),
                    0))
                goto end;
        }
        testresult = 1;
        goto end;
    }

    /* Send the datagram to the listener's address, from the client's BIO. */
    ina.s_addr = htonl(INADDR_LOOPBACK);
    if (!TEST_ptr(server_addr = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(server_addr, AF_INET, &ina, sizeof(ina),
            htons(54321))))
        goto end;

    memset(&msg, 0, sizeof(msg));
    msg.data = bad_clienthello;
    msg.data_len = sizeof(bad_clienthello);
    msg.peer = server_addr;
    if (!TEST_true(BIO_sendmmsg(SSL_get_wbio(clientssl), &msg, sizeof(msg), 1, 0,
            &sent))
        || !TEST_size_t_eq(sent, 1))
        goto end;

    ERR_clear_error();
    accepted = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    if (!TEST_ptr_null(accepted)
        || !TEST_ulong_eq(ERR_peek_error(), 0)
        || !TEST_size_t_eq(SSL_get_accept_connection_queue_len(listener), 0))
        goto end;

    testresult = 1;
end:
    SSL_free(accepted);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(client_addr);
    BIO_ADDR_free(server_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    ERR_clear_error();
    return testresult;
}

#define MANY_PENDING_PEERS 20

/*
 * When the shared transport fails while handshakes are pending, the diagnostic
 * of the failure must survive on the caller's error queue. The first pending
 * connection to find the failure is not the only one which is driven, and each
 * of the others must not queue the same error again: the queue holds only 16
 * entries, so enough repeats push out the original.
 *
 * Every peer's ClientHello is received by the first receive, which makes all of
 * them pending, and the second receive, inside the first pending connection's
 * handshake, is the one which fails.
 */
static int test_dtls_listener_failure_keeps_original_error(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *peer = NULL, *accepted = NULL;
    BIO_ADDR *client_addr = NULL, *peer_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *rbio, *client_bio;
    struct failing_recv_data data = { 0 };
    struct in_addr ina;
    unsigned long err;
    const char *errdata;
    int flags, i, original_found = 0, testresult = 0;

    data.pass_calls = 1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_2_VERSION, DTLS1_2_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_dtls_listener_and_client_mem(sctx, cctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &clientssl, &client_addr))
        || !TEST_ptr(client_bio = SSL_get_wbio(clientssl)))
        goto end;

    /* Each peer is a client on the same BIO, from its own address. */
    ina.s_addr = htonl(INADDR_LOOPBACK);
    for (i = 0; i < MANY_PENDING_PEERS; i++) {
        if (!TEST_ptr(peer_addr = BIO_ADDR_new())
            || !TEST_true(BIO_ADDR_rawmake(peer_addr, AF_INET, &ina, sizeof(ina),
                htons(20000 + i)))
            || !TEST_true(BIO_dgram_set0_local_addr(client_bio, peer_addr)))
            goto end;
        peer_addr = NULL;

        if (!TEST_true(BIO_up_ref(client_bio)))
            goto end;
        if (!TEST_ptr(peer = SSL_new(cctx))) {
            BIO_free(client_bio);
            goto end;
        }
        SSL_set_bio(peer, client_bio, client_bio);
        SSL_set_connect_state(peer);
        if (!TEST_int_le(SSL_connect(peer), 0)) {
            SSL_free(peer);
            peer = NULL;
            goto end;
        }
        SSL_free(peer);
        peer = NULL;
    }

    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Pass first receive, then fail"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &data);
    BIO_set_init(filter, 1);
    if (!TEST_ptr(rbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(rbio)))
        goto end;

    BIO_push(filter, rbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    ERR_clear_error();
    accepted = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    while ((err = ERR_get_error_all(NULL, NULL, NULL, &errdata, &flags)) != 0)
        if (errdata != NULL && strstr(errdata, "original-bio-diagnostic") != NULL)
            original_found = 1;

    /* The failure came from the second receive, so the first had pending peers. */
    if (!TEST_ptr_null(accepted)
        || !TEST_int_ge(data.receive_calls, 2)
        || !TEST_true(original_found))
        goto end;

    testresult = 1;
end:
    SSL_free(accepted);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_free_all(filter);
    BIO_ADDR_free(client_addr);
    BIO_ADDR_free(peer_addr);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    ERR_clear_error();
    return testresult;
}

static unsigned int short_retransmit_timer_cb(SSL *ssl, unsigned int old)
{
    return 200000;
}

static int short_retransmit_timer_pending_cb(SSL_CTX *ctx, SSL *newssl, void *arg)
{
    DTLS_set_timer_cb(newssl, short_retransmit_timer_cb);
    return 1;
}

/*
 * After the listener has retained a fatal receive error, a connection whose
 * handshake flight is still waiting for retransmission must not send it
 * again, whether the application drives the timer with SSL_handle_events() or
 * DTLSv1_handle_timeout(), and the timer queries must report no pending
 * timeout. The connection itself has not observed the failure: another call
 * on the listener discovered it.
 *
 * idx 0 drives the timer with SSL_handle_events(), idx 1 with
 * DTLSv1_handle_timeout().
 */
static int test_dtls_listener_failure_stops_timer(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *listener = NULL, *clientssl = NULL, *serverssl = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO_METHOD *method = NULL;
    BIO *filter = NULL, *sockbio, *send_filter = NULL;
    struct failing_recv_data recv_data = { 0 };
    struct failing_send_data send_data = { 0 };
    struct timeval tv;
    int server_fd = -1, client_fd = -1, is_infinite = 0;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, DTLS_server_method(),
            DTLS_client_method(), DTLS1_VERSION, 0, &sctx, &cctx, cert,
            privkey)))
        goto end;

    SSL_CTX_set_new_pending_conn_cb(sctx, short_retransmit_timer_pending_cb, NULL);

    if (!TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_NO_VALIDATE | SSL_LISTENER_FLAG_SINGLE_THREAD,
            &listener, &server_addr, &server_fd))
        || !TEST_true(SSL_set_blocking_mode(listener, 0))
        || !TEST_true(create_dtls_client_for_addr(cctx, server_addr, &clientssl,
            &client_fd))
        || !TEST_true(drive_until_connection_queued(listener, clientssl))
        || !TEST_ptr(serverssl = SSL_accept_connection(listener,
                         SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    /* The handshake has not finished, so a flight is waiting for its timer. */
    if (!TEST_true(SSL_get_event_timeout(serverssl, &tv, &is_infinite))
        || !TEST_false(is_infinite))
        goto end;

    /* Count the datagrams the listener sends, without rejecting any. */
    if (!TEST_ptr(sockbio = SSL_get_wbio(listener))
        || !TEST_ptr(send_filter = BIO_new(bio_f_failing_send_filter()))
        || !TEST_true(BIO_up_ref(sockbio))) {
        BIO_free(send_filter);
        goto end;
    }

    BIO_set_data(send_filter, &send_data);
    BIO_set_init(send_filter, 1);
    BIO_push(send_filter, sockbio);
    SSL_set0_wbio(listener, send_filter);

    /* Make every later receive on the listener fail permanently. */
    if (!TEST_ptr(method = BIO_meth_new(0x84 | BIO_TYPE_FILTER,
                      "Failing datagram receive filter"))
        || !TEST_true(BIO_meth_set_ctrl(method, failing_recv_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(method, failing_recv_recvmmsg))
        || !TEST_ptr(filter = BIO_new(method)))
        goto end;

    BIO_set_data(filter, &recv_data);
    BIO_set_init(filter, 1);
    if (!TEST_ptr(sockbio = SSL_get_rbio(listener))
        || !TEST_true(BIO_up_ref(sockbio)))
        goto end;

    BIO_push(filter, sockbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    /* Another call on the listener discovers the failure. */
    ERR_clear_error();
    if (!TEST_ptr_null(SSL_accept_connection(listener,
            SSL_ACCEPT_CONNECTION_NO_BLOCK)))
        goto end;

    ERR_clear_error();

    /* The timer queries must agree with the failed state. */
    if (!TEST_true(SSL_get_event_timeout(serverssl, &tv, &is_infinite))
        || !TEST_true(is_infinite)
        || !TEST_int_eq(DTLSv1_get_timeout(serverssl, &tv), 0))
        goto end;

    /* Let the 200ms retransmission timer expire, then drive it. */
    OSSL_sleep(250);
    send_data.sends = 0;
    if (idx == 0) {
        if (!TEST_false(SSL_handle_events(serverssl)))
            goto end;
    } else if (!TEST_int_eq(DTLSv1_handle_timeout(serverssl), -1)) {
        goto end;
    }

    ERR_clear_error();
    if (!TEST_int_eq(send_data.sends, 0))
        goto end;

    testresult = 1;
end:
    BIO_free_all(filter);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_free(listener);
    BIO_ADDR_free(server_addr);
    if (client_fd >= 0)
        BIO_closesocket(client_fd);
    if (server_fd >= 0)
        BIO_closesocket(server_fd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    BIO_meth_free(method);
    BIO_meth_free(method_failing_send);
    method_failing_send = NULL;
    ERR_clear_error();
    return testresult;
}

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
static int fatal_pending_recv_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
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
        || !TEST_true(BIO_meth_set_recvmmsg(meth, fatal_pending_recv_recvmmsg))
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

/* Fails every receive permanently, without queueing an error */
static int silent_fatal_recv_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride,
    size_t num_msg, uint64_t flags, size_t *msgs_processed)
{
    *msgs_processed = 0;
    return 0;
}

/*
 * A failed accept must leave an error saying why. The network BIO here fails
 * its receive without raising anything, while an unrelated error is already
 * on the queue. The failure must be reported as the internal error, not leave
 * the unrelated entry to be read as the cause, and must be retained as such
 * for later calls.
 *
 * idx 0: nonblocking accept; idx 1: blocking accept; both with an unrelated
 * ERR_LIB_USER entry. idx 2, 3 and 4: nonblocking accept with a stale
 * ECONNREFUSED (peer-scoped), BIO_R_NON_FATAL or EAGAIN entry, none of which
 * may make the silent failure be classified as transient.
 */
static int test_dtls_accept_failure_stale_error(int idx)
{
    SSL_CTX *sctx = NULL;
    SSL *listener = NULL;
    BIO_ADDR *server_addr = NULL;
    BIO_METHOD *meth = NULL;
    BIO *sockbio, *filter = NULL;
    uint64_t flags = idx == 1 ? 0 : SSL_ACCEPT_CONNECTION_NO_BLOCK;
    unsigned long err;
    int i, server_fd = -1, testresult = 0;

    if (!TEST_ptr(sctx = SSL_CTX_new(DTLS_server_method()))
        || !TEST_true(create_udp_listener(sctx,
            SSL_LISTENER_FLAG_SINGLE_THREAD, &listener, &server_addr,
            &server_fd)))
        goto end;

    if (!TEST_ptr(meth = BIO_meth_new(BIO_TYPE_FAILING_RECV_FILTER,
                      "Silent failing datagram recv filter"))
        || !TEST_true(BIO_meth_set_ctrl(meth, failing_send_ctrl))
        || !TEST_true(BIO_meth_set_recvmmsg(meth, silent_fatal_recv_recvmmsg))
        || !TEST_ptr(sockbio = SSL_get_rbio(listener))
        || !TEST_ptr(filter = BIO_new(meth)))
        goto end;
    BIO_set_init(filter, 1);
    if (!TEST_true(BIO_up_ref(sockbio)))
        goto end;
    BIO_push(filter, sockbio);
    SSL_set0_rbio(listener, filter);
    filter = NULL;

    ERR_clear_error();
    /* A stale entry which reads as transient must not hide the failure. */
    switch (idx) {
    case 2:
#ifdef OPENSSL_SYS_WINDOWS
        ERR_raise(ERR_LIB_SYS, WSAECONNREFUSED);
#else
        ERR_raise(ERR_LIB_SYS, ECONNREFUSED);
#endif
        break;
    case 3:
        ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
        break;
    case 4:
#ifdef OPENSSL_SYS_WINDOWS
        ERR_raise(ERR_LIB_SYS, WSAEWOULDBLOCK);
#else
        ERR_raise(ERR_LIB_SYS, EAGAIN);
#endif
        break;
    default:
        ERR_raise(ERR_LIB_USER, ERR_R_PASSED_INVALID_ARGUMENT);
        break;
    }

    /*
     * The first accept discovers the failure and the second replays it after
     * the queue is emptied. Neither may report the unrelated entry.
     */
    for (i = 0; i < 2; i++) {
        if (!TEST_ptr_null(SSL_accept_connection(listener, flags)))
            goto end;

        /*
         * What the first accept leaves depends on which layer reports the
         * failure, so it only has to leave something. The second accept can
         * only report what the listener retained.
         */
        err = ERR_peek_last_error();
        if (!TEST_ulong_ne(err, 0))
            goto end;
        if (i == 1
            && (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_BIO)
                || !TEST_int_eq(ERR_GET_REASON(err), ERR_R_INTERNAL_ERROR)))
            goto end;

        ERR_clear_error();
    }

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
    ADD_ALL_TESTS(test_dtls_listener_permanent_recv_error, 2 * RECV_ERROR_NUM_SCENARIOS);
    ADD_TEST(test_dtls_listener_fatal_alert_retry_after_failure);
    ADD_ALL_TESTS(test_dtls_listener_transient_recv_error, 2);
    ADD_ALL_TESTS(test_dtls_poll_failure_leaves_error_queue,
        POLL_ERR_NUM_SCENARIOS);
    ADD_TEST(test_dtls_poll_failed_conn);
    ADD_TEST(test_dtls_poll_transient_retransmit_keeps_read);
    ADD_TEST(test_dtls_poll_ticks_listener_once);
    ADD_TEST(test_dtls_poll_readout_ticks_once);
    ADD_TEST(test_dtls_poll_ec_only_watches_listener_socket);
    ADD_ALL_TESTS(test_dtls_listener_bad_peer_leaves_no_error, 3);
    ADD_TEST(test_dtls_listener_failure_keeps_original_error);
    ADD_ALL_TESTS(test_dtls_listener_failure_stops_timer, 2);
#endif

#if (defined(__linux__) && defined(IP_RECVERR)) || defined(OPENSSL_SYS_WINDOWS)
    ADD_ALL_TESTS(test_dtls_listener_peer_udp_error_scope, 4);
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
    ADD_TEST(test_dtls_poll_null_item);
#if defined(OPENSSL_THREADS)
    ADD_ALL_TESTS(test_dtls_poll_shared_listener, 8);
    ADD_ALL_TESTS(test_dtls_listener_sibling_call_while_receiving, 4);
    ADD_MFAIL_TEST(test_dtls_poll_registration_failure);
    ADD_ALL_TESTS(test_dtls_poll_cleanup_order, OSSL_NELEM(poll_cleanup_cases));
    ADD_TEST(test_dtls_poll_notification_generation);
    ADD_TEST(test_dtls_poll_nested_in_pending_cb);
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
    ADD_ALL_TESTS(test_dtls_blocking_write_listener_failed, 2);
#ifndef OPENSSL_NO_DTLS1_3
    ADD_ALL_TESTS(test_dtls_blocking_ticket_listener_failed, 4);
#endif
    ADD_ALL_TESTS(test_dtls_nonblocking_write_retry_two_conns, 2);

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
#endif

    /* Max number of pending connections tests */
    ADD_TEST(test_dtls_listener_max_pending_conns_api);
    ADD_TEST(test_dtls_listener_max_pending_conns_invalid);
    ADD_TEST(test_dtls_listener_max_dgram_size_api);
    ADD_TEST(test_dtls_listener_max_dgram_size_functional);
    ADD_TEST(test_pending_conn_cap_enforcement);
    ADD_TEST(test_pending_cap_with_timeout);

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
    ADD_TEST(test_dtls_demux_alloc_failure_not_permanent);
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
    ADD_ALL_TESTS(test_dtls_accept_failure_stale_error, 5);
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
