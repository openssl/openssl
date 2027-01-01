/*
 * Copyright 2025-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "internal/sockets.h"
#include "internal/statem.h"
#include <openssl/rand.h>

static const unsigned char alpn_ossltest[] = {
    /* "\x08ossltest" (hex for EBCDIC resilience) */
    0x08, 0x6f, 0x73, 0x73, 0x6c, 0x74, 0x65, 0x73, 0x74
};

DEF_FUNC(hf_unbind)
{
    int ok = 0;
    const char *name;

    F_POP(name);
    RADIX_PROCESS_set_obj(RP(), name, NULL);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_bind)
{
    int ok = 0;
    const char *name;
    RADIX_OBJ *empty_obj;

    F_POP(name);

    if (!TEST_ptr(empty_obj = RADIX_OBJ_new_empty(name))
        || !TEST_true(RADIX_PROCESS_set_obj(RP(), name, empty_obj))) {
        RADIX_OBJ_free(empty_obj);
        goto err;
    }

    ok = 1;
err:
    return ok;
}

static int ssl_ctx_select_alpn(SSL *ssl,
    const unsigned char **out, unsigned char *out_len,
    const unsigned char *in, unsigned int in_len,
    void *arg)
{
    if (SSL_select_next_proto((unsigned char **)out, out_len,
            alpn_ossltest, sizeof(alpn_ossltest), in, in_len)
        != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;

    return SSL_TLSEXT_ERR_OK;
}

static void keylog_cb(const SSL *ssl, const char *line)
{
    ossl_crypto_mutex_lock(RP()->gm);
    BIO_printf(RP()->keylog_out, "%s", line);
    (void)BIO_flush(RP()->keylog_out);
    ossl_crypto_mutex_unlock(RP()->gm);
}

static int ssl_ctx_configure(SSL_CTX *ctx, int is_server)
{
    if (!TEST_true(ossl_quic_set_diag_title(ctx, "quic_radix_test")))
        return 0;

    if (!is_server)
        return 1;

    if (RP()->keylog_out != NULL)
        SSL_CTX_set_keylog_callback(ctx, keylog_cb);

    if (!TEST_int_eq(SSL_CTX_use_certificate_file(ctx, cert_file,
                         SSL_FILETYPE_PEM),
            1)
        || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(ctx, key_file,
                            SSL_FILETYPE_PEM),
            1))
        return 0;

    SSL_CTX_set_alpn_select_cb(ctx, ssl_ctx_select_alpn, NULL);
    return 1;
}

static int ssl_create_bound_socket(uint16_t listen_port,
    int *p_fd, uint16_t *p_result_port)
{
    int ok = 0;
    int fd = -1;
    BIO_ADDR *addr = NULL;
    union BIO_sock_info_u info;
    struct in_addr ina;

    ina.s_addr = htonl(INADDR_LOOPBACK);

    fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    if (!TEST_int_ge(fd, 0))
        goto err;

    if (!TEST_true(BIO_socket_nbio(fd, 1)))
        goto err;

    if (!TEST_ptr(addr = BIO_ADDR_new()))
        goto err;

    if (!TEST_true(BIO_ADDR_rawmake(addr, AF_INET,
            &ina, sizeof(ina), 0)))
        goto err;

    if (!TEST_true(BIO_bind(fd, addr, 0)))
        goto err;

    info.addr = addr;
    if (!TEST_true(BIO_sock_info(fd, BIO_SOCK_INFO_ADDRESS, &info)))
        goto err;

    if (!TEST_int_gt(BIO_ADDR_rawport(addr), 0))
        goto err;

    ok = 1;
err:
    if (!ok && fd >= 0)
        BIO_closesocket(fd);
    else if (ok) {
        *p_fd = fd;
        if (p_result_port != NULL)
            *p_result_port = BIO_ADDR_rawport(addr);
    }
    BIO_ADDR_free(addr);
    return ok;
}

/* Attaches bio as both rbio and wbio, consuming the caller's reference. */
static int ssl_attach_bio(SSL *ssl, BIO *bio)
{
    SSL_set0_rbio(ssl, bio);
    if (!TEST_true(BIO_up_ref(bio)))
        return 0;

    SSL_set0_wbio(ssl, bio);

    return 1;
}

static int ssl_attach_bio_dgram(SSL *ssl,
    uint16_t local_port, uint16_t *actual_port)
{
    int s_fd = -1;
    BIO *bio;

    if (!TEST_true(ssl_create_bound_socket(local_port, &s_fd, actual_port)))
        return 0;

    if (!TEST_ptr(bio = BIO_new_dgram(s_fd, BIO_CLOSE))) {
        BIO_closesocket(s_fd);
        return 0;
    }

    return ssl_attach_bio(ssl, bio);
}

DEF_FUNC(hf_new_ssl)
{
    int ok = 0;
    const char *name;
    SSL_CTX *ctx = NULL;
    const SSL_METHOD *method;
    SSL *ssl;
    uint64_t flags;
    int is_server, is_domain, is_ta, is_no_bio;

    F_POP2(name, flags);

    is_domain = ((flags & 2) != 0);
    is_server = ((flags & 1) != 0);
    is_ta = ((flags & 4) != 0);
    is_no_bio = ((flags & 8) != 0);

    if (is_server)
        method = OSSL_QUIC_server_method();
    else if (is_ta)
        method = OSSL_QUIC_client_thread_method();
    else
        method = OSSL_QUIC_client_method();

    if (!TEST_ptr(ctx = SSL_CTX_new(method)))
        goto err;

#if defined(OPENSSL_NO_QUIC_THREAD_ASSIST) || !defined(OPENSSL_THREADS)
    if (is_ta) {
        TEST_skip("thread assisted mode not available");
        F_SKIP_REST();
    }
#endif

#if defined(OPENSSL_THREADS)
    if (is_ta) {
        uint64_t domain_flags = 0;

        /*
         * Rely on the OSSL_QUIC_client_thread_method() domain flag defaults
         * rather than setting them so the method's defaulting stays covered.
         */
        if (!TEST_true(SSL_CTX_get_domain_flags(ctx, &domain_flags))
            || !TEST_uint64_t_eq(domain_flags,
                SSL_DOMAIN_FLAG_MULTI_THREAD
                    | SSL_DOMAIN_FLAG_THREAD_ASSISTED
                    | SSL_DOMAIN_FLAG_BLOCKING))
            goto err;
    } else if (!TEST_true(SSL_CTX_set_domain_flags(ctx,
                   SSL_DOMAIN_FLAG_MULTI_THREAD
                       | SSL_DOMAIN_FLAG_BLOCKING))) {
        goto err;
    }
#endif

    if (!TEST_true(ssl_ctx_configure(ctx, is_server)))
        goto err;

    if (is_domain) {
        if (!TEST_ptr(ssl = SSL_new_domain(ctx, 0)))
            goto err;

    } else if (is_server) {
        if (!TEST_ptr(ssl = SSL_new_listener(ctx, 0)))
            goto err;
    } else {
        if (!TEST_ptr(ssl = SSL_new(ctx)))
            goto err;
    }

    if (!is_domain && !is_no_bio
        && !TEST_true(ssl_attach_bio_dgram(ssl, 0, NULL)))
        goto err;

    /* The interpreter must remain free to tick peers and advance the clock. */
    if (!is_domain && !TEST_true(SSL_set_blocking_mode(ssl, 0))) {
        SSL_free(ssl);
        goto err;
    }

    if (!TEST_true(ossl_quic_set_override_now_cb(ssl, get_time, NULL))) {
        SSL_free(ssl);
        goto err;
    }

    if (!TEST_true(RADIX_PROCESS_set_ssl(RP(), name, ssl))) {
        SSL_free(ssl);
        goto err;
    }

    ok = 1;
err:
    /* SSL object will hold ref, we don't need it */
    SSL_CTX_free(ctx);
    return ok;
}

DEF_FUNC(hf_new_ssl_listener_from)
{
    int ok = 0;
    SSL *domain, *listener;
    const char *listener_name;
    uint64_t flags;

    REQUIRE_SSL(domain);
    F_POP2(listener_name, flags);

    if (!TEST_ptr_null(RADIX_PROCESS_get_obj(RP(), listener_name)))
        goto err;

    if (!TEST_ptr(listener = SSL_new_listener_from(domain, flags)))
        goto err;

    if (!TEST_true(ssl_attach_bio_dgram(listener, 0, NULL))
        || !TEST_true(SSL_set_blocking_mode(listener, 0))) {
        SSL_free(listener);
        goto err;
    }

    if (!TEST_true(RADIX_PROCESS_set_ssl(RP(), listener_name, listener))) {
        SSL_free(listener);
        goto err;
    }

    radix_activate_slot(0);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_listen)
{
    int ok = 0, r;
    SSL *ssl;

    REQUIRE_SSL(ssl);

    r = SSL_listen(ssl);
    if (!TEST_true(r))
        goto err;

    if (SSL_get0_domain(ssl) == NULL)
        radix_activate_slot(0);

    ok = 1;
err:
    return ok;
}

#define OP_F_REPLACE_STREAM 0x8000000000000000
#define OP_F_MASK 0x7fffffffffffffff

DEF_FUNC(hf_new_stream)
{
    int ok = 0;
    int replace;
    RADIX_OBJ *stream_obj;
    const char *stream_name;
    SSL *conn, *stream, *old;
    uint64_t flags, do_accept;

    F_POP2(flags, do_accept);
    F_POP(stream_name);
    REQUIRE_SSL(conn);
    replace = ((OP_F_REPLACE_STREAM & flags) != 0);

    stream_obj = RADIX_PROCESS_get_obj(RP(), stream_name);
    if (replace == 0) {
        if (!TEST_ptr_null(stream_obj))
            goto err;
    } else if (TEST_ptr_null(stream_obj)) {
        goto err;
    }

    if (do_accept) {
        stream = SSL_accept_stream(conn, flags & OP_F_MASK);

        if (stream == NULL)
            F_SPIN_AGAIN();
    } else {
        stream = SSL_new_stream(conn, flags & OP_F_MASK);
    }

    if (!TEST_ptr(stream))
        goto err;

    /* TODO(QUIC RADIX): Implement wait behaviour */

    if (stream_obj != NULL) {
        ossl_crypto_mutex_lock(stream_obj->mx);
        old = stream_obj->ssl;
        stream_obj->ssl = stream;
        stream = NULL;
        ossl_crypto_mutex_unlock(stream_obj->mx);
        SSL_free(old);
    } else if (!TEST_true(RADIX_PROCESS_set_ssl(RP(), stream_name, stream))) {
        SSL_free(stream);
        goto err;
    }

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_accept_conn)
{
    int ok = 0;
    const char *conn_name;
    uint64_t flags;
    SSL *listener, *conn;

    F_POP2(conn_name, flags);
    REQUIRE_SSL(listener);

    if (!TEST_ptr_null(RADIX_PROCESS_get_obj(RP(), conn_name)))
        goto err;

    conn = SSL_accept_connection(listener, flags);
    if (conn == NULL)
        F_SPIN_AGAIN();

    if (!TEST_true(SSL_set_blocking_mode(conn, 0))) {
        SSL_free(conn);
        goto err;
    }

    if (!TEST_true(RADIX_PROCESS_set_ssl(RP(), conn_name, conn))) {
        SSL_free(conn);
        goto err;
    }
    radix_activate_obj(RADIX_PROCESS_get_obj(RP(), conn_name));

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_accept_conn_none)
{
    int ok = 0;
    SSL *listener, *conn;

    REQUIRE_SSL(listener);

    conn = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    if (!TEST_ptr_null(conn)) {
        SSL_free(conn);
        goto err;
    }

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_accept_stream_none)
{
    int ok = 0;
    const char *conn_name;
    uint64_t flags;
    SSL *conn, *stream;

    F_POP2(conn_name, flags);

    if (!TEST_ptr(conn = RADIX_PROCESS_get_ssl(RP(), conn_name)))
        goto err;

    stream = SSL_accept_stream(conn, flags);
    if (!TEST_ptr_null(stream)) {
        SSL_free(stream);
        goto err;
    }

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_pop_err)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;

    ERR_HANDLE_pop(&hdl);

    return 1;
}

static int hf_stream_reset_impl(FUNC_CTX *fctx, int expect_success)
{
    int ok = 0;
    const char *name;
    SSL_STREAM_RESET_ARGS args = { 0 };
    SSL *ssl;

    F_POP2(name, args.quic_error_code);
    REQUIRE_SSL(ssl);

    if (expect_success) {
        if (!TEST_true(SSL_stream_reset(ssl, &args, sizeof(args))))
            goto err;
    } else {
        if (!TEST_false(SSL_stream_reset(ssl, &args, sizeof(args))))
            goto err;
    }

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_stream_reset)
{
    return hf_stream_reset_impl(fctx, 1);
}

DEF_FUNC(hf_stream_reset_fail)
{
    return hf_stream_reset_impl(fctx, 0);
}

DEF_FUNC(hf_set_default_stream_mode)
{
    int ok = 0;
    uint64_t mode;
    SSL *ssl;

    F_POP(mode);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_set_default_stream_mode(ssl, (uint32_t)mode)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_set_event_handling_mode)
{
    int ok = 0;
    uint64_t mode;
    SSL *ssl;

    F_POP(mode);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_set_event_handling_mode(ssl, mode)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_set_incoming_stream_policy)
{
    int ok = 0;
    uint64_t policy, error_code;
    SSL *ssl;

    F_POP(error_code);
    F_POP(policy);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_set_incoming_stream_policy(ssl, (int)policy, error_code)))
        goto err;

    ok = 1;
err:
    return ok;
}

static int hf_shutdown_impl(FUNC_CTX *fctx, int retry)
{
    int ok = 0, ret;
    uint64_t flags;
    SSL *ssl;
    SSL_SHUTDOWN_EX_ARGS args = { 0 };
    QUIC_CHANNEL *ch;

    F_POP(args.quic_reason);
    F_POP(args.quic_error_code);
    F_POP(flags);
    REQUIRE_SSL(ssl);

    ch = ossl_quic_conn_get_channel(ssl);
    ossl_quic_engine_set_inhibit_tick(ossl_quic_channel_get0_engine(ch), 0);

    ret = SSL_shutdown_ex(ssl, flags, &args, sizeof(args));
    if (!TEST_int_ge(ret, 0))
        goto err;

    if (retry && ret == 0)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_shutdown_wait)
{
    return hf_shutdown_impl(fctx, 1);
}

/*
 * Like hf_shutdown_wait, but only calls SSL_shutdown_ex() once rather than
 * retrying until it reports the shutdown fully complete. Use only when the
 * script itself is testing an app-managed, poll-driven shutdown sequence
 * (e.g. a single non-blocking SSL_shutdown_ex() call followed by the script
 * manually polling and re-driving shutdown) — hf_shutdown_wait's retry loop
 * would otherwise drive the shutdown to completion here and there, silently
 * bypassing the very sequence under test.
 */
DEF_FUNC(hf_shutdown_once)
{
    return hf_shutdown_impl(fctx, 0);
}

DEF_FUNC(hf_conclude)
{
    int ok = 0;
    SSL *ssl;

    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_stream_conclude(ssl, 0)))
        goto err;

    ok = 1;
err:
    return ok;
}

static int is_want(SSL *s, int ret)
{
    int ec = SSL_get_error(s, ret);

    return ec == SSL_ERROR_WANT_READ || ec == SSL_ERROR_WANT_WRITE;
}

static int check_consistent_want(SSL *s, int ret)
{
    int ec = SSL_get_error(s, ret);
    int w = SSL_want(s);

    int ok = TEST_true(
        (ec == SSL_ERROR_NONE && w == SSL_NOTHING)
        || (ec == SSL_ERROR_ZERO_RETURN && w == SSL_NOTHING)
        || (ec == SSL_ERROR_SSL && w == SSL_NOTHING)
        || (ec == SSL_ERROR_SYSCALL && w == SSL_NOTHING)
        || (ec == SSL_ERROR_WANT_READ && w == SSL_READING)
        || (ec == SSL_ERROR_WANT_WRITE && w == SSL_WRITING)
        || (ec == SSL_ERROR_WANT_CLIENT_HELLO_CB && w == SSL_CLIENT_HELLO_CB)
        || (ec == SSL_ERROR_WANT_X509_LOOKUP && w == SSL_X509_LOOKUP)
        || (ec == SSL_ERROR_WANT_RETRY_VERIFY && w == SSL_RETRY_VERIFY));

    if (!ok)
        TEST_error("got error=%d, want=%d", ec, w);

    return ok;
}

DEF_FUNC(hf_write)
{
    int ok = 0, r;
    SSL *ssl;
    const void *buf;
    size_t buf_len, bytes_written = 0;

    F_POP2(buf, buf_len);
    REQUIRE_SSL(ssl);

    r = SSL_write_ex(ssl, buf, buf_len, &bytes_written);
    if (!check_consistent_want(ssl, r))
        goto err;

    if (r == 0 && is_want(ssl, r))
        F_SPIN_AGAIN();

    if (!TEST_true(r)
        || !TEST_size_t_eq(bytes_written, buf_len))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_write_rand)
{
    int ok = 0, r;
    SSL *ssl;
    void *buf = NULL;
    size_t buf_len, bytes_written = 0;

    F_POP(buf_len);
    REQUIRE_SSL(ssl);

    while (buf_len > 0) {
        size_t thislen = buf_len > 1024 ? 1024 : buf_len;

        if (buf == NULL)
            buf = OPENSSL_malloc(thislen);
        if (!TEST_ptr(buf))
            goto err;
        if (!TEST_int_eq(RAND_bytes(buf, (int)thislen), 1))
            goto err;
        r = SSL_write_ex(ssl, buf, thislen, &bytes_written);
        if (!TEST_true(r)
            || !check_consistent_want(ssl, r)
            || !TEST_size_t_eq(bytes_written, thislen))
            goto err;

        buf_len -= thislen;
    }

    ok = 1;
err:
    OPENSSL_free(buf);
    return ok;
}

DEF_FUNC(hf_write_ex2)
{
    int ok = 0, r;
    SSL *ssl;
    const void *buf;
    size_t buf_len, bytes_written = 0;
    uint64_t flags;

    F_POP(flags);
    F_POP2(buf, buf_len);
    REQUIRE_SSL(ssl);

    r = SSL_write_ex2(ssl, buf, buf_len, flags, &bytes_written);
    if (!TEST_true(r)
        || !check_consistent_want(ssl, r)
        || !TEST_size_t_eq(bytes_written, buf_len))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_write_fail)
{
    int ok = 0, ret;
    SSL *ssl;
    size_t bytes_written = 0;

    REQUIRE_SSL(ssl);

    ret = SSL_write_ex(ssl, "apple", 5, &bytes_written);
    if (!TEST_false(ret)
        || !TEST_true(check_consistent_want(ssl, ret))
        || !TEST_size_t_eq(bytes_written, 0))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_read_expect)
{
    int ok = 0, r;
    SSL *ssl;
    const void *buf;
    size_t buf_len, bytes_read = 0;

    F_POP2(buf, buf_len);
    REQUIRE_SSL(ssl);

    if (buf_len > 0 && RT()->tmp_buf == NULL
        && !TEST_ptr(RT()->tmp_buf = OPENSSL_malloc(buf_len)))
        goto err;

    r = SSL_read_ex(ssl, RT()->tmp_buf + RT()->tmp_buf_offset,
        buf_len - RT()->tmp_buf_offset,
        &bytes_read);
    if (!TEST_true(check_consistent_want(ssl, r)))
        goto err;

    if (!r)
        F_SPIN_AGAIN();

    if (bytes_read + RT()->tmp_buf_offset != buf_len) {
        RT()->tmp_buf_offset += bytes_read;
        F_SPIN_AGAIN();
    }

    if (buf_len > 0
        && !TEST_mem_eq(RT()->tmp_buf, buf_len, buf, buf_len))
        goto err;

    OPENSSL_free(RT()->tmp_buf);
    RT()->tmp_buf = NULL;
    RT()->tmp_buf_offset = 0;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_read_fail)
{
    int ok = 0, r;
    SSL *ssl;
    char buf[1] = { 0 };
    size_t bytes_read = 0;
    uint64_t do_wait;

    F_POP(do_wait);
    REQUIRE_SSL(ssl);

    r = SSL_read_ex(ssl, buf, sizeof(buf), &bytes_read);
    if (!TEST_false(r)
        || !TEST_true(check_consistent_want(ssl, r))
        || !TEST_size_t_eq(bytes_read, 0))
        goto err;

    if (do_wait && is_want(ssl, 0))
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

/*
 * If tolerate_failure is set, tolerates the connection attempt itself failing
 * (rather than the connection later closing after a successful handshake),
 * for scripts where fault injection is expected to prevent the handshake
 * from completing at all.
 */
DEF_FUNC(hf_connect_wait)
{
    int ok = 0, ret;
    SSL *ssl;
    uint64_t tolerate_failure;

    F_POP(tolerate_failure);
    REQUIRE_SSL(ssl);

    /* if not started */
    if (RT()->scratch0 == 0) {
        if (!TEST_true(SSL_set_blocking_mode(ssl, 0)))
            return 0;

        /* 0 is the success case for SSL_set_alpn_protos(). */
        if (!TEST_false(SSL_set_alpn_protos(ssl, alpn_ossltest,
                sizeof(alpn_ossltest))))
            goto err;
    }

    RT()->scratch0 = 1; /* connect started */
    ret = SSL_connect(ssl);
    radix_activate_slot(0);
    if (!TEST_true(check_consistent_want(ssl, ret)))
        goto err;

    if (ret != 1) {
        if (is_want(ssl, ret))
            F_SPIN_AGAIN();

        if (!tolerate_failure && !TEST_int_eq(ret, 1))
            goto err;
    }

    ok = 1;
err:
    RT()->scratch0 = 0;
    return ok;
}

DEF_FUNC(hf_expect_fin)
{
    int ok = 0, ret;
    SSL *ssl;
    char buf[1];
    size_t bytes_read = 0;

    REQUIRE_SSL(ssl);

    ret = SSL_read_ex(ssl, buf, sizeof(buf), &bytes_read);
    if (!TEST_true(check_consistent_want(ssl, ret))
        || !TEST_false(ret)
        || !TEST_size_t_eq(bytes_read, 0))
        goto err;

    if (is_want(ssl, 0))
        F_SPIN_AGAIN();

    if (!TEST_int_eq(SSL_get_error(ssl, 0),
            SSL_ERROR_ZERO_RETURN))
        goto err;

    if (!TEST_int_eq(SSL_want(ssl), SSL_NOTHING))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_expect_conn_close_info)
{
    int ok = 0;
    SSL *ssl;
    SSL_CONN_CLOSE_INFO cc_info = { 0 };
    uint64_t error_code, expect_app, expect_remote;

    F_POP(error_code);
    F_POP2(expect_app, expect_remote);
    REQUIRE_SSL(ssl);

    /* TODO BLOCKING */

    if (!SSL_get_conn_close_info(ssl, &cc_info, sizeof(cc_info)))
        F_SPIN_AGAIN();

    if (!TEST_int_eq((int)expect_app,
            (cc_info.flags & SSL_CONN_CLOSE_FLAG_TRANSPORT) == 0)
        || !TEST_int_eq((int)expect_remote,
            (cc_info.flags & SSL_CONN_CLOSE_FLAG_LOCAL) == 0)
        || !TEST_uint64_t_eq(error_code, cc_info.error_code)) {
        TEST_info("connection close reason: %s", cc_info.reason);
        goto err;
    }

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_wait_for_data)
{
    int ok = 0;
    SSL *ssl;
    char buf[1];
    size_t bytes_read = 0;

    REQUIRE_SSL(ssl);

    if (!SSL_peek_ex(ssl, buf, sizeof(buf), &bytes_read)
        || bytes_read == 0)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_expect_err)
{
    int ok = 0;
    uint64_t lib, reason;

    F_POP2(lib, reason);
    if (!TEST_size_t_eq((size_t)ERR_GET_LIB(ERR_peek_last_error()),
            (size_t)lib)
        || !TEST_size_t_eq((size_t)ERR_GET_REASON(ERR_peek_last_error()),
            (size_t)reason))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_expect_ssl_err)
{
    int ok = 0;
    uint64_t expected;
    SSL *ssl;

    F_POP(expected);
    REQUIRE_SSL(ssl);

    if (!TEST_size_t_eq((size_t)SSL_get_error(ssl, 0), (size_t)expected)
        || !TEST_int_eq(SSL_want(ssl), SSL_NOTHING))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_expect_stream_id)
{
    int ok = 0;
    SSL *ssl;
    uint64_t expected, actual;

    F_POP(expected);
    REQUIRE_SSL(ssl);

    actual = SSL_get_stream_id(ssl);
    if (!TEST_uint64_t_eq(actual, expected))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_select_ssl)
{
    int ok = 0;
    uint64_t slot;
    const char *name;
    RADIX_OBJ *obj;

    F_POP2(slot, name);
    if (!TEST_ptr(obj = RADIX_PROCESS_get_obj(RP(), name)))
        goto err;

    if (!TEST_uint64_t_lt(slot, NUM_SLOTS))
        goto err;

    RT()->slot[slot] = obj;
    RT()->ssl[slot] = obj->ssl;
    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_clear_slot)
{
    int ok = 0;
    uint64_t slot;

    F_POP(slot);
    if (!TEST_uint64_t_lt(slot, NUM_SLOTS))
        goto err;

    RT()->slot[slot] = NULL;
    RT()->ssl[slot] = NULL;
    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_skip_time)
{
    int ok = 0;
    uint64_t ms;

    F_POP(ms);

    radix_skip_time(ossl_ms2time(ms));
    ok = 1;
err:
    return ok;
}

/*
 * Link a client and a listener with an in-memory datagram BIO pair. Fake-time
 * tests need this: a datagram sitting in the OS UDP path while fake time skips
 * ahead could arrive only after a deadline it preceded in fake time.
 */
DEF_FUNC(hf_link_dgram_pair)
{
    int ok = 0;
    SSL *c_ssl, *l_ssl;
    BIO *c_bio = NULL, *l_bio = NULL;
    BIO_ADDR *addr = NULL;
    struct in_addr ina;

    REQUIRE_SSL_2(c_ssl, l_ssl);

    if (!TEST_true(BIO_new_bio_dgram_pair(&c_bio, 0, &l_bio, 0)))
        goto err;

    if (!TEST_true(BIO_dgram_set_caps(c_bio, BIO_DGRAM_CAP_HANDLES_DST_ADDR))
        || !TEST_true(BIO_dgram_set_caps(l_bio,
            BIO_DGRAM_CAP_HANDLES_DST_ADDR)))
        goto err;

    ina.s_addr = htonl(INADDR_LOOPBACK);
    if (!TEST_ptr(addr = BIO_ADDR_new())
        || !TEST_true(BIO_ADDR_rawmake(addr, AF_INET, &ina, sizeof(ina), 0)))
        goto err;

    /* There are no real ports; a stable dummy address is all that is needed. */
    if (!TEST_true(SSL_set1_initial_peer_addr(c_ssl, addr)))
        goto err;

    if (!TEST_true(BIO_dgram_set0_local_addr(c_bio, addr)))
        goto err;
    addr = NULL;

    if (!ssl_attach_bio(c_ssl, c_bio)) {
        c_bio = NULL;
        goto err;
    }
    c_bio = NULL;

    if (!ssl_attach_bio(l_ssl, l_bio)) {
        l_bio = NULL;
        goto err;
    }
    l_bio = NULL;

    ok = 1;
err:
    BIO_free(c_bio);
    BIO_free(l_bio);
    BIO_ADDR_free(addr);
    return ok;
}

DEF_FUNC(hf_set_peer_addr_from)
{
    int ok = 0;
    SSL *dst_ssl, *src_ssl;
    BIO *dst_bio, *src_bio;
    int src_fd = -1;
    union BIO_sock_info_u src_info;
    BIO_ADDR *src_addr = NULL;

    REQUIRE_SSL_N(0, dst_ssl);
    REQUIRE_SSL_N(1, src_ssl);
    dst_bio = SSL_get_rbio(dst_ssl);
    src_bio = SSL_get_rbio(src_ssl);
    if (!TEST_ptr(dst_bio) || !TEST_ptr(src_bio))
        goto err;

    if (!TEST_ptr(src_addr = BIO_ADDR_new()))
        goto err;

    if (!TEST_true(BIO_get_fd(src_bio, &src_fd))
        || !TEST_int_ge(src_fd, 0))
        goto err;

    src_info.addr = src_addr;
    if (!TEST_true(BIO_sock_info(src_fd, BIO_SOCK_INFO_ADDRESS, &src_info))
        || !TEST_int_ge(ntohs(BIO_ADDR_rawport(src_addr)), 0))
        goto err;

    /*
     * Could use SSL_set_initial_peer_addr here, but set it on the
     * BIO_s_datagram instead and make sure we pick it up automatically.
     */
    if (!TEST_true(BIO_dgram_set_peer(dst_bio, src_addr)))
        goto err;

    ok = 1;
err:
    BIO_ADDR_free(src_addr);
    return ok;
}

DEF_FUNC(hf_sleep)
{
    int ok = 0;
    uint64_t ms;

    F_POP(ms);

    OSSL_sleep(ms);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_set_tick_active)
{
    int ok = 0;
    uint64_t active;
    const char *name;
    RADIX_OBJ *obj;

    F_POP2(name, active);
    if (!TEST_ptr(obj = RADIX_PROCESS_get_obj(RP(), name)))
        goto err;

    obj->active = (active != 0);
    ok = 1;
err:
    return ok;
}

/* Inhibit ticking at the QUIC_ENGINE level */
DEF_FUNC(hf_set_engine_tick_inhibit)
{
    int ok = 0;
    uint64_t inhibit;
    SSL *ssl;
    QUIC_CHANNEL *ch;

    F_POP(inhibit);
    REQUIRE_SSL(ssl);

    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(ssl)))
        goto err;

    ossl_quic_engine_set_inhibit_tick(ossl_quic_channel_get0_engine(ch),
        inhibit != 0);
    ok = 1;
err:
    return ok;
}

/*
 * Skip fake time and wait for the assist thread to catch up. It waits on real
 * time internally, so wake it and spin until the event timeout is back in the
 * future, meaning everything due up to now (any keepalive) has been serviced.
 */
DEF_FUNC(hf_skip_time_wait)
{
    int ok = 0;
    uint64_t ms;
    SSL *ssl;
    struct timeval tv;
    int is_infinite;

    REQUIRE_SSL(ssl);
    F_POP(ms);

    if (RT()->scratch0 == 0) {
        /* Skip only once; spin re-entries pass through here. */
        radix_skip_time(ossl_ms2time(ms));
        RT()->scratch0 = 1;
    }

    ossl_quic_conn_force_assist_thread_wake(ssl);

    if (!TEST_true(SSL_get_event_timeout(ssl, &tv, &is_infinite)))
        goto err;

    /* {0,0} (subtract saturates) means an event is still pending. */
    if (!is_infinite && tv.tv_sec == 0 && tv.tv_usec == 0) {
        OSSL_sleep(1); /* Yield so the assist thread can run. */
        F_SPIN_AGAIN();
    }

    RT()->scratch0 = 0; /* done; not reset at err, as spins pass through it */
    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_expect_connected)
{
    int ok = 0;
    SSL *ssl;
    QUIC_CHANNEL *ch;

    REQUIRE_SSL(ssl);
    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(ssl)))
        goto err;

    if (!TEST_true(ossl_quic_channel_is_active(ch)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_override_key_update)
{
    int ok = 0;
    SSL *ssl;
    uint64_t threshold;
    QUIC_CHANNEL *ch;

    F_POP(threshold);
    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    ossl_quic_channel_set_txku_threshold_override(ch, threshold);
    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_check_key_update_ge)
{
    int ok = 0;
    SSL *ssl;
    uint64_t min_rxke, txke, rxke;
    int64_t diff;
    QUIC_CHANNEL *ch;

    F_POP(min_rxke);
    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    txke = ossl_quic_channel_get_tx_key_epoch(ch);
    rxke = ossl_quic_channel_get_rx_key_epoch(ch);
    diff = (int64_t)txke - (int64_t)rxke;

    /*
     * TXKE must always be equal to or ahead of RXKE.
     * It can be ahead of RXKE by at most 1.
     */
    if (!TEST_int64_t_ge(diff, 0) || !TEST_int64_t_le(diff, 1))
        goto err;

    /* Caller specifies a minimum number of RXKEs which must have happened. */
    if (!TEST_uint64_t_ge(rxke, min_rxke))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_check_key_update_lt)
{
    int ok = 0;
    SSL *ssl;
    uint64_t max_txke, txke;
    QUIC_CHANNEL *ch;

    F_POP(max_txke);
    REQUIRE_SSL(ssl);
    ch = ossl_quic_conn_get_channel(ssl);
    txke = ossl_quic_channel_get_tx_key_epoch(ch);

    /* Caller specifies a maximum number of TXKEs which must not be exceeded. */
    if (!TEST_uint64_t_lt(txke, max_txke))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_trigger_key_update)
{
    int ok = 0;
    SSL *ssl;
    uint64_t update_type;

    F_POP(update_type);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_key_update(ssl, (int)update_type)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_close_socket)
{
    int ok = 0;
    SSL *ssl;
    BIO *bio;
    int fd = -1;

    REQUIRE_SSL(ssl);

    bio = SSL_get_rbio(ssl);
    if (!TEST_ptr(bio) || !TEST_true(BIO_get_fd(bio, &fd)) || !TEST_int_ge(fd, 0))
        goto err;

    BIO_closesocket(fd);

    ok = 1;
err:
    return ok;
}

/* Process-global counters (RP()->counter[idx]), used for cross-thread sync. */
DEF_FUNC(hf_trigger_counter)
{
    int ok = 0;
    uint64_t idx;

    F_POP(idx);

    ossl_crypto_mutex_lock(RP()->gm);
    ++RP()->counter[idx];
    ossl_crypto_mutex_unlock(RP()->gm);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_wait_counter)
{
    int ok = 0;
    uint64_t idx, threshold, current;

    F_POP2(idx, threshold);

    ossl_crypto_mutex_lock(RP()->gm);
    current = RP()->counter[idx];
    ossl_crypto_mutex_unlock(RP()->gm);

    if (current < threshold)
        F_SPIN_AGAIN();

    ok = 1;
err:
    return ok;
}

/*
 * Fault injection: intercepts a QUIC channel's outgoing packet in plaintext,
 * before it is encrypted, so a script can tamper with its frames.
 */
typedef struct radix_fault_st RADIX_FAULT;

typedef int (*radix_fault_plain_cb)(RADIX_FAULT *fault, QUIC_PKT_HDR *hdr,
    unsigned char *buf, size_t len);

static ossl_inline void *radix_fault_plain_cb_to_ptr(radix_fault_plain_cb cb)
{
    union {
        radix_fault_plain_cb cb;
        void *ptr;
    } u;

    u.cb = cb;
    return u.ptr;
}

static ossl_inline radix_fault_plain_cb radix_fault_ptr_to_plain_cb(void *ptr)
{
    union {
        radix_fault_plain_cb cb;
        void *ptr;
    } u;

    u.ptr = ptr;
    return u.cb;
}

/*
 * Handshake (crypto stream) message mutator, used to tamper with a QUIC
 * connection's outgoing TLS handshake messages before they are queued for
 * transmission.
 */
typedef int (*radix_fault_handshake_cb)(RADIX_FAULT *fault,
    unsigned char *buf, size_t len);

static ossl_inline void *
radix_fault_handshake_cb_to_ptr(radix_fault_handshake_cb cb)
{
    union {
        radix_fault_handshake_cb cb;
        void *ptr;
    } u;

    u.cb = cb;
    return u.ptr;
}

static ossl_inline radix_fault_handshake_cb
radix_fault_ptr_to_handshake_cb(void *ptr)
{
    union {
        radix_fault_handshake_cb cb;
        void *ptr;
    } u;

    u.ptr = ptr;
    return u.cb;
}

struct radix_fault_st {
    QUIC_PKT_HDR hdr;
    OSSL_QTX_IOVEC io;
    size_t buf_alloc;
    radix_fault_plain_cb cb;
    QUIC_CHANNEL *ch;
    uint64_t word0, word1;
    /* Handshake message mutator state. */
    unsigned char *handbuf;
    size_t handbuflen, handbufalloc;
    radix_fault_handshake_cb hcb;
};

/* Fault injection against one channel at a time. */
static RADIX_FAULT radix_fault;

static int radix_fault_mutate(const QUIC_PKT_HDR *hdrin,
    const OSSL_QTX_IOVEC *iovecin, size_t numin,
    QUIC_PKT_HDR **hdrout,
    const OSSL_QTX_IOVEC **iovecout,
    size_t *numout,
    void *arg)
{
    RADIX_FAULT *fault = arg;
    size_t i, bufsz = 0;
    unsigned char *cur;
    int grow_allowance;

    for (i = 0; i < numin; i++)
        bufsz += iovecin[i].buf_len;

    fault->io.buf_len = bufsz;

    /*
     * 1200 is the length of the QUIC payload used by the record layer, bufsz is
     * what we got from the txp, 16 is the AEAD tag length and 14 is the
     * long header allowance (assume zero token length).
     */
    grow_allowance = 1200 - (int)bufsz - 16 - 14;
    grow_allowance -= hdrin->dst_conn_id.id_len;
    grow_allowance -= hdrin->src_conn_id.id_len;
    if (!TEST_int_ge(grow_allowance, 0))
        return 0;
    bufsz += grow_allowance;

    OPENSSL_free((unsigned char *)fault->io.buf);
    fault->io.buf = cur = OPENSSL_malloc(bufsz);
    if (cur == NULL) {
        fault->io.buf_len = 0;
        fault->buf_alloc = 0;
        return 0;
    }
    fault->buf_alloc = bufsz;

    for (i = 0; i < numin; i++) {
        memcpy(cur, iovecin[i].buf, iovecin[i].buf_len);
        cur += iovecin[i].buf_len;
    }

    fault->hdr = *hdrin;

    if (fault->cb != NULL
        && !fault->cb(fault, &fault->hdr, (unsigned char *)fault->io.buf,
            fault->io.buf_len))
        return 0;

    *hdrout = &fault->hdr;
    *iovecout = &fault->io;
    *numout = 1;

    return 1;
}

static void radix_fault_finish(void *arg)
{
    RADIX_FAULT *fault = arg;

    OPENSSL_free((unsigned char *)fault->io.buf);
    fault->io.buf = NULL;
    fault->io.buf_len = 0;
    fault->buf_alloc = 0;
}

/* To be called from a radix_fault_plain_cb callback. */
static int radix_fault_resize_plain_packet(RADIX_FAULT *fault, size_t newlen)
{
    unsigned char *buf;
    size_t oldlen = fault->io.buf_len;

    if (fault->buf_alloc == 0 || newlen > fault->buf_alloc)
        return 0;

    buf = (unsigned char *)fault->io.buf;

    if (newlen > oldlen)
        memset(buf + oldlen, 0, newlen - oldlen);

    fault->io.buf_len = newlen;
    fault->hdr.len = newlen;

    return 1;
}

/*
 * Prepend frame data into a packet. To be called from a
 * radix_fault_plain_cb callback.
 */
static int radix_fault_prepend_frame(RADIX_FAULT *fault,
    const unsigned char *frame, size_t frame_len)
{
    unsigned char *buf;
    size_t old_len;

    if (fault->buf_alloc == 0)
        return 0;

    /* Cast below is safe because we allocated the buffer. */
    buf = (unsigned char *)fault->io.buf;
    old_len = fault->io.buf_len;

    if (!radix_fault_resize_plain_packet(fault, old_len + frame_len))
        return 0;

    memmove(buf + frame_len, buf, old_len);
    memcpy(buf, frame, frame_len);

    return 1;
}

#define RADIX_FAULT_GROWTH_ALLOWANCE 1024

static int radix_fault_handshake_mutate(const unsigned char *msgin,
    size_t msginlen,
    unsigned char **msgout, size_t *msgoutlen,
    void *arg)
{
    RADIX_FAULT *fault = arg;
    unsigned char *buf;

    buf = OPENSSL_malloc(msginlen + RADIX_FAULT_GROWTH_ALLOWANCE);
    if (buf == NULL)
        return 0;

    OPENSSL_free(fault->handbuf);
    fault->handbuf = buf;
    fault->handbuflen = msginlen;
    fault->handbufalloc = msginlen + RADIX_FAULT_GROWTH_ALLOWANCE;
    memcpy(buf, msgin, msginlen);

    if (fault->hcb != NULL && !fault->hcb(fault, buf, fault->handbuflen))
        return 0;

    *msgout = buf;
    *msgoutlen = fault->handbuflen;

    return 1;
}

static void radix_fault_handshake_finish(void *arg)
{
    RADIX_FAULT *fault = arg;

    OPENSSL_free(fault->handbuf);
    fault->handbuf = NULL;
}

static int radix_fault_resize_handshake(RADIX_FAULT *fault, size_t newlen)
{
    unsigned char *buf;
    size_t oldlen = fault->handbuflen;

    if (fault->handbufalloc == 0 || newlen > fault->handbufalloc)
        return 0;

    buf = fault->handbuf;

    if (newlen > oldlen)
        memset(buf + oldlen, 0, newlen - oldlen);

    fault->handbuflen = newlen;

    return 1;
}

static int radix_fault_resize_message(RADIX_FAULT *fault, size_t newlen)
{
    if (!radix_fault_resize_handshake(fault, newlen + SSL3_HM_HEADER_LENGTH))
        return 0;

    fault->handbuf[1] = (unsigned char)((newlen >> 16) & 0xff);
    fault->handbuf[2] = (unsigned char)((newlen >> 8) & 0xff);
    fault->handbuf[3] = (unsigned char)((newlen) & 0xff);

    return 1;
}

DEF_FUNC(hf_set_inject_plain)
{
    int ok = 0;
    SSL *ssl;
    void *cbptr;
    QUIC_CHANNEL *ch;

    F_POP(cbptr);
    REQUIRE_SSL(ssl);

    if (!TEST_ptr(ch = ossl_quic_conn_get_channel(ssl)))
        goto err;

    OPENSSL_free((unsigned char *)radix_fault.io.buf);
    memset(&radix_fault, 0, sizeof(radix_fault));
    radix_fault.cb = radix_fault_ptr_to_plain_cb(cbptr);
    radix_fault.ch = ch;

    if (!TEST_true(ossl_quic_channel_set_mutator(ch, radix_fault_mutate,
            radix_fault_finish, &radix_fault)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_set_inject_word)
{
    int ok = 0;

    F_POP2(radix_fault.word0, radix_fault.word1);

    ok = 1;
err:
    return ok;
}

/*
 * Arms the handshake mutator callback without attaching it to any
 * connection yet. Used by scripts that need to intercept a server's very
 * first handshake flight: the corresponding connection does not exist until
 * a client's Initial packet is accepted, by which point that first flight
 * has typically already been generated, so the mutator must instead be
 * installed from a SSL_CTX client_hello callback (see script_54 for an
 * example) armed with this callback beforehand.
 */
DEF_FUNC(hf_set_inject_handshake_cb)
{
    int ok = 0;
    void *cbptr;

    F_POP(cbptr);

    OPENSSL_free(radix_fault.handbuf);
    radix_fault.handbuf = NULL;
    radix_fault.handbuflen = 0;
    radix_fault.word0 = 0;
    radix_fault.word1 = 0;
    radix_fault.hcb = radix_fault_ptr_to_handshake_cb(cbptr);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_set_inject_handshake)
{
    int ok = 0;
    SSL *ssl;
    void *cbptr;

    F_POP(cbptr);
    REQUIRE_SSL(ssl);

    OPENSSL_free(radix_fault.handbuf);
    radix_fault.handbuf = NULL;
    radix_fault.handbuflen = 0;
    radix_fault.handbufalloc = 0;
    radix_fault.word0 = 0;
    radix_fault.word1 = 0;
    radix_fault.hcb = radix_fault_ptr_to_handshake_cb(cbptr);

    if (!TEST_true(ossl_statem_set_mutator(ssl, radix_fault_handshake_mutate,
            radix_fault_handshake_finish, &radix_fault)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_new_ticket)
{
    int ok = 0;
    SSL *ssl;

    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_new_session_ticket(ssl)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_push_stream_id_plus_one)
{
    int ok = 0;
    SSL *ssl;
    uint64_t stream_id_plus_one;

    REQUIRE_SSL(ssl);
    stream_id_plus_one = SSL_get_stream_id(ssl) + 1;
    F_PUSH(stream_id_plus_one);
    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_inhibit_tick)
{
    int ok = 0;
    uint64_t inhibit;
    SSL *ssl;
    QUIC_CHANNEL *ch;

    F_POP(inhibit);
    REQUIRE_SSL(ssl);

    ch = ossl_quic_conn_get_channel(ssl);
    ossl_quic_engine_set_inhibit_tick(ossl_quic_channel_get0_engine(ch),
        (int)inhibit);

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_set_write_buf_size)
{
    int ok = 0;
    size_t size;
    SSL *ssl;

    F_POP(size);
    REQUIRE_SSL(ssl);

    if (!TEST_true(ossl_quic_set_write_buffer_size(ssl, size)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_set_max_early_data)
{
    int ok = 0;
    uint64_t value;
    SSL *ssl;
    QUIC_CHANNEL *ch;

    F_POP(value);
    REQUIRE_SSL(ssl);

    ch = ossl_quic_conn_get_channel(ssl);
    if (!TEST_true(SSL_set_max_early_data(ossl_quic_channel_get0_tls(ch),
            (uint32_t)value)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_stream_limit_probe)
{
    int ok = 0;
    SSL *conn, *stream;
    uint64_t flags, count, min_fail, fail_count = 0, i;
    size_t written;

    F_POP2(count, min_fail);
    F_POP(flags);
    REQUIRE_SSL(conn);

    for (i = 0; i < count; ++i) {
        stream = SSL_new_stream(conn, flags);
        if (stream == NULL) {
            if (!TEST_size_t_eq((size_t)ERR_GET_REASON(ERR_peek_last_error()),
                    (size_t)SSL_R_STREAM_COUNT_LIMITED))
                goto err;

            ++fail_count;
            continue;
        }

        if (!TEST_true(SSL_write_ex(stream, "apple", 5, &written))) {
            SSL_free(stream);
            goto err;
        }

        SSL_free(stream);
    }

    if (!TEST_uint64_t_ge(fail_count, min_fail))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_check_idle_timeout)
{
    int ok = 0;
    SSL *ssl;
    uint64_t value_class, expected, v = 0;

    F_POP(expected);
    F_POP(value_class);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_get_value_uint(ssl, (uint32_t)value_class,
            SSL_VALUE_QUIC_IDLE_TIMEOUT, &v))
        || !TEST_uint64_t_eq(v, expected))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_modify_value_uint)
{
    int ok = 0;
    SSL *ssl;
    uint64_t ssl_value, requested, v = 0;

    F_POP(requested);
    F_POP(ssl_value);
    REQUIRE_SSL(ssl);

    /* Test bad value is rejected. */
    if (!TEST_false(SSL_set_feature_request_uint(ssl, (uint32_t)ssl_value,
            OSSL_QUIC_VLINT_MAX + 1)))
        goto err;

    /* Set value. */
    if (!TEST_true(SSL_set_feature_request_uint(ssl, (uint32_t)ssl_value,
            requested))
        || !TEST_true(SSL_get_feature_request_uint(ssl, (uint32_t)ssl_value, &v))
        || !TEST_uint64_t_eq(v, requested))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_reject_value_uint)
{
    int ok = 0;
    SSL *ssl;
    uint64_t ssl_value, bad;

    F_POP(bad);
    F_POP(ssl_value);
    REQUIRE_SSL(ssl);

    if (!TEST_false(SSL_set_feature_request_uint(ssl, (uint32_t)ssl_value,
            bad)))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_check_value_uint)
{
    int ok = 0;
    SSL *ssl;
    uint64_t ssl_value, value_class, expected, v = 0;

    F_POP(expected);
    F_POP(value_class);
    F_POP(ssl_value);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_get_value_uint(ssl, (uint32_t)value_class,
            (uint32_t)ssl_value, &v))
        || !TEST_uint64_t_eq(v, expected))
        goto err;

    ok = 1;
err:
    return ok;
}

DEF_FUNC(hf_cannot_change_value_uint)
{
    int ok = 0;
    SSL *ssl;
    uint64_t ssl_value, current, requested, v = 0;

    F_POP(requested);
    F_POP(current);
    F_POP(ssl_value);
    REQUIRE_SSL(ssl);

    if (!TEST_true(SSL_get_feature_request_uint(ssl, (uint32_t)ssl_value, &v))
        || !TEST_uint64_t_eq(v, current)
        || !TEST_false(SSL_set_feature_request_uint(ssl, (uint32_t)ssl_value,
            requested)))
        goto err;

    ok = 1;
err:
    return ok;
}

#define OP_UNBIND(name) \
    (OP_PUSH_PZ(#name), \
        OP_FUNC(hf_unbind))

#define OP_BIND(name)   \
    (OP_PUSH_PZ(#name), \
        OP_FUNC(hf_bind))

#define OP_SELECT_SSL(slot, name) \
    (OP_PUSH_U64(slot),           \
        OP_PUSH_PZ(#name),        \
        OP_FUNC(hf_select_ssl))

#define OP_CLEAR_SLOT(slot) \
    (OP_PUSH_U64(slot),     \
        OP_FUNC(hf_clear_slot))

#define OP_CONNECT_WAIT(name) \
    (OP_SELECT_SSL(0, name),  \
        OP_PUSH_U64(0),       \
        OP_FUNC(hf_connect_wait))

#define OP_CONNECT_WAIT_OR_FAIL(name) \
    (OP_SELECT_SSL(0, name),          \
        OP_PUSH_U64(1),               \
        OP_FUNC(hf_connect_wait))

#define OP_LISTEN(name)      \
    (OP_SELECT_SSL(0, name), \
        OP_FUNC(hf_listen))

#define OP_NEW_SSL_C(name) \
    (OP_PUSH_PZ(#name),    \
        OP_PUSH_U64(0),    \
        OP_FUNC(hf_new_ssl))

#define OP_NEW_SSL_C_TA(name) \
    (OP_PUSH_PZ(#name),       \
        OP_PUSH_U64(4),       \
        OP_FUNC(hf_new_ssl))

#define OP_NEW_SSL_L(name) \
    (OP_PUSH_PZ(#name),    \
        OP_PUSH_U64(1),    \
        OP_FUNC(hf_new_ssl))

#define OP_NEW_SSL_D(name) \
    (OP_PUSH_PZ(#name),    \
        OP_PUSH_U64(3),    \
        OP_FUNC(hf_new_ssl))

#define OP_NEW_SSL_L_LISTEN(name) \
    (OP_NEW_SSL_L(name),          \
        OP_LISTEN(name))

#define OP_NEW_SSL_L_FROM(domain_name, listener_name, flags) \
    (OP_SELECT_SSL(0, domain_name),                          \
        OP_PUSH_PZ(#listener_name),                          \
        OP_PUSH_U64(flags),                                  \
        OP_FUNC(hf_new_ssl_listener_from))

#define OP_NEW_SSL_L_FROM_LISTEN(domain_name, listener_name, flags) \
    (OP_NEW_SSL_L_FROM(domain_name, listener_name, flags),          \
        OP_LISTEN(listener_name))

#define OP_SET_PEER_ADDR_FROM(dst_name, src_name) \
    (OP_SELECT_SSL(0, dst_name),                  \
        OP_SELECT_SSL(1, src_name),               \
        OP_FUNC(hf_set_peer_addr_from))

#define OP_SIMPLE_PAIR_CONN()        \
    (OP_NEW_SSL_L_LISTEN(L),         \
        OP_NEW_SSL_C(C),             \
        OP_SET_PEER_ADDR_FROM(C, L), \
        OP_CONNECT_WAIT(C))

#define OP_SIMPLE_PAIR_CONN_D()             \
    (OP_NEW_SSL_D(Ds),                      \
        OP_NEW_SSL_L_FROM_LISTEN(Ds, L, 0), \
        OP_NEW_SSL_C(C),                    \
        OP_SET_PEER_ADDR_FROM(C, L),        \
        OP_CONNECT_WAIT(C))

#define OP_SIMPLE_PAIR_CONN_ND() \
    (OP_SIMPLE_PAIR_CONN(),      \
        OP_SET_DEFAULT_STREAM_MODE(C, SSL_DEFAULT_STREAM_MODE_NONE))

/* Thread-assisted client and listener linked by an in-memory dgram pair. */
#define OP_SIMPLE_PAIR_CONN_TA()  \
    (OP_NEW_SSL_L_MEM(L),         \
        OP_NEW_SSL_C_TA_MEM(C),   \
        OP_LINK_DGRAM_PAIR(C, L), \
        OP_LISTEN(L),             \
        OP_CONNECT_WAIT(C))

#define OP_NEW_STREAM(conn_name, stream_name, flags) \
    (OP_SELECT_SSL(0, conn_name),                    \
        OP_PUSH_PZ(#stream_name),                    \
        OP_PUSH_U64(flags),                          \
        OP_PUSH_U64(0),                              \
        OP_FUNC(hf_new_stream))

#define OP_ACCEPT_STREAM_WAIT(conn_name, stream_name, flags) \
    (OP_SELECT_SSL(0, conn_name),                            \
        OP_PUSH_PZ(#stream_name),                            \
        OP_PUSH_U64(flags),                                  \
        OP_PUSH_U64(1),                                      \
        OP_FUNC(hf_new_stream))

#define OP_ACCEPT_STREAM_NONE(conn_name, flags) \
    (OP_SELECT_SSL(0, conn_name),               \
        OP_PUSH_PZ(#conn_name),                 \
        OP_PUSH_U64(flags),                     \
        OP_FUNC(hf_accept_stream_none))

#define OP_ACCEPT_CONN_WAIT(listener_name, conn_name, flags) \
    (OP_SELECT_SSL(0, listener_name),                        \
        OP_PUSH_PZ(#conn_name),                              \
        OP_PUSH_U64(flags),                                  \
        OP_FUNC(hf_accept_conn))

#define OP_ACCEPT_CONN_WAIT_ND(listener_name, conn_name, flags) \
    (OP_ACCEPT_CONN_WAIT(listener_name, conn_name, flags),      \
        OP_SET_DEFAULT_STREAM_MODE(conn_name, SSL_DEFAULT_STREAM_MODE_NONE))

#define OP_ACCEPT_CONN_NONE(listener_name) \
    (OP_SELECT_SSL(0, listener_name),      \
        OP_FUNC(hf_accept_conn_none))

#define OP_ACCEPT_CONN_WAIT1(listener_name, conn_name, flags) \
    (OP_ACCEPT_CONN_WAIT(listener_name, conn_name, flags),    \
        OP_ACCEPT_CONN_NONE(listener_name))

#define OP_ACCEPT_CONN_WAIT1_ND(listener_name, conn_name, flags) \
    (OP_ACCEPT_CONN_WAIT_ND(listener_name, conn_name, flags),    \
        OP_ACCEPT_CONN_NONE(listener_name))

#define OP_WRITE(name, buf, buf_len) \
    (OP_SELECT_SSL(0, name),         \
        OP_PUSH_BUFP(buf, buf_len),  \
        OP_FUNC(hf_write))

#define OP_WRITE_RAND(name, buf_len) \
    (OP_SELECT_SSL(0, name),         \
        OP_PUSH_SIZE(buf_len),       \
        OP_FUNC(hf_write_rand))

#define OP_WRITE_B(name, buf) \
    OP_WRITE(name, (buf), sizeof(buf))

#define OP_WRITE_EX2(name, buf, buf_len, flags) \
    (OP_SELECT_SSL(0, name),                    \
        OP_PUSH_BUFP(buf, buf_len),             \
        OP_PUSH_U64(flags),                     \
        OP_FUNC(hf_write_ex2))

#define OP_WRITE_FAIL(name)  \
    (OP_SELECT_SSL(0, name), \
        OP_FUNC(hf_write_fail))

#define OP_CONCLUDE(name)    \
    (OP_SELECT_SSL(0, name), \
        OP_FUNC(hf_conclude))

#define OP_READ_EXPECT(name, buf, buf_len) \
    (OP_SELECT_SSL(0, name),               \
        OP_PUSH_BUFP(buf, buf_len),        \
        OP_FUNC(hf_read_expect))

#define OP_READ_EXPECT_B(name, buf) \
    OP_READ_EXPECT(name, (buf), sizeof(buf))

#define OP_READ_FAIL(name)   \
    (OP_SELECT_SSL(0, name), \
        OP_PUSH_U64(0),      \
        OP_FUNC(hf_read_fail))

#define OP_READ_FAIL_WAIT(name) \
    (OP_SELECT_SSL(0, name),    \
        OP_PUSH_U64(1),         \
        OP_FUNC(hf_read_fail))

#define OP_POP_ERR() \
    OP_FUNC(hf_pop_err)

#define OP_SET_DEFAULT_STREAM_MODE(name, mode) \
    (OP_SELECT_SSL(0, name),                   \
        OP_PUSH_U64(mode),                     \
        OP_FUNC(hf_set_default_stream_mode))

#define OP_SET_EVENT_HANDLING_MODE(name, mode) \
    (OP_SELECT_SSL(0, name),                   \
        OP_PUSH_U64(mode),                     \
        OP_FUNC(hf_set_event_handling_mode))

#define OP_SET_INCOMING_STREAM_POLICY(name, policy, error_code) \
    (OP_SELECT_SSL(0, name),                                    \
        OP_PUSH_U64(policy),                                    \
        OP_PUSH_U64(error_code),                                \
        OP_FUNC(hf_set_incoming_stream_policy))

#define OP_STREAM_RESET(name, error_code) \
    (OP_SELECT_SSL(0, name),              \
        OP_PUSH_PZ(#name),                \
        OP_PUSH_U64(error_code),          \
        OP_FUNC(hf_stream_reset))

#define OP_STREAM_RESET_FAIL(name, error_code) \
    (OP_SELECT_SSL(0, name),                   \
        OP_PUSH_PZ(#name),                     \
        OP_PUSH_U64(error_code),               \
        OP_FUNC(hf_stream_reset_fail))

#define OP_SHUTDOWN_WAIT(name, flags, error_code, reason) \
    (OP_SELECT_SSL(0, name),                              \
        OP_PUSH_U64(flags),                               \
        OP_PUSH_U64(error_code),                          \
        OP_PUSH_PZ(reason),                               \
        OP_FUNC(hf_shutdown_wait))

#define OP_SHUTDOWN_ONCE(name, flags, error_code, reason) \
    (OP_SELECT_SSL(0, name),                              \
        OP_PUSH_U64(flags),                               \
        OP_PUSH_U64(error_code),                          \
        OP_PUSH_PZ(reason),                               \
        OP_FUNC(hf_shutdown_once))

#define OP_EXPECT_FIN(name)  \
    (OP_SELECT_SSL(0, name), \
        OP_FUNC(hf_expect_fin))

#define OP_EXPECT_CONN_CLOSE_INFO(name, error_code, expect_app, expect_remote) \
    (OP_SELECT_SSL(0, name),                                                   \
        OP_PUSH_U64(expect_app),                                               \
        OP_PUSH_U64(expect_remote),                                            \
        OP_PUSH_U64(error_code),                                               \
        OP_FUNC(hf_expect_conn_close_info))

#define OP_WAIT_FOR_DATA(name) \
    (OP_SELECT_SSL(0, name),   \
        OP_FUNC(hf_wait_for_data))

#define OP_EXPECT_ERR(lib, reason) \
    (OP_PUSH_U64(lib),             \
        OP_PUSH_U64(reason),       \
        OP_FUNC(hf_expect_err))

#define OP_EXPECT_SSL_ERR(name, expected) \
    (OP_SELECT_SSL(0, name),              \
        OP_PUSH_U64(expected),            \
        OP_FUNC(hf_expect_ssl_err))

#define OP_EXPECT_STREAM_ID(expected) \
    (OP_PUSH_U64(expected),           \
        OP_FUNC(hf_expect_stream_id))

#define OP_SKIP_TIME(ms) \
    (OP_PUSH_U64(ms),    \
        OP_FUNC(hf_skip_time))

#define OP_SLEEP(ms)  \
    (OP_PUSH_U64(ms), \
        OP_FUNC(hf_sleep))

/* Client, no socket (link a BIO pair instead). */
#define OP_NEW_SSL_C_MEM(name) \
    (OP_PUSH_PZ(#name),        \
        OP_PUSH_U64(8),        \
        OP_FUNC(hf_new_ssl))

/* Thread-assisted client, no socket (link a BIO pair instead). */
#define OP_NEW_SSL_C_TA_MEM(name) \
    (OP_PUSH_PZ(#name),           \
        OP_PUSH_U64(4 | 8),       \
        OP_FUNC(hf_new_ssl))

/* Listener, no socket (link a BIO pair instead). */
#define OP_NEW_SSL_L_MEM(name) \
    (OP_PUSH_PZ(#name),        \
        OP_PUSH_U64(1 | 8),    \
        OP_FUNC(hf_new_ssl))

#define OP_LINK_DGRAM_PAIR(client_name, listener_name) \
    (OP_SELECT_SSL(0, client_name),                    \
        OP_SELECT_SSL(1, listener_name),               \
        OP_FUNC(hf_link_dgram_pair))

#define OP_TICK_DISABLE(name) \
    (OP_PUSH_PZ(#name),       \
        OP_PUSH_U64(0),       \
        OP_FUNC(hf_set_tick_active))

#define OP_TICK_ENABLE(name) \
    (OP_PUSH_PZ(#name),      \
        OP_PUSH_U64(1),      \
        OP_FUNC(hf_set_tick_active))

/*
 * Inhibits/uninhibits ticking of the QUIC_ENGINE that "name" belongs  (see
 * see hf_set_engine_tick_inhibit).
 */
#define OP_ENGINE_TICK_DISABLE(name) \
    (OP_SELECT_SSL(0, name),         \
        OP_PUSH_U64(1),              \
        OP_FUNC(hf_set_engine_tick_inhibit))

#define OP_ENGINE_TICK_ENABLE(name) \
    (OP_SELECT_SSL(0, name),        \
        OP_PUSH_U64(0),             \
        OP_FUNC(hf_set_engine_tick_inhibit))

#define OP_SKIP_TIME_WAIT(name, ms) \
    (OP_SELECT_SSL(0, name),        \
        OP_PUSH_U64(ms),            \
        OP_FUNC(hf_skip_time_wait))

#define OP_EXPECT_CONNECTED(name) \
    (OP_SELECT_SSL(0, name),      \
        OP_FUNC(hf_expect_connected))

#define OP_OVERRIDE_KEY_UPDATE(name, threshold) \
    (OP_SELECT_SSL(0, name),                    \
        OP_PUSH_U64(threshold),                 \
        OP_FUNC(hf_override_key_update))

#define OP_CHECK_KEY_UPDATE_GE(name, min_rxke) \
    (OP_SELECT_SSL(0, name),                   \
        OP_PUSH_U64(min_rxke),                 \
        OP_FUNC(hf_check_key_update_ge))

#define OP_CHECK_KEY_UPDATE_LT(name, max_txke) \
    (OP_SELECT_SSL(0, name),                   \
        OP_PUSH_U64(max_txke),                 \
        OP_FUNC(hf_check_key_update_lt))

#define OP_TRIGGER_KEY_UPDATE(name, update_type) \
    (OP_SELECT_SSL(0, name),                     \
        OP_PUSH_U64(update_type),                \
        OP_FUNC(hf_trigger_key_update))

#define OP_CLOSE_SOCKET(name) \
    (OP_SELECT_SSL(0, name),  \
        OP_FUNC(hf_close_socket))

#define OP_TRIGGER_COUNTER(idx) \
    (OP_PUSH_U64(idx),          \
        OP_FUNC(hf_trigger_counter))

#define OP_WAIT_COUNTER(idx, threshold) \
    (OP_PUSH_U64(idx),                  \
        OP_PUSH_U64(threshold),         \
        OP_FUNC(hf_wait_counter))

#define OP_SET_INJECT_PLAIN(name, cb)               \
    (OP_SELECT_SSL(0, name),                        \
        OP_PUSH_P(radix_fault_plain_cb_to_ptr(cb)), \
        OP_FUNC(hf_set_inject_plain))

#define OP_SET_INJECT_WORD(word0, word1) \
    (OP_PUSH_U64(word0),                 \
        OP_PUSH_U64(word1),              \
        OP_FUNC(hf_set_inject_word))

#define OP_SET_INJECT_HANDSHAKE_CB(cb)               \
    (OP_PUSH_P(radix_fault_handshake_cb_to_ptr(cb)), \
        OP_FUNC(hf_set_inject_handshake_cb))

#define OP_SET_INJECT_HANDSHAKE(name, cb)               \
    (OP_SELECT_SSL(0, name),                            \
        OP_PUSH_P(radix_fault_handshake_cb_to_ptr(cb)), \
        OP_FUNC(hf_set_inject_handshake))

#define OP_NEW_TICKET(name)  \
    (OP_SELECT_SSL(0, name), \
        OP_FUNC(hf_new_ticket))

#define OP_PUSH_STREAM_ID_PLUS_ONE(name) \
    (OP_SELECT_SSL(0, name),             \
        OP_FUNC(hf_push_stream_id_plus_one))

#define OP_INHIBIT_TICK(name, inhibit) \
    (OP_SELECT_SSL(0, name),           \
        OP_PUSH_U64(inhibit),          \
        OP_FUNC(hf_inhibit_tick))

#define OP_SET_WRITE_BUF_SIZE(name, size) \
    (OP_SELECT_SSL(0, name),              \
        OP_PUSH_SIZE(size),               \
        OP_FUNC(hf_set_write_buf_size))

#define OP_SET_MAX_EARLY_DATA(name, value) \
    (OP_SELECT_SSL(0, name),               \
        OP_PUSH_U64(value),                \
        OP_FUNC(hf_set_max_early_data))

#define OP_STREAM_LIMIT_PROBE(conn_name, flags, count, min_fail) \
    (OP_SELECT_SSL(0, conn_name),                                \
        OP_PUSH_U64(flags),                                      \
        OP_PUSH_U64(count),                                      \
        OP_PUSH_U64(min_fail),                                   \
        OP_FUNC(hf_stream_limit_probe))

#define OP_CHECK_IDLE_TIMEOUT(name, value_class, expected_ms) \
    (OP_SELECT_SSL(0, name),                                  \
        OP_PUSH_U64(value_class),                             \
        OP_PUSH_U64(expected_ms),                             \
        OP_FUNC(hf_check_idle_timeout))

#define OP_MODIFY_VALUE_UINT(name, ssl_value, requested) \
    (OP_SELECT_SSL(0, name),                             \
        OP_PUSH_U64(ssl_value),                          \
        OP_PUSH_U64(requested),                          \
        OP_FUNC(hf_modify_value_uint))

#define OP_REJECT_VALUE_UINT(name, ssl_value, bad) \
    (OP_SELECT_SSL(0, name),                       \
        OP_PUSH_U64(ssl_value),                    \
        OP_PUSH_U64(bad),                          \
        OP_FUNC(hf_reject_value_uint))

#define OP_CHECK_VALUE_UINT(name, ssl_value, value_class, expected) \
    (OP_SELECT_SSL(0, name),                                        \
        OP_PUSH_U64(ssl_value),                                     \
        OP_PUSH_U64(value_class),                                   \
        OP_PUSH_U64(expected),                                      \
        OP_FUNC(hf_check_value_uint))

#define OP_CANNOT_CHANGE_VALUE_UINT(name, ssl_value, current, requested) \
    (OP_SELECT_SSL(0, name),                                             \
        OP_PUSH_U64(ssl_value),                                          \
        OP_PUSH_U64(current),                                            \
        OP_PUSH_U64(requested),                                          \
        OP_FUNC(hf_cannot_change_value_uint))
