/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/ssl.h>
#include <openssl/ssl3.h>
#include <openssl/tls1.h>
#include "ssl/ssl_local.h"
#include "ssl/statem/statem_local.h"
#include "internal/packet.h"
#include "internal/ssl_unwrap.h"
#include "helpers/ssltestlib.h"
#include "testutil.h"

/*
 * Do not issue TLS 1.3 session tickets if the server has explicitly disabled
 * them via SSL_OP_NO_TICKET and also disabled the session cache with
 * SSL_SESS_CACHE_OFF. Together, these settings clearly indicate an intent to
 * suppress session resumption; sending NewSessionTicket messages in this case
 * would be wasteful and misleading.
 *
 * From the server’s perspective, a client that does not advertise
 * psk_key_exchange_modes in TLS 1.3, or that sends it with RFC 9149 parameters
 * such as new_session_count = 0 or resumption_count = 0, is effectively
 * signaling no interest in session tickets or resumption.
 *
 * RFC 9846 section 4.3.9: Servers MUST NOT select a key exchange mode that is
 * not listed by the client. This extension also restricts the modes for use
 * with PSK resumption. Servers SHOULD NOT send NewSessionTicket with tickets
 * that are not compatible with the advertised modes; however, if a server does
 * so, the impact will just be that the client's attempts at resumption fail.
 *
 * In other words, if psk_key_exchange_modes is missing or the server doesn't
 * recognize any of the client's advertised modes, this effectively disables
 * both resumption and ticket issuance, since the server has no valid mode the
 * client understands. In TLS 1.3 terms, omitting this extension is essentially
 * a signal that the client has no interest in tickets and resumption.
 */

#ifndef CLIENT_VERSION_LEN
/*
 * This is the legacy version length, i.e. len(0x0303). The same
 * label is used in e.g. test/sslapitest.c and elsewhere but not
 * defined in a header file I could find.
 */
#define CLIENT_VERSION_LEN 2
#endif

#define TICKET_KEYS_LENGTH (TLSEXT_KEYNAME_LENGTH + (2 * TLSEXT_TICK_KEY_LENGTH))

struct stats {
    unsigned int tickets;
    unsigned int nst_msgs;
    unsigned int ch_has_psk;
    unsigned int ch_has_psk_kex_modes;
    unsigned int ch_has_session_ticket;
    unsigned int ch_has_early_data;
    unsigned int sh_has_psk;
    unsigned int sh_has_supported_versions;
    unsigned int ee_has_early_data;
    unsigned int ee_has_alpn;
};

struct tls13_endpoint {
    SSL *ssl;
    struct stats stats;
};

struct tls13_channel {
    struct tls13_endpoint c, s;
};

static char *cert = NULL;
static char *pkey = NULL;
static int stats_idx = -1;

static int sess_new_cb(SSL *ssl, SSL_SESSION *session)
{
    struct stats *stats = SSL_get_ex_data(ssl, stats_idx);
    if (stats == NULL)
        return 0;
    if (SSL_is_init_finished(ssl) == 0)
        stats->tickets++;
    return 0;
}

static void handshake_finished(const SSL *ssl)
{
    const char *endpoint = SSL_is_server(ssl) ? "server" : "client";
    if (SSL_session_reused(ssl))
        TEST_info("%s: Abbreviated handshake finished", endpoint);
    else
        TEST_info("%s: Full handshake finished", endpoint);
}

static void info_cb(const SSL *ssl, int type, int val)
{
    const char *endpoint = SSL_is_server(ssl) ? "server" : "client";

    if (type & SSL_CB_ALERT) {
        const char *dir = (type & SSL_CB_READ) ? "read" : "write";

        TEST_info("%s: alert %s: %s : %s", endpoint, dir,
            SSL_alert_type_string_long(val),
            SSL_alert_desc_string_long(val));
    }
    if (type & SSL_CB_HANDSHAKE_DONE)
        handshake_finished(ssl);
}

static void parse_ch_exts(const unsigned char *buf, size_t len, struct stats *x)
{
    PACKET pkt, e, ex;
    unsigned int v;

    if (!PACKET_buf_init(&pkt, buf, len)
        || !PACKET_forward(&pkt, 4 + 2 + 32)
        || !PACKET_get_1(&pkt, &v)
        || !PACKET_forward(&pkt, v)
        || !PACKET_get_net_2(&pkt, &v)
        || !PACKET_forward(&pkt, v)
        || !PACKET_get_1(&pkt, &v)
        || !PACKET_forward(&pkt, v)
        || !PACKET_as_length_prefixed_2(&pkt, &e))
        return;

    while (PACKET_remaining(&e) > 0) {
        if (!PACKET_get_net_2(&e, &v) || !PACKET_get_length_prefixed_2(&e, &ex))
            return;
        switch (v) {
        case TLSEXT_TYPE_psk:
            x->ch_has_psk = 1;
            break;
        case TLSEXT_TYPE_psk_kex_modes:
            x->ch_has_psk_kex_modes = 1;
            break;
        case TLSEXT_TYPE_session_ticket:
            x->ch_has_session_ticket = 1;
            break;
        case TLSEXT_TYPE_early_data:
            x->ch_has_early_data = 1;
            break;
        }
    }
    TEST_info("ch extensions: psk=%d psk_kex_modes=%d session_ticket=%d"
              " early_data=%d",
        x->ch_has_psk, x->ch_has_psk_kex_modes, x->ch_has_session_ticket,
        x->ch_has_early_data);
}

static void parse_sh_exts(const unsigned char *buf, size_t len, struct stats *x)
{
    PACKET pkt, e, ex;
    unsigned int v;

    if (!PACKET_buf_init(&pkt, buf, len)
        || !PACKET_forward(&pkt, 4 + 2 + 32)
        || !PACKET_get_1(&pkt, &v)
        || !PACKET_forward(&pkt, v + 2 + 1)
        || !PACKET_as_length_prefixed_2(&pkt, &e))
        return;

    while (PACKET_remaining(&e) > 0) {
        if (!PACKET_get_net_2(&e, &v) || !PACKET_get_length_prefixed_2(&e, &ex))
            return;
        switch (v) {
        case TLSEXT_TYPE_psk:
            x->sh_has_psk = 1;
            break;
        case TLSEXT_TYPE_supported_versions:
            x->sh_has_supported_versions = 1;
            break;
        }
    }
    TEST_info("sh extensions: psk=%d supported_versions=%d",
        x->sh_has_psk, x->sh_has_supported_versions);
}

static void parse_ee_exts(const unsigned char *buf, size_t len, struct stats *x)
{
    PACKET pkt, e, ex;
    unsigned int v;

    if (!PACKET_buf_init(&pkt, buf, len)
        || !PACKET_forward(&pkt, 4)
        || !PACKET_as_length_prefixed_2(&pkt, &e))
        return;

    while (PACKET_remaining(&e) > 0) {
        if (!PACKET_get_net_2(&e, &v) || !PACKET_get_length_prefixed_2(&e, &ex))
            return;
        switch (v) {
        case TLSEXT_TYPE_early_data:
            x->ee_has_early_data = 1;
            break;
        case TLSEXT_TYPE_application_layer_protocol_negotiation:
            x->ee_has_alpn = 1;
            break;
        }
    }
    TEST_info("ee extensions: early_data=%d alpn=%d",
        x->ee_has_early_data, x->ee_has_alpn);
}

static void msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    struct stats *stats = SSL_get_ex_data(ssl, stats_idx);

    if (content_type == SSL3_RT_HANDSHAKE && len > 0) {
        unsigned char mt = ((const unsigned char *)buf)[0];

        if (mt == SSL3_MT_NEWSESSION_TICKET && stats != NULL)
            stats->nst_msgs++;
        if (mt == SSL3_MT_CLIENT_HELLO && stats != NULL)
            parse_ch_exts(buf, len, stats);
        if (mt == SSL3_MT_SERVER_HELLO && stats != NULL)
            parse_sh_exts(buf, len, stats);
        if (mt == SSL3_MT_ENCRYPTED_EXTENSIONS && stats != NULL)
            parse_ee_exts(buf, len, stats);
    }
}

static int set_ctx_callbacks(SSL_CTX *c, SSL_CTX *s)
{
    SSL_CTX_sess_set_new_cb(s, sess_new_cb);
    SSL_CTX_sess_set_new_cb(c, sess_new_cb);
    SSL_CTX_set_verify(c, SSL_VERIFY_NONE, NULL);
    return 1;
}

static int tls_channel_init(SSL_CTX *c_ctx, SSL_CTX *s_ctx, struct tls13_channel *ch)
{
    SSL *c = NULL, *s = NULL;
    int test;

    memset(ch, 0, sizeof(*ch));

    test = TEST_true(create_ssl_objects(s_ctx, c_ctx, &s, &c, NULL, NULL))
        && TEST_true(SSL_set_ex_data(c, stats_idx, &ch->c.stats))
        && TEST_true(SSL_set_ex_data(s, stats_idx, &ch->s.stats));

    if (test != 0) {
        SSL_set_info_callback(c, info_cb);
        SSL_set_msg_callback(c, msg_cb);
        SSL_set_info_callback(s, info_cb);
        SSL_set_msg_callback(s, msg_cb);
        ch->c.ssl = c;
        ch->s.ssl = s;
    }
    return test;
}

static void tls_channel_fini(struct tls13_channel *ch)
{
    SSL_free(ch->c.ssl);
    SSL_free(ch->s.ssl);
}

static int tls_shutdown(struct tls13_channel *ch)
{
    SSL_set_shutdown(ch->c.ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    SSL_set_shutdown(ch->s.ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    return 1;
}

static int ticket_enable(SSL_CTX *ctx)
{
    unsigned flags = SSL_SESS_CACHE_NO_INTERNAL_STORE;
    if (SSL_CTX_is_server(ctx))
        flags |= SSL_SESS_CACHE_SERVER;
    else
        flags |= SSL_SESS_CACHE_CLIENT;

    SSL_CTX_set_session_cache_mode(ctx, flags);
    return 1;
}

static int ticket_disable(SSL_CTX *ctx)
{
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    return 1;
}

/*
 * A fixed, 0-RTT-capable external PSK (RFC 9846), offered via the
 * psk_use_session (client) and psk_find_session (server) callbacks. Used to
 * exercise 0-RTT keyed off an external PSK while a retired resumption ticket is
 * also present: the external PSK is the first offered identity.
 */
static const unsigned char ext_psk_id[] = {
    'e', 'x', 't', '-', 'p', 's', 'k'
};
static const unsigned char ext_psk_key[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
};

static SSL_SESSION *ext_psk_session(SSL *ssl)
{
    static const unsigned char tls13_aes128gcmsha256_id[] = { 0x13, 0x01 };
    SSL_SESSION *sess = SSL_SESSION_new();
    const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, tls13_aes128gcmsha256_id);

    if (sess == NULL
        || cipher == NULL
        || !SSL_SESSION_set1_master_key(sess, ext_psk_key, sizeof(ext_psk_key))
        || !SSL_SESSION_set_cipher(sess, cipher)
        || !SSL_SESSION_set_protocol_version(sess, TLS1_3_VERSION)
        || !SSL_SESSION_set_max_early_data(sess, SSL3_RT_MAX_PLAIN_LENGTH)) {
        SSL_SESSION_free(sess);
        return NULL;
    }
    return sess;
}

static int ext_psk_use_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
    size_t *idlen, SSL_SESSION **sess)
{
    (void)md;
    if ((*sess = ext_psk_session(ssl)) == NULL)
        return 0;
    *id = ext_psk_id;
    *idlen = sizeof(ext_psk_id);
    return 1;
}

static int ext_psk_find_cb(SSL *ssl, const unsigned char *id, size_t idlen,
    SSL_SESSION **sess)
{
    if (idlen != sizeof(ext_psk_id) || memcmp(id, ext_psk_id, idlen) != 0) {
        *sess = NULL;
        return 1;
    }
    return (*sess = ext_psk_session(ssl)) != NULL;
}

static int enable_external_psk(SSL *cssl, SSL *sssl)
{
    SSL_set_psk_use_session_callback(cssl, ext_psk_use_cb);
    SSL_set_psk_find_session_callback(sssl, ext_psk_find_cb);
    return 1;
}

/*
 * A client psk_use_session callback that hands back a single shared
 * SSL_SESSION on every call (up-ref'd, as the API permits) so we can check
 * that connection-local sid_ctx provenance is not written into it.
 */
static SSL_SESSION *shared_psk_sess = NULL;

static int shared_psk_use_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
    size_t *idlen, SSL_SESSION **sess)
{
    (void)ssl;
    (void)md;
    if (shared_psk_sess == NULL || !SSL_SESSION_up_ref(shared_psk_sess))
        return 0;
    *sess = shared_psk_sess;
    *id = ext_psk_id;
    *idlen = sizeof(ext_psk_id);
    return 1;
}

static int enable_shared_psk(SSL *cssl, SSL *sssl)
{
    SSL_set_psk_use_session_callback(cssl, shared_psk_use_cb);
    SSL_set_psk_find_session_callback(sssl, ext_psk_find_cb);
    return 1;
}

/*
 * A malformed client psk_use_session callback: a TLS 1.3 session with a cipher
 * but no master key set. The client must reject it rather than derive a binder
 * from an empty secret.
 */
static int nomasterkey_psk_use_cb(SSL *ssl, const EVP_MD *md,
    const unsigned char **id, size_t *idlen, SSL_SESSION **sess)
{
    static const unsigned char tls13_aes128gcmsha256_id[] = { 0x13, 0x01 };
    SSL_SESSION *ns = SSL_SESSION_new();
    const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, tls13_aes128gcmsha256_id);

    (void)md;
    if (ns == NULL
        || cipher == NULL
        || !SSL_SESSION_set_cipher(ns, cipher)
        || !SSL_SESSION_set_protocol_version(ns, TLS1_3_VERSION)) {
        SSL_SESSION_free(ns);
        return 0;
    }
    /* Deliberately leave the master key unset. */
    *sess = ns;
    *id = ext_psk_id;
    *idlen = sizeof(ext_psk_id);
    return 1;
}

/*
 * The server offers a single protocol via server_alpn and selects it when the
 * client advertises it. The client advertises a protocol using the
 * length-prefixed wire form expected by SSL_set_alpn_protos().
 */
static const char *server_alpn = NULL;

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
    unsigned char *outlen, const unsigned char *in,
    unsigned int inlen, void *arg)
{
    unsigned int protlen = 0;
    const unsigned char *prot;

    if (server_alpn == NULL)
        return SSL_TLSEXT_ERR_NOACK;

    for (prot = in; prot < in + inlen; prot += protlen) {
        protlen = *prot++;
        if (in + inlen < prot + protlen)
            return SSL_TLSEXT_ERR_NOACK;
        if (protlen == strlen(server_alpn)
            && memcmp(prot, server_alpn, protlen) == 0) {
            *out = prot;
            *outlen = protlen;
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static int alpn_server_enable(SSL_CTX *ctx, const char *proto)
{
    server_alpn = proto;
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    return 1;
}

/* Change which protocol the server selects for the next handshake. */
static int alpn_server_select(const char *proto)
{
    server_alpn = proto;
    return 1;
}

/* Append protocol proto (length-prefixed) to the wire buffer at *n. */
static int alpn_wire_add(unsigned char *wire, size_t cap, unsigned int *n,
    const char *proto)
{
    unsigned int plen = (unsigned int)strlen(proto);

    if (plen == 0 || plen > 255 || *n + 1 + plen > cap)
        return 0;
    wire[(*n)++] = (unsigned char)plen;
    memcpy(wire + *n, proto, plen);
    *n += plen;
    return 1;
}

static int alpn_client_offer(SSL *ssl, const char *proto)
{
    unsigned char wire[256];
    unsigned int n = 0;

    if (!alpn_wire_add(wire, sizeof(wire), &n, proto))
        return 0;
    /* SSL_set_alpn_protos() returns 0 on success. */
    return SSL_set_alpn_protos(ssl, wire, n) == 0;
}

static int alpn_client_offer2(SSL *ssl, const char *p1, const char *p2)
{
    unsigned char wire[256];
    unsigned int n = 0;

    if (!alpn_wire_add(wire, sizeof(wire), &n, p1)
        || !alpn_wire_add(wire, sizeof(wire), &n, p2))
        return 0;
    /* SSL_set_alpn_protos() returns 0 on success. */
    return SSL_set_alpn_protos(ssl, wire, n) == 0;
}

/* Returns 1 if the connection negotiated exactly the given ALPN protocol. */
static int alpn_conn_selected_is(SSL *ssl, const char *proto)
{
    const unsigned char *alpn = NULL;
    unsigned int alpnlen = 0;

    SSL_get0_alpn_selected(ssl, &alpn, &alpnlen);
    return alpn != NULL
        && alpnlen == strlen(proto)
        && memcmp(alpn, proto, alpnlen) == 0;
}

/* Returns 1 if the connection negotiated no ALPN protocol. */
static int alpn_conn_selected_none(SSL *ssl)
{
    const unsigned char *alpn = NULL;
    unsigned int alpnlen = 0;

    SSL_get0_alpn_selected(ssl, &alpn, &alpnlen);
    return alpn == NULL && alpnlen == 0;
}

/* Returns 1 if the session stores no ALPN protocol. */
static int alpn_sess_selected_none(SSL *ssl)
{
    const unsigned char *alpn = NULL;
    size_t alpnlen = 0;

    SSL_SESSION_get0_alpn_selected(SSL_get_session(ssl), &alpn, &alpnlen);
    return alpn == NULL && alpnlen == 0;
}

/*
 * RFC 5077 3.1: The server sends an empty SessionTicket extension to indicate
 * that it will send a new session ticket using the NewSessionTicket handshake
 * message.
 */

static int test_tls12_ticket_enable(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_2_VERSION, TLS1_2_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.s.stats.nst_msgs, 1)
        && TEST_uint_eq(initial.c.stats.nst_msgs, 1)
        && TEST_uint_eq(initial.c.stats.tickets, 1)
        && TEST_uint_eq(initial.s.stats.tickets, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.sh_has_supported_versions, 0)
        && TEST_uint_eq(initial.s.stats.sh_has_supported_versions, 0)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(resumed.c.stats.sh_has_supported_versions, 0)
        && TEST_uint_eq(resumed.s.stats.sh_has_supported_versions, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

static int test_tls12_ticket_disable_server(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_2_VERSION, TLS1_2_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_disable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.s.stats.nst_msgs, 0)
        && TEST_uint_eq(initial.c.stats.nst_msgs, 0)
        && TEST_uint_eq(initial.c.stats.tickets, 0)
        && TEST_uint_eq(initial.s.stats.tickets, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 0)
        && TEST_uint_eq(initial.c.stats.sh_has_supported_versions, 0)
        && TEST_uint_eq(initial.s.stats.sh_has_supported_versions, 0);

    tls_channel_fini(&initial);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * Verify ticket regeneration after fallback to a full handshake. If session
 * resumption fails due to a ciphersuite mismatch, it falls back to a full
 * handshake. In that case, ensure a new session ticket is issued reflecting the
 * negotiated ciphersuite.
 */
static int test_tls13_ticket_ciphersuite_mismatch(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_uint_ge(initial.c.stats.tickets, 1)
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.tickets, 2)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * The session_ticket extension (#35) is still present in the ClientHello for
 * channels where both min and max protocol version are TLS 1.3. This is
 * unexpected given that session_ticket (#35) is defined as
 * TLS1_2_AND_BELOW_ONLY in OpenSSL, and therefore should not appear in a
 * strictly TLS 1.3 handshake.
 */

static int test_tls13_ticket_enable(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_session_ticket, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.c.stats.tickets, 1)
        && TEST_uint_eq(resumed.s.stats.tickets, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.sh_has_supported_versions, 1)
        && TEST_uint_eq(resumed.s.stats.sh_has_supported_versions, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * If num_tickets is set to 0, then no tickets will be issued for either
 * a full (initial) connection or a resumed session.
 */
static int test_tls13_ticket_initial_set_num_tickets_zero(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_num_tickets(s, 0))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.s.stats.nst_msgs, 0)
        && TEST_uint_eq(initial.c.stats.nst_msgs, 0)
        && TEST_uint_eq(initial.c.stats.tickets, 0)
        && TEST_uint_eq(initial.s.stats.tickets, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_session_ticket, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.sh_has_supported_versions, 1)
        && TEST_uint_eq(resumed.s.stats.sh_has_supported_versions, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

static int test_tls13_ticket_resumed_set_num_tickets_zero(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_session_ticket, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(SSL_CTX_set_num_tickets(s, 0))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.sh_has_supported_versions, 1)
        && TEST_uint_eq(resumed.s.stats.sh_has_supported_versions, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * Do not issue TLSv1.3 session tickets if the server has explicitly disabled
 * them via SSL_OP_NO_TICKET and also turned off the session cache with
 * SSL_SESS_CACHE_OFF. Both conditions together indicate a clear intent to
 * suppress resumption, so sending NewSessionTicket messages would be
 * wasteful and misleading.
 */
static int test_tls13_ticket_disable_server(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_disable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.s.stats.nst_msgs, 0)
        && TEST_uint_eq(initial.c.stats.nst_msgs, 0)
        && TEST_uint_eq(initial.c.stats.tickets, 0)
        && TEST_uint_eq(initial.s.stats.tickets, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.c.stats.sh_has_supported_versions, 1)
        && TEST_uint_eq(initial.s.stats.sh_has_supported_versions, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.c.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.sh_has_supported_versions, 1)
        && TEST_uint_eq(resumed.s.stats.sh_has_supported_versions, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * Exercise the SSL_TICKET_NO_DECRYPT path in tls_parse_ctos_psk().
 *
 * Rotate ticket keys so that the previously issued ticket can no longer be
 * decrypted. If session resumption fails due to a NO_DECRYPT, it falls back to
 * a full handshake. In that case, ensure a new session ticket is issued.
 */
static int test_tls13_ticket_no_decrypt(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    unsigned char k1[TICKET_KEYS_LENGTH];
    unsigned char k2[TICKET_KEYS_LENGTH];
    int test;

    memset(k1, 0xaa, sizeof(k1));
    memset(k2, 0xbb, sizeof(k2));

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_int_eq(SSL_CTX_set_tlsext_ticket_keys(s, k1, sizeof(k1)), 1)
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_session_ticket, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.c.stats.sh_has_supported_versions, 1)
        && TEST_uint_eq(initial.s.stats.sh_has_supported_versions, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_int_eq(SSL_CTX_set_tlsext_ticket_keys(s, k2, sizeof(k2)), 1)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 2)
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 2)
        && TEST_uint_eq(resumed.c.stats.tickets, 2)
        && TEST_uint_eq(resumed.s.stats.tickets, 2)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.c.stats.sh_has_supported_versions, 1)
        && TEST_uint_eq(resumed.s.stats.sh_has_supported_versions, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 0-RTT early_data accepted
 *
 * Complements the suppression/rejection tests above: with a fresh resumption
 * ticket the client advertises both pre_shared_key and early_data, the server
 * accepts 0-RTT.
 */
static int test_tls13_ticket_early_data_accepted(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    size_t w = 0, r = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_SUCCESS)
        && TEST_mem_eq(buf, r, m, sizeof(m))
        && TEST_int_gt(SSL_connect(resumed.c.ssl), 0)
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_int_eq(SSL_get_early_data_status(resumed.s.ssl), SSL_EARLY_DATA_ACCEPTED)
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl), SSL_EARLY_DATA_ACCEPTED)
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.c.stats.tickets, 1)
        && TEST_uint_eq(resumed.s.stats.tickets, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 1)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 stale ALPN cleared from a resumption ticket
 *
 * A session that negotiated ALPN is resumed on a connection that negotiates no
 * ALPN at all (the client advertises none). The NewSessionTicket issued for the
 * resumed session must not carry the ALPN protocol from the original session
 * (GitHub issue #11197).
 *
 * A third connection resumes the ALPN-cleared ticket and negotiates
 * "goodalpn", the original session's protocol. The ticket carries no ALPN, so
 * 0-RTT must be rejected: the client's SSL_write_early_data() succeeds (the
 * data is sent before the server's response is known) and
 * SSL_get_early_data_status() reports that the server did not accept it.
 *
 * A fourth connection resumes the same ticket again (anti-replay is disabled
 * for this test) advertising no ALPN, consistent with the ticket, and 0-RTT
 * must be accepted. This shows the rejection in connection 3 is specific to
 * the ALPN mismatch.
 *
 * The fourth connection resumes from an SSL_SESSION_dup() copy taken before
 * connection 3 uses the original. Completing a handshake from a resumed
 * session marks that SSL_SESSION object not-resumable on the client side,
 * independent of the server's SSL_OP_NO_ANTI_REPLAY setting, and resuming it
 * again falls back to a full handshake.
 */
static int test_tls13_ticket_alpn_cleared(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed2 = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed3 = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL, *sess2 = NULL, *sess2b = NULL;
    size_t w = 0, r = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(alpn_server_enable(s, "goodalpn"))
        /*
         * Connection 1: the client advertises "goodalpn", the server selects
         * it, and the negotiated protocol is stored in the session.
         */
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(alpn_client_offer(initial.c.ssl, "goodalpn"))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(alpn_conn_selected_is(initial.s.ssl, "goodalpn"))
        && TEST_true(alpn_conn_selected_is(initial.c.ssl, "goodalpn"))
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ee_has_alpn, 1)
        && TEST_uint_eq(initial.c.stats.ee_has_alpn, 1)
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /*
         * Connection 2: resume the session, but the client advertises no ALPN
         * this time so nothing is negotiated. The server issues a fresh
         * NewSessionTicket for the resumed session; its stored ALPN must be
         * empty.
         */
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.c.stats.tickets, 1)
        && TEST_uint_eq(resumed.s.stats.tickets, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ee_has_alpn, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_alpn, 0)
        /* No ALPN was negotiated on the resumption handshake ... */
        && TEST_true(alpn_conn_selected_none(resumed.s.ssl))
        && TEST_true(alpn_conn_selected_none(resumed.c.ssl))
        /* ... so the session written into the new ticket must carry none. */
        && TEST_true(alpn_sess_selected_none(resumed.s.ssl))
        && TEST_true(tls_shutdown(&resumed))
        && TEST_ptr(sess2 = SSL_get1_session(resumed.c.ssl))
        /*
         * Connection 3 resumes sess2, after which the client marks sess2
         * not-resumable. Connection 4 resumes from this copy.
         */
        && TEST_ptr(sess2b = SSL_SESSION_dup(sess2))
        /*
         * Connection 3: resume the ALPN-cleared ticket from connection 2, but
         * this time negotiate "goodalpn" again -- the same protocol as the
         * original session, purely by coincidence. The ticket being resumed
         * has no ALPN of its own, so 0-RTT must be rejected regardless of
         * this match.
         */
        && TEST_true(tls_channel_init(c, s, &resumed2))
        && TEST_true(alpn_client_offer(resumed2.c.ssl, "goodalpn"))
        && TEST_true(SSL_set_session(resumed2.c.ssl, sess2))
        && TEST_true(SSL_write_early_data(resumed2.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        /* The server skips the early data: nothing is delivered to the app. */
        && TEST_int_eq(SSL_read_early_data(resumed2.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_true(create_ssl_connection(resumed2.s.ssl, resumed2.c.ssl, 0))
        && TEST_true(SSL_session_reused(resumed2.c.ssl))
        && TEST_true(alpn_conn_selected_is(resumed2.s.ssl, "goodalpn"))
        && TEST_true(alpn_conn_selected_is(resumed2.c.ssl, "goodalpn"))
        && TEST_uint_eq(resumed2.s.stats.ee_has_alpn, 1)
        && TEST_uint_eq(resumed2.c.stats.ee_has_alpn, 1)
        && TEST_uint_eq(resumed2.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed2.c.stats.ee_has_early_data, 0)
        /* Post hoc: the write appeared to succeed, but nothing was accepted. */
        && TEST_int_eq(SSL_get_early_data_status(resumed2.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        && TEST_true(tls_shutdown(&resumed2))
        /*
         * Connection 4: resume the same ticket again via the copy (sess2b),
         * anti-replay being off, advertising no ALPN, matching the ticket.
         * 0-RTT must be accepted.
         */
        && TEST_true(tls_channel_init(c, s, &resumed3))
        && TEST_true(SSL_set_session(resumed3.c.ssl, sess2b))
        && TEST_true(SSL_write_early_data(resumed3.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_int_eq(SSL_read_early_data(resumed3.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_SUCCESS)
        && TEST_mem_eq(buf, r, m, sizeof(m))
        && TEST_int_gt(SSL_connect(resumed3.c.ssl), 0)
        && TEST_int_eq(SSL_read_early_data(resumed3.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_int_eq(SSL_get_early_data_status(resumed3.s.ssl), SSL_EARLY_DATA_ACCEPTED)
        && TEST_true(create_ssl_connection(resumed3.s.ssl, resumed3.c.ssl, 0))
        && TEST_int_eq(SSL_get_early_data_status(resumed3.c.ssl), SSL_EARLY_DATA_ACCEPTED)
        && TEST_true(SSL_session_reused(resumed3.c.ssl))
        && TEST_true(alpn_conn_selected_none(resumed3.s.ssl))
        && TEST_true(alpn_conn_selected_none(resumed3.c.ssl))
        && TEST_uint_eq(resumed3.s.stats.ee_has_alpn, 0)
        && TEST_uint_eq(resumed3.c.stats.ee_has_alpn, 0);

    SSL_SESSION_free(sess);
    SSL_SESSION_free(sess2);
    SSL_SESSION_free(sess2b);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    tls_channel_fini(&resumed2);
    tls_channel_fini(&resumed3);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    server_alpn = NULL;
    return test;
}

/*
 * TLS 1.3 ALPN mismatch 0-RTT rejection
 *
 * The session negotiated ALPN "goodalpn". On resumption the client still offers
 * "goodalpn" (so it is willing to send early data) alongside "otheralpn", and
 * the server selects "otheralpn" instead. Because the ALPN selected for the
 * resumption handshake differs from the one associated with the ticket, the
 * server must reject 0-RTT while still completing the (resumed) handshake.
 *
 * RFC 9846 4.3.10: In order to accept early data, the server MUST have accepted
 * a PSK cipher suite and selected the first key offered in the client's
 * "pre_shared_key" extension. In addition, it MUST verify that the following
 * values are the same as those associated with the selected PSK: TLS version
 * number, selected cipher suite, and selected ALPN (RFC 7301) protocol, if any.
 */
static int test_tls13_ticket_alpn_mismatch_reject_early_data(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    size_t w = 0, r = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(alpn_server_enable(s, "goodalpn"))
        /* Connection 1: negotiate ALPN "goodalpn" and store it in the ticket. */
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(alpn_client_offer(initial.c.ssl, "goodalpn"))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(alpn_conn_selected_is(initial.s.ssl, "goodalpn"))
        && TEST_true(alpn_conn_selected_is(initial.c.ssl, "goodalpn"))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /*
         * Connection 2: attempt 0-RTT. The client offers "goodalpn" (matching
         * the ticket, so it is willing to send early data) plus "otheralpn";
         * the server selects "otheralpn", which mismatches the ticket's ALPN.
         */
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(alpn_client_offer2(resumed.c.ssl, "goodalpn", "otheralpn"))
        && TEST_true(alpn_server_select("otheralpn"))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        /* The server skips the early data: nothing is delivered to the app. */
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        /* PSK resumption still succeeds, only 0-RTT is refused. */
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_true(alpn_conn_selected_is(resumed.s.ssl, "otheralpn"))
        && TEST_true(alpn_conn_selected_is(resumed.c.ssl, "otheralpn"))
        /* ALPN was negotiated, but the server did not accept early_data. */
        && TEST_uint_eq(resumed.s.stats.ee_has_alpn, 1)
        && TEST_uint_eq(resumed.c.stats.ee_has_alpn, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    server_alpn = NULL;
    return test;
}

/*
 * TLS 1.3 server-side 0-RTT rejection on a cipher mismatch.
 *
 * The early data is protected with the cipher recorded in the PSK, so the
 * server can only accept 0-RTT if it selects that same cipher.  Here the client
 * offers the ticket's cipher (so it is willing to send early data, keyed with
 * it) alongside a second cipher of the same digest; the server offers only the
 * second cipher.  PSK resumption still succeeds (the digest matches, so the
 * binder validates), but the server negotiates a cipher other than the one that
 * keyed the early data and therefore refuses the early data.
 *
 * This is the server-side counterpart to the client-side cipher suppression in
 * test_tls13_ticket_cipher_mismatch_suppress_early_data(): there the ticket's
 * cipher is not offered at all, so the client declines 0-RTT before sending;
 * here it is offered, so the client sends and the server refuses.
 */
static int test_tls13_ticket_cipher_mismatch_reject_early_data(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    unsigned char edexp[32];
    size_t w = 0, r = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        /* Connection 1: negotiate AES-128-GCM and store it in the ticket. */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /*
         * Connection 2: attempt 0-RTT.  The client offers AES-128-GCM (matching
         * the ticket, so it is willing to send early data keyed with it) plus
         * AES-128-CCM; the server offers only AES-128-CCM.  Both share the
         * SHA256 digest.
         */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_CCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c,
            "TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        /* The server skips the early data: nothing is delivered to the app. */
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        /*
         * Here the client really did send 0-RTT and so derived the early
         * secrets, only for the server to decline it. Unlike a client that
         * suppressed 0-RTT of its own accord -- which reports the same
         * REJECTED status -- the early exporter therefore stays available.
         */
        && TEST_int_eq(SSL_export_keying_material_early(resumed.c.ssl, edexp,
                           sizeof(edexp), "label", 5, NULL, 0),
            1)
        /* PSK resumption still succeeds, only 0-RTT is refused. */
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

enum endpoint_state {
    ENDPOINT_WRITE_EARLY_DATA,
    ENDPOINT_READ_EARLY_DATA,
    ENDPOINT_HANDSHAKE,
    ENDPOINT_READ_APP_DATA,
    ENDPOINT_DONE,
    ENDPOINT_ERROR
};

/* Retry logic switch extracted from s_client. */
static int is_retryable(SSL *ssl, int ret)
{
    switch (SSL_get_error(ssl, ret)) {
    case SSL_ERROR_WANT_WRITE:
    case SSL_ERROR_WANT_ASYNC:
    case SSL_ERROR_WANT_READ:
        return 1;
    default:
        return 0;
    }
}

/*
 * The client follows the s_client retry loop; the server skips early data and
 * completes the handshake.
 *
 * SSL_write_early_data() states the call behaves like SSL_write_ex(): if it
 * fails, the caller must consult SSL_get_error() and, while it reports a
 * retryable WANT_READ/WANT_WRITE condition, keep calling SSL_write_early_data()
 * with the same arguments until it succeeds. This helper encodes that decision.
 */
static int tls_early_data_retry(struct tls13_channel *x)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    enum endpoint_state c = ENDPOINT_WRITE_EARLY_DATA;
    enum endpoint_state s = ENDPOINT_READ_EARLY_DATA;
    size_t w = SIZE_MAX, r = SIZE_MAX;

    for (int i = 0; i < 100 && (c != ENDPOINT_DONE || s != ENDPOINT_DONE); i++) {
        if (c == ENDPOINT_WRITE_EARLY_DATA) {
            if (SSL_write_early_data(x->c.ssl, m, sizeof(m), &w) > 0)
                c = ENDPOINT_DONE;
            else if (!is_retryable(x->c.ssl, 0))
                c = ENDPOINT_ERROR;
        }
        if (s == ENDPOINT_READ_EARLY_DATA) {
            switch (SSL_read_early_data(x->s.ssl, buf, sizeof(buf), &r)) {
            case SSL_READ_EARLY_DATA_FINISH:
                s = ENDPOINT_HANDSHAKE;
                break;
            default:
                s = ENDPOINT_ERROR;
            }
        }
        if (s == ENDPOINT_HANDSHAKE) {
            if (SSL_is_init_finished(x->s.ssl))
                s = ENDPOINT_DONE;
            else if (SSL_accept(x->s.ssl) <= 0 && !is_retryable(x->s.ssl, 0))
                s = ENDPOINT_ERROR;
        }
        if (c == ENDPOINT_ERROR || s == ENDPOINT_ERROR)
            break;
    }

    return TEST_int_eq(c, ENDPOINT_DONE)
        && TEST_int_eq(s, ENDPOINT_DONE)
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_size_t_eq(r, 0);
}

/*
 * TLS 1.3 Client-side Ticket Age Mismatch 0-RTT Rejection (API retry test)
 *
 * This test exercises the case where the client does not send a PSK due to a
 * ticket age mismatch, and verifies that the client suppresses the early_data
 * as a result.
 *
 * RFC 9846 4.3.10: When a PSK is used and early data is allowed for that PSK,
 * the client can send Application Data in its first flight of messages. If the
 * client opts to do so, it MUST supply both the "pre_shared_key" and
 * "early_data" extensions. The PSK used to encrypt the early data MUST be the
 * first PSK listed in the client's "pre_shared_key" extension.
 *
 * RFC 9846 4.3.11.1: Clients MUST NOT attempt to use tickets which have ages
 * greater than the "ticket_lifetime" value which was provided with the ticket.
 */
static int test_tls13_ticket_client_age_mismatch_reject_early_data_retry(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_timeout(s, 1) > 0)
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_time_t_gt(SSL_SESSION_set_time_ex(sess, time(NULL) - 10), 0)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(tls_early_data_retry(&resumed))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl), SSL_EARLY_DATA_REJECTED)
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 2)
        && TEST_uint_eq(resumed.c.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.tickets, 2)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 Server-side Ticket Age Mismatch 0-RTT Rejection
 *
 * Exercises the server-side ticket age validation. The client considers the
 * ticket fresh and proceeds with PSK + 0-RTT, but the transmitted
 * obfuscated_ticket_age indicates a ticket roughly 10s old. Since the apparent
 * ticket age exceeds TICKET_AGE_ALLOWANCE, the server rejects early data.
 *
 * RFC 9846 4.3.10: For PSKs provisioned via NewSessionTicket, a server MUST
 * validate that the ticket age for the selected PSK identity is within a small
 * tolerance of the time since the ticket was issued. If it is not, the server
 * SHOULD proceed with the handshake but reject 0-RTT.
 */
static int test_tls13_ticket_server_age_mismatch_reject_early_data(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    size_t w = 0, r = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_time_t_gt(SSL_SESSION_set_time_ex(sess, time(NULL) - 10), 0)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl), SSL_EARLY_DATA_REJECTED)
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 1)
        && TEST_uint_eq(resumed.c.stats.tickets, 1)
        && TEST_uint_eq(resumed.s.stats.tickets, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 Client-side Ticket Age Mismatch 0-RTT Rejection (outer test)
 */
static int test_tls13_ticket_client_age_mismatch_reject_early_data_outer(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    size_t r = 0, w = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_timeout(s, 1) > 0)
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_uint_eq(initial.c.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.s.stats.nst_msgs, 2)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_uint_eq(initial.s.stats.tickets, 2)
        && TEST_uint_eq(initial.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(initial.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(initial.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_time_t_gt(SSL_SESSION_set_time_ex(sess, time(NULL) - 10), 0)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(tls_early_data_retry(&resumed))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl), SSL_EARLY_DATA_REJECTED)
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.nst_msgs, 0)
        && TEST_uint_eq(resumed.s.stats.nst_msgs, 2)
        && TEST_uint_eq(resumed.c.stats.tickets, 0)
        && TEST_uint_eq(resumed.s.stats.tickets, 2)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 0)
        /*
         * While the application is still in the early data write sequence,
         * further suppressed SSL_write_early_data() calls keep succeeding.
         */
        && TEST_size_t_eq((w = SIZE_MAX), SIZE_MAX)
        && TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        /* Ordinary application I/O ends that sequence. */
        && TEST_size_t_eq((w = SIZE_MAX), SIZE_MAX)
        && TEST_int_gt(SSL_write_ex(resumed.c.ssl, m, sizeof(m), &w), 0)
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_size_t_eq((r = SIZE_MAX), SIZE_MAX)
        && TEST_int_gt(SSL_read_ex(resumed.s.ssl, buf, sizeof(buf), &r), 0)
        && TEST_size_t_eq(r, sizeof(m))
        && TEST_mem_eq(buf, r, m, sizeof(m))
        && TEST_size_t_eq((w = SIZE_MAX), SIZE_MAX)
        && TEST_int_gt(SSL_write_ex(resumed.s.ssl, m, sizeof(m), &w), 0)
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_size_t_eq((r = SIZE_MAX), SIZE_MAX)
        && TEST_int_gt(SSL_read_ex(resumed.c.ssl, buf, sizeof(buf), &r), 0)
        && TEST_size_t_eq(r, sizeof(m))
        && TEST_mem_eq(buf, r, m, sizeof(m))
        /*
         * Having left the early data write sequence, a further
         * SSL_write_early_data() reports the normal error rather than masking
         * the application's state-machine mistake as success.
         */
        && TEST_size_t_eq((w = SIZE_MAX), SIZE_MAX)
        && TEST_false(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_int_eq(SSL_get_error(resumed.c.ssl, 0), SSL_ERROR_SSL)
        && TEST_int_eq(ERR_GET_REASON(ERR_get_error()),
            ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED)
        && TEST_size_t_eq(w, SIZE_MAX);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

OPT_TEST_DECLARE_USAGE("\n")

/*
 * TLS 1.3 0-RTT keyed off an external PSK past a retired resumption ticket.
 *
 * The client holds a 0-RTT-capable resumption ticket that has aged past its
 * lifetime, so tls_construct_ctos_psk() does not offer it; an external PSK
 * from the psk_use_session callback therefore occupies identity 0 and keys the
 * early data. The keying sites must follow that first-offered PSK, not the retired
 * ticket (whose max_early_data is still non-zero) -- otherwise client and
 * server derive different CLIENT_EARLY_TRAFFIC_SECRET values and the server
 * fails with a bad record MAC. Regression test for the mixed aged-ticket +
 * external-PSK 0-RTT keying bug.
 */
static int test_tls13_aged_ticket_external_psk_early_data(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    size_t w = 0, r = 0;
    unsigned char ceed[32], seed[32];
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        /*
         * Pin the ciphersuite to the external PSK's committed cipher so the
         * negotiated cipher matches it; 0-RTT on an external PSK requires that
         * (RFC 9846 4.3.10). Orthogonal to the bug under test, which is about
         * which PSK's secret keys the early data, not the cipher.
         */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        /* Short ticket lifetime so the backdated ticket ages out client-side
         * and is not offered, leaving the external PSK first. */
        && TEST_true(SSL_CTX_set_timeout(s, 1) > 0)
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /* Retire the (0-RTT-capable) ticket so it is not offered first. */
        && TEST_time_t_gt(SSL_SESSION_set_time_ex(sess, time(NULL) - 10), 0)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(enable_external_psk(resumed.c.ssl, resumed.s.ssl))
        && TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_SUCCESS)
        && TEST_mem_eq(buf, r, m, sizeof(m))
        && TEST_int_gt(SSL_connect(resumed.c.ssl), 0)
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_int_eq(SSL_get_early_data_status(resumed.s.ssl),
            SSL_EARLY_DATA_ACCEPTED)
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_ACCEPTED)
        /*
         * The early exporter secret must match on both ends -- an independent
         * check (separate from the decrypted early data) that both sides keyed
         * 0-RTT from the same first-offered PSK.
         */
        && TEST_int_eq(SSL_export_keying_material_early(resumed.c.ssl, ceed,
                           sizeof(ceed), "label", 5, (const unsigned char *)"ctx", 3),
            1)
        && TEST_int_eq(SSL_export_keying_material_early(resumed.s.ssl, seed,
                           sizeof(seed), "label", 5, (const unsigned char *)"ctx", 3),
            1)
        && TEST_mem_eq(ceed, sizeof(ceed), seed, sizeof(seed))
        /* The external PSK (offered first) keyed 0-RTT, not the retired ticket. */
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 1)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 1)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 external-PSK sid_ctx must not mutate a callback-shared session.
 *
 * The psk_use_session callback is entitled to return the same SSL_SESSION on
 * every call (up-ref'd). When the client resumes via that PSK it stamps its
 * connection-local sid_ctx onto the session; it must do so on a private
 * duplicate, never on the shared object, or the sid_ctx bleeds across
 * connections (and races under concurrency). After a handshake with a
 * non-empty client sid_ctx, the shared session's sid_ctx must be untouched.
 */
static int test_tls13_external_psk_sid_ctx_not_shared(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    static const unsigned char sidctx[] = { 'S', 'I', 'D' };
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &conn))
        && TEST_ptr(shared_psk_sess = ext_psk_session(conn.c.ssl))
        && TEST_true(SSL_set_session_id_context(conn.c.ssl, sidctx, sizeof(sidctx)))
        && TEST_true(enable_shared_psk(conn.c.ssl, conn.s.ssl))
        && TEST_true(create_ssl_connection(conn.s.ssl, conn.c.ssl, 0))
        && TEST_true(SSL_session_reused(conn.c.ssl))
        /* Our sid_ctx must not have been written into the shared session. */
        && TEST_size_t_eq(shared_psk_sess->sid_ctx_length, 0);

    SSL_SESSION_free(shared_psk_sess);
    shared_psk_sess = NULL;
    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 0-RTT suppressed when the ticket's exact cipher is no longer offered.
 *
 * The 0-RTT-capable ticket was issued under TLS_AES_128_GCM_SHA256; the
 * resumption offers only TLS_AES_128_CCM_SHA256 -- same digest, different
 * cipher. Resumption stays viable (digest-compatible), so the ticket is still
 * offered and 1-RTT resumption succeeds, but 0-RTT is suppressed because the
 * server can only accept it under the ticket's exact cipher (RFC 9846 4.3.10).
 */
static int test_tls13_ticket_cipher_mismatch_suppress_early_data(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    unsigned char edexp[32];
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /* Same digest, different cipher: resume-viable but not 0-RTT-viable. */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_CCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_CCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(tls_early_data_retry(&resumed))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        /*
         * 0-RTT was suppressed here rather than sent and declined, so no early
         * secrets were derived and the early exporter is unavailable -- even
         * though the status matches that of a server rejection.
         */
        && TEST_false(SSL_export_keying_material_early(resumed.c.ssl, edexp,
            sizeof(edexp), "label", 5, NULL, 0))
        /* Ticket offered and resumed at 1-RTT; only 0-RTT was suppressed. */
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * When the client suppresses 0-RTT, the application does not know this until
 * it checks SSL_get_early_data_status().  Until it ends the early data
 * sequence with an ordinary write or handshake call, SSL_write_early_data()
 * keeps reporting success, as it would after a server rejected the early data.
 * Reads do not end the sequence, as they do not with 0-RTT that *is* sent.
 *
 * Here 0-RTT is suppressed because the ticket's cipher is no longer offered.
 * The client's first read processes the server's flight and sends the client's
 * Finished.  The server replies:
 *
 * idx == 0: after reading the client's Finished, with SSL_write_ex().
 * idx == 1: before that, as 0.5-RTT data, with SSL_write_early_data().  The
 *           client sent no early data, so this is like the banner of a
 *           protocol in which the server speaks first.
 *
 * Either way, the reads before and after the reply must not end the sequence.
 */
static int test_tls13_suppressed_early_data_read_interleave(int idx)
{
    const unsigned char m[] = "message";
    const unsigned char reply[] = "reply";
    const unsigned char ordinary[] = "ordinary";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    size_t w = 0, r = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /* Same digest, different cipher: 0-RTT is suppressed. */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_CCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_CCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess));
    if (test == 0)
        goto end;
    test = 0;

    /*
     * The ClientHello is sent without early_data.  With 0-RTT suppressed the
     * client does not stop there to let the application write early data, it
     * goes on to wait for the ServerHello.
     */
    if (!TEST_false(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        || !TEST_int_eq(SSL_get_error(resumed.c.ssl, 0), SSL_ERROR_WANT_READ))
        goto end;

    /*
     * No early data to read: the server sends its flight, up to its Finished,
     * and pauses before reading the client's Finished.
     */
    if (!TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        || !TEST_size_t_eq(r, 0))
        goto end;

    /*
     * The client's first read processes the server's flight and sends the
     * client's Finished.  It returns the 0.5-RTT reply if there is one.
     */
    if (idx == 1) {
        if (!TEST_true(SSL_write_early_data(resumed.s.ssl, reply, sizeof(reply), &w))
            || !TEST_true(SSL_read_ex(resumed.c.ssl, buf, sizeof(buf), &r))
            || !TEST_mem_eq(buf, r, reply, sizeof(reply)))
            goto end;
    } else {
        if (!TEST_false(SSL_read_ex(resumed.c.ssl, buf, sizeof(buf), &r))
            || !TEST_int_eq(SSL_get_error(resumed.c.ssl, 0), SSL_ERROR_WANT_READ))
            goto end;
    }

    /* The read did not end the sequence. */
    if (!TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        || !TEST_size_t_eq(w, sizeof(m)))
        goto end;

    /*
     * The server reads the client's Finished, completing the handshake, and
     * replies.  The client's read of the reply also does not end the sequence.
     */
    if (idx == 0
        && (!TEST_int_gt(SSL_accept(resumed.s.ssl), 0)
            || !TEST_true(SSL_write_ex(resumed.s.ssl, reply, sizeof(reply), &w))
            || !TEST_true(SSL_read_ex(resumed.c.ssl, buf, sizeof(buf), &r))
            || !TEST_mem_eq(buf, r, reply, sizeof(reply))
            || !TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
            || !TEST_size_t_eq(w, sizeof(m))))
        goto end;

    /*
     * An ordinary write ends the sequence, after which SSL_write_early_data()
     * fails.  None of the early data was sent, only the ordinary write reaches
     * the server, and nothing follows it.
     */
    if (!TEST_true(SSL_write_ex(resumed.c.ssl, ordinary, sizeof(ordinary), &w))
        || !TEST_false(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        || !TEST_true(SSL_read_ex(resumed.s.ssl, buf, sizeof(buf), &r))
        || !TEST_mem_eq(buf, r, ordinary, sizeof(ordinary))
        || !TEST_false(SSL_has_pending(resumed.s.ssl))
        || !TEST_false(SSL_read_ex(resumed.s.ssl, buf, sizeof(buf), &r))
        || !TEST_int_eq(SSL_get_error(resumed.s.ssl, 0), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        || !TEST_true(SSL_session_reused(resumed.c.ssl)))
        goto end;

    test = 1;

end:
    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 0-RTT suppressed when the ticket's ALPN is no longer offered.
 *
 * The ticket recorded ALPN "goodalpn"; the resumption offers only "otheralpn".
 * The ticket's ALPN can never be negotiated, so 0-RTT is impossible and must be
 * suppressed -- but resumption itself proceeds (ALPN may change across a
 * resumption, taking effect after the transition), so 1-RTT resumption
 * succeeds with "otheralpn". Previously the client aborted this with a fatal
 * alert instead of suppressing.
 */
static int test_tls13_ticket_alpn_mismatch_suppress_early_data(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    unsigned char edexp[32];
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(alpn_server_enable(s, "goodalpn"))
        /* Connection 1: record "goodalpn" in the 0-RTT-capable ticket. */
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(alpn_client_offer(initial.c.ssl, "goodalpn"))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(alpn_conn_selected_is(initial.c.ssl, "goodalpn"))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /* Connection 2: offer only "otheralpn" -- the ticket's ALPN isn't on
         * offer, so 0-RTT is suppressed but 1-RTT resumption still succeeds. */
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(alpn_client_offer(resumed.c.ssl, "otheralpn"))
        && TEST_true(alpn_server_select("otheralpn"))
        && TEST_true(tls_early_data_retry(&resumed))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        /* Suppressed 0-RTT derives no early secrets: no early exporter. */
        && TEST_false(SSL_export_keying_material_early(resumed.c.ssl, edexp,
            sizeof(edexp), "label", 5, NULL, 0))
        && TEST_true(SSL_session_reused(resumed.c.ssl))
        && TEST_true(alpn_conn_selected_is(resumed.c.ssl, "otheralpn"))
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    server_alpn = NULL;
    return test;
}

/*
 * TLS 1.3 0-RTT via an external PSK after the resumption ticket is retired for
 * lacking an offered digest-compatible cipher.
 *
 * The ticket is issued under TLS_AES_256_GCM_SHA384; the resumption offers only
 * TLS_AES_128_GCM_SHA256, so no offered ciphersuite carries the ticket's SHA384
 * digest and the ticket is retired (not offered). The external PSK (SHA256)
 * therefore occupies the first identity and keys 0-RTT -- the cipher analogue
 * of the aged-ticket cascade.
 */
static int test_tls13_ticket_cipher_retire_external_psk_early_data(void)
{
    const unsigned char m[] = "message";
    unsigned char buf[256];
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    size_t w = 0, r = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        /* Issue the 0-RTT-capable ticket under SHA384. */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        /* Resume offering only SHA256: the SHA384 ticket has no offered
         * digest-compatible cipher, so it is retired and the external PSK
         * (SHA256) takes the first identity. */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(enable_external_psk(resumed.c.ssl, resumed.s.ssl))
        && TEST_true(SSL_write_early_data(resumed.c.ssl, m, sizeof(m), &w))
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_SUCCESS)
        && TEST_mem_eq(buf, r, m, sizeof(m))
        && TEST_int_gt(SSL_connect(resumed.c.ssl), 0)
        && TEST_int_eq(SSL_read_early_data(resumed.s.ssl, buf, sizeof(buf), &r),
            SSL_READ_EARLY_DATA_FINISH)
        && TEST_size_t_eq(r, 0)
        && TEST_int_eq(SSL_get_early_data_status(resumed.s.ssl),
            SSL_EARLY_DATA_ACCEPTED)
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_ACCEPTED)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 1)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 1);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 ticket retired for lack of a digest-compatible cipher, no external
 * PSK to fall back on: no PSK is offered at all and a full handshake results.
 */
static int test_tls13_ticket_cipher_retire_full_handshake(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(tls_early_data_retry(&resumed))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

static int counted_psk_use_calls = 0;

static int counted_psk_use_cb(SSL *ssl, const EVP_MD *md,
    const unsigned char **id, size_t *idlen, SSL_SESSION **sess)
{
    counted_psk_use_calls++;
    return ext_psk_use_cb(ssl, md, id, idlen, sess);
}

static int enable_counted_psk(SSL *cssl, SSL *sssl)
{
    counted_psk_use_calls = 0;
    SSL_set_psk_use_session_callback(cssl, counted_psk_use_cb);
    SSL_set_psk_find_session_callback(sssl, ext_psk_find_cb);
    return 1;
}

/*
 * A client resuming a TLS 1.2 session sends no pre_shared_key extension, so
 * the psk_use_session callback is not consulted for an external PSK.  Early
 * data is then suppressed, and with the server now willing to negotiate
 * TLS 1.3, a full handshake results.
 */
static int test_tls13_tls12_session_external_psk_early_data(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_2_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(SSL_set_max_proto_version(initial.s.ssl, TLS1_2_VERSION))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_int_eq(SSL_SESSION_get_protocol_version(sess), TLS1_2_VERSION)
        && TEST_true(SSL_SESSION_is_resumable(sess))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(enable_counted_psk(resumed.c.ssl, resumed.s.ssl))
        && TEST_true(tls_early_data_retry(&resumed))
        && TEST_int_eq(counted_psk_use_calls, 0)
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        && TEST_int_eq(SSL_version(resumed.c.ssl), TLS1_3_VERSION)
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0);

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * TLS 1.3 external PSK from the callback dropped when no offered ciphersuite
 * carries its digest: it is treated as if the callback returned nothing, so no
 * PSK is offered and a full handshake results.
 */
static int test_tls13_external_psk_digest_not_offered(void)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY) != 0)
        /* External PSK is AES_128_GCM_SHA256, but we offer only SHA384. */
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(tls_channel_init(c, s, &conn))
        && TEST_true(enable_external_psk(conn.c.ssl, conn.s.ssl))
        && TEST_true(tls_early_data_retry(&conn))
        && TEST_int_eq(SSL_get_early_data_status(conn.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        && TEST_false(SSL_session_reused(conn.c.ssl))
        && TEST_uint_eq(conn.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(conn.c.stats.ch_has_early_data, 0);

    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
/*
 * TLS 1.3 0-RTT suppressed while the ClientHello is still being flushed.
 *
 * The external PSK is bound to TLS_AES_128_GCM_SHA256 but only ChaCha20 is
 * offered, so 0-RTT is suppressed while the PSK (same digest) is still used for
 * resumption.  A client BIO that holds only 64 bytes makes the first
 * SSL_write_early_data() stop with WANT_WRITE part way through the ClientHello.
 * The later calls must finish the handshake without trying to send early data,
 * with and without middlebox compatibility mode.
 */
static int test_tls13_suppress_early_data_want_write(int idx)
{
    const unsigned char m[] = "message";
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    BIO *cbio = NULL, *sbio = NULL;
    size_t w = 0;
    int i, early_done = 0, test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_CHACHA20_POLY1305_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_CHACHA20_POLY1305_SHA256"))
        && TEST_true(tls_channel_init(c, s, &conn))
        && TEST_true(enable_external_psk(conn.c.ssl, conn.s.ssl))
        && TEST_true(BIO_new_bio_pair(&cbio, 64, &sbio, 16384));
    if (test == 0)
        goto end;
    SSL_set_bio(conn.c.ssl, cbio, cbio);
    SSL_set_bio(conn.s.ssl, sbio, sbio);
    if (idx == 0)
        SSL_clear_options(conn.c.ssl, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);

    for (i = 0; i < 100; i++) {
        /*
         * Client: keep calling SSL_write_early_data() until it succeeds.  With
         * early data suppressed, success means the application can stop
         * writing early data, not that the handshake is complete.  After that,
         * finish the handshake with SSL_connect().
         */
        if (!early_done) {
            if (SSL_write_early_data(conn.c.ssl, m, sizeof(m), &w) > 0)
                early_done = 1;
            else if (!is_retryable(conn.c.ssl, 0))
                break;
        } else if (!SSL_is_init_finished(conn.c.ssl)
            && SSL_connect(conn.c.ssl) <= 0
            && !is_retryable(conn.c.ssl, 0)) {
            break;
        }
        /* Server: run the handshake, which also reads from the client's small buffer. */
        if (!SSL_is_init_finished(conn.s.ssl)
            && SSL_accept(conn.s.ssl) <= 0
            && !is_retryable(conn.s.ssl, 0))
            break;
        /* Stop once both sides are done; any failure is caught below. */
        if (early_done && SSL_is_init_finished(conn.c.ssl)
            && SSL_is_init_finished(conn.s.ssl))
            break;
    }

    /*
     * An error from SSL_write_early_data() leaves early_done unset; an error
     * from SSL_connect() or SSL_accept() leaves a handshake unfinished.
     */
    test = TEST_true(early_done)
        && TEST_size_t_eq(w, sizeof(m))
        && TEST_true(SSL_is_init_finished(conn.c.ssl))
        && TEST_true(SSL_is_init_finished(conn.s.ssl))
        && TEST_int_eq(SSL_get_early_data_status(conn.c.ssl),
            SSL_EARLY_DATA_REJECTED)
        && TEST_true(SSL_session_reused(conn.c.ssl))
        && TEST_uint_eq(conn.c.stats.ch_has_psk, 1)
        && TEST_uint_eq(conn.c.stats.ch_has_early_data, 0);

end:
    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}
#endif /* !OPENSSL_NO_CHACHA && !OPENSSL_NO_POLY1305 */

static int sni_switch_cb(SSL *ssl, int *alert, void *arg)
{
    (void)alert;
    return SSL_set_SSL_CTX(ssl, (SSL_CTX *)arg) != NULL
        ? SSL_TLSEXT_ERR_OK
        : SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int late_cert_calls;

static int late_cert_cb(SSL *ssl, void *arg)
{
    late_cert_calls++;
    return SSL_use_certificate_file(ssl, cert, SSL_FILETYPE_PEM) > 0
        && SSL_use_PrivateKey_file(ssl, pkey, SSL_FILETYPE_PEM) > 0;
}

static int late_sni_cb(SSL *ssl, int *alert, void *arg)
{
    late_cert_calls++;
    return sni_switch_cb(ssl, alert, arg);
}

/*
 * A ticket is offered to a server that cannot decrypt it (a new context, so
 * new ticket keys) and that has no certificate of its own when the ClientHello
 * is parsed.  The certificate arrives later, from the certificate callback
 * (idx 0) or by an SNI callback switching to a context that has one (idx 1).
 * The unknown ticket must not fail the handshake: it falls back to a full
 * handshake once the callback has supplied the certificate.
 */
static int test_tls13_ticket_unknown_late_cert(int idx)
{
    SSL_CTX *c = NULL, *s = NULL, *fresh = NULL, *vhost = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    late_cert_calls = 0;
    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &fresh, NULL, NULL, NULL))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &vhost, NULL, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl));
    if (test == 0)
        goto end;

    if (idx == 0) {
        SSL_CTX_set_cert_cb(fresh, late_cert_cb, NULL);
    } else {
        if (!TEST_true(SSL_CTX_set_tlsext_servername_callback(fresh, late_sni_cb))
            || !TEST_true(SSL_CTX_set_tlsext_servername_arg(fresh, vhost)))
            goto end;
    }

    test = TEST_true(tls_channel_init(c, fresh, &resumed))
        && TEST_true(SSL_set_tlsext_host_name(resumed.c.ssl, "review.example"))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(late_cert_calls, 1)
        && TEST_false(SSL_session_reused(resumed.c.ssl));

end:
    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    SSL_CTX_free(fresh);
    SSL_CTX_free(vhost);
    return test;
}

static int probe_alert, probe_reason;
static int probe_known, probe_wrong_key;

/*
 * Record the alert the server sends, and the reason for it.  The reason is
 * taken from the server's own error queue, which already holds the error that
 * led to the alert.  It never goes on the wire.
 */
static void probe_alert_cb(const SSL *ssl, int where, int ret)
{
    if ((where & SSL_CB_ALERT) != 0 && (where & SSL_CB_WRITE) != 0) {
        probe_alert = ret & 0xff;
        probe_reason = ERR_GET_REASON(ERR_peek_last_error());
    }
}

static int probe_psk_use_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
    size_t *idlen, SSL_SESSION **sess)
{
    static const unsigned char absent_id[] = "absent";
    static const unsigned char wrong_key[32] = { 0x42 };

    if ((*sess = ext_psk_session(ssl)) == NULL)
        return 0;
    if (probe_wrong_key
        && !SSL_SESSION_set1_master_key(*sess, wrong_key, sizeof(wrong_key))) {
        SSL_SESSION_free(*sess);
        *sess = NULL;
        return 0;
    }
    *id = probe_known ? ext_psk_id : absent_id;
    *idlen = probe_known ? sizeof(ext_psk_id) : sizeof(absent_id) - 1;
    return 1;
}

static int probe_cb_calls;

static int probe_no_cert_cb(SSL *ssl, void *arg)
{
    probe_cb_calls++;
    return 0;
}

static int probe_ok_cert_cb(SSL *ssl, void *arg)
{
    probe_cb_calls++;
    return 1;
}

static int probe_ok_sni_cb(SSL *ssl, int *alert, void *arg)
{
    probe_cb_calls++;
    return SSL_TLSEXT_ERR_OK;
}

static int probe_reject_alpn(SSL *ssl, const unsigned char **out,
    unsigned char *outlen, const unsigned char *in, unsigned int inlen,
    void *arg)
{
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/*
 * Run a handshake that is bound to fail, and return the alert the server sent.
 * The client offers a PSK that is either known to the server (with the wrong
 * key, so the binder fails) or not known.  Both sides are limited to the PSK's
 * ciphersuite.  Otherwise the server may select one with a different hash and
 * drop the known PSK without verifying its binder.
 *
 * The server has no certificate, except in case 6.  The case selects an
 * additional failure the handshake would also hit if it got past the PSK:
 * 0 none, 1 no shared signature algorithms, 2 ALPN rejected, 3 a certificate
 * callback that fails.  In cases 4 and 5 a certificate callback or an SNI
 * callback succeeds, but supplies no certificate.  In case 6 the server has a
 * certificate, and its certificate callback fails.
 *
 * Returns the alert, or -1 if the handshake did not fail, and sets *reason to
 * the server's local error reason.
 */
static int psk_failure_alert(int variant, int known, int *reason)
{
    static const unsigned char alpn[] = { 2, 'h', '2' };
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    int alert = -1;

    if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION, &s, &c,
            variant == 6 ? cert : NULL, variant == 6 ? pkey : NULL))
        || !TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        || !TEST_true(set_ctx_callbacks(c, s)))
        goto end;
    if (variant == 1
        && (!TEST_true(SSL_CTX_set1_sigalgs_list(c, "ed25519"))
            || !TEST_true(SSL_CTX_set1_sigalgs_list(s, "rsa_pss_rsae_sha256"))))
        goto end;
    if (variant == 2) {
        if (!TEST_int_eq(SSL_CTX_set_alpn_protos(c, alpn, sizeof(alpn)), 0))
            goto end;
        SSL_CTX_set_alpn_select_cb(s, probe_reject_alpn, NULL);
    }
    if (variant == 3 || variant == 6)
        SSL_CTX_set_cert_cb(s, probe_no_cert_cb, NULL);
    if (variant == 4)
        SSL_CTX_set_cert_cb(s, probe_ok_cert_cb, NULL);
    if (variant == 5
        && !TEST_true(SSL_CTX_set_tlsext_servername_callback(s, probe_ok_sni_cb)))
        goto end;
    probe_cb_calls = 0;
    probe_known = known;
    probe_wrong_key = 1;
    probe_alert = -1;
    probe_reason = 0;
    if (!TEST_true(tls_channel_init(c, s, &conn)))
        goto end;
    SSL_set_psk_use_session_callback(conn.c.ssl, probe_psk_use_cb);
    SSL_set_psk_find_session_callback(conn.s.ssl, ext_psk_find_cb);
    SSL_set_info_callback(conn.s.ssl, probe_alert_cb);
    if (TEST_false(create_ssl_connection(conn.s.ssl, conn.c.ssl, 0)))
        alert = probe_alert;
    *reason = probe_reason;
end:
    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return alert;
}

/*
 * A server with no certificate gives an unknown PSK identity the same
 * decrypt_error alert as a known identity with a bad binder.  This is best
 * effort.  It covers the cases where the server ends up with no certificate
 * and nothing else fails first.  Installing a certificate or SNI callback
 * defers the check, since the callback may supply a certificate, and checks
 * that run before the callback, such as a missing signature_algorithms
 * extension, can still give a different alert.
 *
 * The alerts are the same, but the server's local error reasons differ.  They
 * are checked to make sure the known identity gets as far as its binder, and
 * the unknown one does not.  With a certificate callback (idx 3), the unknown
 * identity reaches the callback and the bad binder does not.
 */
static int test_tls13_psk_unknown_identity_alert(int idx)
{
    int unknown_reason = 0, bad_binder_reason = 0;
    int unknown, unknown_calls, bad_binder;
    int unknown_expect = idx == 3 ? SSL_R_CERT_CB_ERROR
                                  : SSL_R_PSK_IDENTITY_NOT_FOUND;

    unknown = psk_failure_alert(idx, 0, &unknown_reason);
    unknown_calls = probe_cb_calls;
    bad_binder = psk_failure_alert(idx, 1, &bad_binder_reason);

    return TEST_int_eq(bad_binder, SSL_AD_DECRYPT_ERROR)
        && TEST_int_eq(unknown, bad_binder)
        && TEST_int_eq(bad_binder_reason, SSL_R_BINDER_DOES_NOT_VERIFY)
        && TEST_int_eq(unknown_reason, unknown_expect)
        && TEST_int_eq(unknown_calls, idx == 3)
        && TEST_int_eq(probe_cb_calls, 0);
}

/*
 * The alert and the server's error reason when the client offers an unknown
 * PSK identity, and a callback that could have supplied a certificate has run.
 *
 * With idx 0 the server has no certificate, and its certificate callback
 * succeeds without supplying one.  With idx 1 its SNI callback does the same.
 * Both fail with decrypt_error, as a bad binder would.
 *
 * With idx 2 the server has a certificate and its certificate callback fails.
 * That is a plain callback failure, with internal_error.
 */
static int test_tls13_psk_unknown_identity_callbacks(int idx)
{
    static const struct {
        int variant, alert, reason;
    } expect[] = {
        { 4, SSL_AD_DECRYPT_ERROR, SSL_R_NO_CERTIFICATE_SET },
        { 5, SSL_AD_DECRYPT_ERROR, SSL_R_NO_CERTIFICATE_SET },
        { 6, SSL_AD_INTERNAL_ERROR, SSL_R_CERT_CB_ERROR },
    };
    int reason = 0;
    int alert = psk_failure_alert(expect[idx].variant, 0, &reason);

    return TEST_int_eq(alert, expect[idx].alert)
        && TEST_int_eq(reason, expect[idx].reason)
        && TEST_int_eq(probe_cb_calls, 1);
}

static int hrr_ch_count, hrr_ch_psk[2], hrr_cert_calls;

/* Record whether each ClientHello the client sends has a pre_shared_key */
static void hrr_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    struct stats st = { 0 };

    if (!write_p || content_type != SSL3_RT_HANDSHAKE || len == 0
        || ((const unsigned char *)buf)[0] != SSL3_MT_CLIENT_HELLO)
        return;
    parse_ch_exts(buf, len, &st);
    if (hrr_ch_count < (int)OSSL_NELEM(hrr_ch_psk))
        hrr_ch_psk[hrr_ch_count] = st.ch_has_psk;
    hrr_ch_count++;
}

/* Succeed for the first ClientHello, then remove the certificate and fail */
static int hrr_cert_cb(SSL *ssl, void *arg)
{
    if (++hrr_cert_calls == 1)
        return 1;
    SSL_certs_clear(ssl);
    return 0;
}

/*
 * An unknown PSK identity in the first ClientHello must not affect how the
 * server handles a second ClientHello that offers no PSK.
 *
 * The client offers a ticket the server cannot decrypt (a new context, so new
 * ticket keys).  The server selects a ciphersuite whose hash differs from the
 * ticket's, and a group the client sent no key share for.  The client's reply
 * to the HelloRetryRequest therefore has no pre_shared_key extension.  The
 * certificate callback succeeds for the first ClientHello.  For the second it
 * removes the certificate and fails.
 *
 * That is a plain certificate callback failure, so the alert is
 * internal_error.  It is not decrypt_error, which is for an unknown identity
 * with no certificate to fall back on.
 */
static int test_tls13_psk_dropped_after_hrr(void)
{
    SSL_CTX *c = NULL, *s = NULL, *fresh = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    hrr_ch_count = hrr_cert_calls = 0;
    hrr_ch_psk[0] = hrr_ch_psk[1] = -1;
    probe_alert = -1;
    probe_reason = 0;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &fresh, NULL, cert, pkey))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(fresh, "TLS_AES_256_GCM_SHA384"))
        && TEST_true(SSL_CTX_set1_groups_list(c, "P-256:P-384"))
        && TEST_true(SSL_CTX_set1_groups_list(fresh, "P-384"))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl));
    if (test == 0)
        goto end;

    SSL_CTX_set_cert_cb(fresh, hrr_cert_cb, NULL);
    test = TEST_true(tls_channel_init(c, fresh, &resumed));
    if (test == 0)
        goto end;
    SSL_set_msg_callback(resumed.c.ssl, hrr_msg_cb);
    SSL_set_info_callback(resumed.s.ssl, probe_alert_cb);

    test = TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_false(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(hrr_ch_count, 2)
        && TEST_int_eq(hrr_ch_psk[0], 1)
        && TEST_int_eq(hrr_ch_psk[1], 0)
        && TEST_int_eq(hrr_cert_calls, 2)
        && TEST_int_eq(probe_alert, SSL_AD_INTERNAL_ERROR)
        && TEST_int_eq(probe_reason, SSL_R_CERT_CB_ERROR);

end:
    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    SSL_CTX_free(fresh);
    return test;
}

static SSL_CTX *switch_target;
static int switch_find_calls;

static int switch_ctx_find_cb(SSL *ssl, const unsigned char *id, size_t idlen,
    SSL_SESSION **sess)
{
    switch_find_calls++;
    *sess = NULL;
    return SSL_set_SSL_CTX(ssl, switch_target) != NULL;
}

#ifndef OPENSSL_NO_PSK
static unsigned int switch_ctx_psk_server_cb(SSL *ssl, const char *identity,
    unsigned char *psk, unsigned int max_psk_len)
{
    (void)SSL_set_SSL_CTX(ssl, switch_target);
    return 0;
}
#endif

/*
 * A server PSK callback switches the connection to another context and
 * reports that it has no PSK.  That context has an SNI callback that
 * supplies the certificate, so the handshake must fall back to a full one.
 * The check for a callback must look at the context the connection has now,
 * not the one it had before the PSK callback ran.
 *
 * The server is first switched to an intermediate context.  With an odd idx
 * the application drops its own reference, so the callback's switch frees
 * that context.  With idx 0 and 1 the switch is made by the PSK find session
 * callback, with idx 2 and 3 by the legacy PSK server callback.
 */
static int test_tls13_psk_cb_switches_ctx(int idx)
{
    SSL_CTX *c = NULL, *s = NULL, *mid = NULL, *target = NULL, *vhost = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    int test;

    late_cert_calls = 0;
    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, NULL, NULL))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &mid, NULL, NULL, NULL))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &target, NULL, NULL, NULL))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &vhost, NULL, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_tlsext_servername_callback(target, late_sni_cb))
        && TEST_true(SSL_CTX_set_tlsext_servername_arg(target, vhost))
        && TEST_true(tls_channel_init(c, s, &conn))
        && TEST_ptr(SSL_set_SSL_CTX(conn.s.ssl, mid));
    if (test == 0)
        goto end;

    if ((idx & 1) != 0) {
        SSL_CTX_free(mid);
        mid = NULL;
    }

    switch_target = target;
    probe_known = 0;
    probe_wrong_key = 0;
    SSL_set_psk_use_session_callback(conn.c.ssl, probe_psk_use_cb);
#ifndef OPENSSL_NO_PSK
    if ((idx & 2) != 0)
        SSL_set_psk_server_callback(conn.s.ssl, switch_ctx_psk_server_cb);
    else
#endif
        SSL_set_psk_find_session_callback(conn.s.ssl, switch_ctx_find_cb);
    test = TEST_true(SSL_set_tlsext_host_name(conn.c.ssl, "review.example"))
        && TEST_true(create_ssl_connection(conn.s.ssl, conn.c.ssl, 0))
        && TEST_int_eq(late_cert_calls, 1)
        && TEST_false(SSL_session_reused(conn.c.ssl));

end:
    switch_target = NULL;
    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    SSL_CTX_free(mid);
    SSL_CTX_free(target);
    SSL_CTX_free(vhost);
    return test;
}

#define SWITCH_EXT_BASE 0xff10
#define SWITCH_EXT_OTHER 0xff80
#define SWITCH_EXT_COUNT 8

static int switch_ext_parse_calls;

static int switch_ext_parse_cb(SSL *ssl, unsigned int ext_type,
    unsigned int context, const unsigned char *in, size_t inlen, X509 *x,
    size_t chainidx, int *al, void *arg)
{
    switch_ext_parse_calls++;
    return 1;
}

/* Add |count| custom ClientHello extensions, with types starting at |base| */
static int add_switch_exts(SSL_CTX *ctx, unsigned int base, int count)
{
    int i;

    for (i = 0; i < count; i++) {
        if (!TEST_true(SSL_CTX_add_custom_ext(ctx, base + i,
                SSL_EXT_CLIENT_HELLO, NULL, NULL, NULL,
                switch_ext_parse_cb, NULL)))
            return 0;
    }
    return 1;
}

/*
 * A PSK find session callback switches the connection to a context with a
 * different set of custom extensions, and reports that it has no PSK.  The
 * client sends one custom extension, which only the new context knows.  That
 * extension must be parsed, once, and the PSK callback must not be called a
 * second time.
 *
 * With idx 0 the original context has no custom extensions and the new one
 * has several.  With idx 1 the original context has several and the new one
 * has only the one the client sends.
 */
static int test_tls13_psk_cb_switches_custom_exts(int idx)
{
    SSL_CTX *c = NULL, *s = NULL, *target = NULL, *vhost = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    int ntarget = idx == 0 ? SWITCH_EXT_COUNT : 1;
    int test;

    late_cert_calls = switch_find_calls = switch_ext_parse_calls = 0;
    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, NULL, NULL))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &target, NULL, NULL, NULL))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &vhost, NULL, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_tlsext_servername_callback(target, late_sni_cb))
        && TEST_true(SSL_CTX_set_tlsext_servername_arg(target, vhost))
        && TEST_true(add_switch_exts(target, SWITCH_EXT_BASE, ntarget))
        && TEST_true(SSL_CTX_add_custom_ext(c, SWITCH_EXT_BASE + ntarget - 1,
            SSL_EXT_CLIENT_HELLO, NULL, NULL, NULL, NULL, NULL));
    if (test == 0)
        goto end;
    if (idx != 0
        && !TEST_true(add_switch_exts(s, SWITCH_EXT_OTHER, SWITCH_EXT_COUNT))) {
        test = 0;
        goto end;
    }

    test = TEST_true(tls_channel_init(c, s, &conn));
    if (test == 0)
        goto end;

    switch_target = target;
    probe_known = 0;
    probe_wrong_key = 0;
    SSL_set_psk_use_session_callback(conn.c.ssl, probe_psk_use_cb);
    SSL_set_psk_find_session_callback(conn.s.ssl, switch_ctx_find_cb);
    test = TEST_true(SSL_set_tlsext_host_name(conn.c.ssl, "review.example"))
        && TEST_true(create_ssl_connection(conn.s.ssl, conn.c.ssl, 0))
        && TEST_int_eq(switch_find_calls, 1)
        && TEST_int_eq(switch_ext_parse_calls, 1)
        && TEST_int_eq(late_cert_calls, 1)
        && TEST_false(SSL_session_reused(conn.c.ssl));

end:
    switch_target = NULL;
    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    SSL_CTX_free(target);
    SSL_CTX_free(vhost);
    return test;
}

static int sni_session_ctx_setup(SSL_CTX *c, SSL_CTX *s, SSL_CTX *vhost)
{
    SSL_CTX_set_options(s, SSL_OP_NO_TICKET);
    SSL_CTX_set_options(vhost, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(s, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_session_cache_mode(vhost, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(c,
        SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    return 1;
}

/*
 * The server runs with SSL_OP_NO_TICKET and a server session cache on its
 * original context, and an SNI callback switches the connection to a context
 * whose session cache is off.  The cache that matters is the one that stores
 * and looks up sessions, which belongs to the original context, so stateful
 * tickets must still be issued and the next connection must resume.
 */
static int test_tls13_ticket_sni_session_ctx(void)
{
    SSL_CTX *c = NULL, *s = NULL, *vhost = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            TLS1_3_VERSION, TLS1_3_VERSION, &vhost, NULL, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(sni_session_ctx_setup(c, s, vhost))
        && TEST_true(SSL_CTX_set_tlsext_servername_callback(s, sni_switch_cb))
        && TEST_true(SSL_CTX_set_tlsext_servername_arg(s, vhost))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(SSL_set_tlsext_host_name(initial.c.ssl, "review.example"))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_ptr_eq(SSL_get_SSL_CTX(initial.s.ssl), vhost)
        && TEST_uint_eq(initial.c.stats.tickets, 2)
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_tlsext_host_name(resumed.c.ssl, "review.example"))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_true(SSL_session_reused(resumed.c.ssl));

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    SSL_CTX_free(vhost);
    return test;
}

/*
 * A ticket carries its session's id context, set when the session is created,
 * before the servername callback runs.  A callback that switches to an SSL_CTX
 * with a different sid_ctx changes the connection's sid_ctx, but not the
 * session's.  With SSL_VERIFY_PEER set, resuming a ticket with no sid_ctx fails
 * the handshake, so the server must decide from the session's sid_ctx:
 *
 * idx 0, 2: the original context has a sid_ctx and the new one has none.  The
 *           ticket carries the original sid_ctx and resumes, so it must be
 *           issued.
 * idx 1, 3: the original context has no sid_ctx and the new one has one.  The
 *           ticket would carry an empty sid_ctx, so it must not be issued, and
 *           the next handshake must fall back to a full handshake.
 *
 * idx 0, 1 use TLS 1.3 tickets, idx 2, 3 TLS 1.2 tickets.
 */
static int test_tls13_ticket_sni_sid_ctx(int idx)
{
    static const unsigned char sid_ctx[] = "sid_ctx";
    int version = idx < 2 ? TLS1_3_VERSION : TLS1_2_VERSION;
    int issued = (idx & 1) == 0;
    SSL_CTX *c = NULL, *s = NULL, *vhost = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    unsigned int sid_ctx_len = 0;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               version, version, &s, &c, cert, pkey))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            version, version, &vhost, NULL, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_session_id_context(issued ? s : vhost,
            sid_ctx, sizeof(sid_ctx)))
        && TEST_true(SSL_CTX_set_tlsext_servername_callback(s, sni_switch_cb))
        && TEST_true(SSL_CTX_set_tlsext_servername_arg(s, vhost));
    if (test == 0)
        goto end;
    SSL_CTX_set_verify(s, SSL_VERIFY_PEER, NULL);

    test = TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(SSL_set_tlsext_host_name(initial.c.ssl, "vhost.example"))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_ptr_eq(SSL_get_SSL_CTX(initial.s.ssl), vhost)
        /* The session keeps the sid_ctx of the original context. */
        && TEST_ptr(SSL_SESSION_get0_id_context(SSL_get_session(initial.s.ssl),
            &sid_ctx_len))
        && TEST_uint_eq(sid_ctx_len, issued ? sizeof(sid_ctx) : 0)
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_int_eq(SSL_SESSION_has_ticket(sess), issued)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_tlsext_host_name(resumed.c.ssl, "vhost.example"))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_session_reused(resumed.c.ssl), issued);

end:
    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    SSL_CTX_free(vhost);
    return test;
}

static int sni_clear_verify_cb(SSL *ssl, int *alert, void *arg)
{
    SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
    return sni_switch_cb(ssl, alert, arg);
}

/*
 * The server looks up the session to resume before the servername callback
 * runs.  With SSL_VERIFY_PEER set and no sid_ctx at that point, resuming fails
 * the handshake, even if the callback clears SSL_VERIFY_PEER.  Such a session
 * must not be offered for resumption, and the next handshake must be a full
 * one:
 *
 * idx 0: TLS 1.3 tickets.
 * idx 1: as 0 with a HelloRetryRequest, where a second lookup follows the
 *        callback.
 * idx 2: TLS 1.2 tickets.
 * idx 3: the TLS 1.2 session cache.
 * idx 4: as 0 on an SSL reused after SSL_clear(), which keeps the verify mode
 *        that the callback set in the earlier handshake.
 *
 * TLS 1.3 sessions that do resume must still be offered:
 *
 * idx 5: as 1 with a sid_ctx in the original context.
 * idx 6: SSL_VERIFY_PEER is cleared on both server SSLs before the handshake.
 */
static int test_tls13_ticket_sni_clear_verify(int idx)
{
    static const unsigned char sid_ctx[] = "sid_ctx";
    int version = idx == 2 || idx == 3 ? TLS1_2_VERSION : TLS1_3_VERSION;
    int hrr = idx == 1 || idx == 5;
    int resumes = idx >= 5;
    SSL_CTX *c = NULL, *s = NULL, *vhost = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               version, version, &s, &c, cert, pkey))
        && TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
            version, version, &vhost, NULL, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(SSL_CTX_set_tlsext_servername_callback(s, sni_clear_verify_cb))
        && TEST_true(SSL_CTX_set_tlsext_servername_arg(s, vhost));
    if (test == 0)
        goto end;
    SSL_CTX_set_verify(s, SSL_VERIFY_PEER, NULL);
    if (idx == 3) {
        SSL_CTX_set_options(s, SSL_OP_NO_TICKET);
        SSL_CTX_set_session_cache_mode(s, SSL_SESS_CACHE_SERVER);
    }

    test = (!hrr
               || (TEST_true(SSL_CTX_set1_groups_list(c, "P-256:P-384"))
                   && TEST_true(SSL_CTX_set1_groups_list(s, "P-384"))))
        && (idx != 5
            || TEST_true(SSL_CTX_set_session_id_context(s, sid_ctx, sizeof(sid_ctx))))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(tls_channel_init(c, s, &resumed));
    if (test == 0)
        goto end;
    if (idx == 6) {
        SSL_set_verify(initial.s.ssl, SSL_VERIFY_NONE, NULL);
        SSL_set_verify(resumed.s.ssl, SSL_VERIFY_NONE, NULL);
    }

    test = (idx != 4
               || (TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
                   && TEST_true(SSL_clear(initial.s.ssl))
                   && TEST_true(SSL_clear(initial.c.ssl))))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, 0))
        && TEST_int_eq(SSL_CONNECTION_FROM_SSL_ONLY(initial.s.ssl)->hello_retry_request,
            hrr ? SSL_HRR_COMPLETE : SSL_HRR_NONE)
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, 0))
        && TEST_int_eq(SSL_session_reused(resumed.c.ssl), resumes)
        && TEST_int_eq(SSL_SESSION_has_ticket(sess), resumes);

end:
    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    SSL_CTX_free(vhost);
    return test;
}

/*
 * A client psk_use_session callback that returns a session with no master key
 * must be rejected (SSL_ERROR_SSL), not used to build a binder from an empty
 * secret.
 */
static int test_tls13_external_psk_no_master_key(void)
{
    const unsigned char m[] = "message";
    size_t w = 0;
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &conn))
        && TEST_true((SSL_set_psk_use_session_callback(conn.c.ssl,
                          nomasterkey_psk_use_cb),
            1))
        && TEST_false(SSL_write_early_data(conn.c.ssl, m, sizeof(m), &w))
        && TEST_int_eq(SSL_get_error(conn.c.ssl, 0), SSL_ERROR_SSL);

    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * A server psk_find_session callback whose result is chosen by badsess_kind,
 * to exercise the server-side vetting in tls_parse_ctos_psk():
 *   0: a TLS 1.3 session with no ciphersuite -- its NULL cipher must not be
 *      dereferenced (rejected by the guard);
 *   1: a valid TLS 1.3 cipher but a foreign (TLS 1.2) protocol version --
 *      rejected downstream by ssl_get_prev_session(), not by the guard;
 *   2: a well-formed TLS 1.3 session -- the positive control, which resumes;
 *   3: a TLS 1.2 ciphersuite (matching SHA-256 digest) tagged with a TLS 1.3
 *      version -- slips past the version and digest checks, so only the guard's
 *      min_tls test rejects it.
 * Every kind but the control (2) must be ignored, falling back to a full
 * (certificate) handshake rather than crashing or resuming.
 */
static int badsess_kind = 0;

static int badsess_psk_find_cb(SSL *ssl, const unsigned char *id, size_t idlen,
    SSL_SESSION **sess)
{
    static const unsigned char tls13_aes128gcmsha256_id[] = { 0x13, 0x01 };
    SSL_SESSION *ns;

    if (idlen != sizeof(ext_psk_id) || memcmp(id, ext_psk_id, idlen) != 0) {
        *sess = NULL;
        return 1;
    }
    if ((ns = SSL_SESSION_new()) == NULL
        || !SSL_SESSION_set1_master_key(ns, ext_psk_key, sizeof(ext_psk_key))) {
        SSL_SESSION_free(ns);
        return 0;
    }
    if (badsess_kind == 0) {
        /* TLS 1.3 version but no ciphersuite. */
        if (!SSL_SESSION_set_protocol_version(ns, TLS1_3_VERSION)) {
            SSL_SESSION_free(ns);
            return 0;
        }
    } else if (badsess_kind == 3) {
        /*
         * A TLS 1.2 ciphersuite whose handshake digest (SHA-256) matches the
         * negotiated TLS 1.3 one, paired with a TLS 1.3 version. This slips
         * past ssl_get_prev_session()'s version check and the digest-compat
         * check, and its binder even matches -- so only the min_tls guard
         * distinguishes it. It must be rejected.
         */
        static const unsigned char tls12_aes128gcmsha256_id[] = { 0x00, 0x9c };
        const SSL_CIPHER *c12 = SSL_CIPHER_find(ssl, tls12_aes128gcmsha256_id);

        if (c12 == NULL
            || !SSL_SESSION_set_cipher(ns, c12)
            || !SSL_SESSION_set_protocol_version(ns, TLS1_3_VERSION)) {
            SSL_SESSION_free(ns);
            return 0;
        }
    } else {
        /*
         * A valid TLS 1.3 cipher, paired with either a foreign (TLS 1.2)
         * protocol version (kind 1, must be rejected) or the correct one
         * (kind 2, the positive control that must resume).
         */
        const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, tls13_aes128gcmsha256_id);
        int version = badsess_kind == 1 ? TLS1_2_VERSION : TLS1_3_VERSION;

        if (cipher == NULL
            || !SSL_SESSION_set_cipher(ns, cipher)
            || !SSL_SESSION_set_protocol_version(ns, version)) {
            SSL_SESSION_free(ns);
            return 0;
        }
    }
    *sess = ns;
    return 1;
}

/*
 * The client offers a well-formed external PSK; the server's find_session
 * callback resolves it to a malformed session (see badsess_psk_find_cb). The
 * server must reject the PSK and complete a full handshake (not resume, not
 * crash).
 */
static int test_tls13_psk_bad_server_session(int idx)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel conn = { .c.ssl = NULL, .s.ssl = NULL };
    int test;

    badsess_kind = idx;
    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
               TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
               &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_ciphersuites(s, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256"))
        && TEST_true(tls_channel_init(c, s, &conn))
        && TEST_true((SSL_set_psk_use_session_callback(conn.c.ssl,
                          ext_psk_use_cb),
            1))
        && TEST_true((SSL_set_psk_find_session_callback(conn.s.ssl,
                          badsess_psk_find_cb),
            1))
        && TEST_true(create_ssl_connection(conn.s.ssl, conn.c.ssl,
            SSL_ERROR_NONE))
        /* Only the well-formed control (idx 2) resumes; the rest fall back. */
        && TEST_int_eq(SSL_session_reused(conn.c.ssl), idx == 2);

    tls_channel_fini(&conn);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/* RFC 9846 4.7.1: the upper bound on ticket_lifetime (7 days) */
#define ONE_WEEK_SEC 604800

/*
 * Encode a session with i2d_SSL_SESSION() and decode it again, as an
 * application backed by an external session cache would.
 */
static SSL_SESSION *session_der_roundtrip(SSL_SESSION *in)
{
    unsigned char *der = NULL, *p;
    const unsigned char *q;
    SSL_SESSION *out = NULL;
    int len = i2d_SSL_SESSION(in, NULL);

    if (len <= 0 || (der = OPENSSL_malloc(len)) == NULL)
        return NULL;
    p = der;
    if (i2d_SSL_SESSION(in, &p) == len) {
        q = der;
        out = d2i_SSL_SESSION(NULL, &q, len);
    }
    OPENSSL_free(der);
    return out;
}

/*
 * Feed a NewSessionTicket message body with the given ticket_lifetime to the
 * client side of a connected channel, emulating a server that OpenSSL cannot
 * be configured to be (a lifetime above 7 days, or a stateless ticket with a
 * lifetime of zero). A non-zero |max_early_data| makes the ticket 0-RTT
 * capable, as a server with SSL_CTX_set_max_early_data() would.
 */
static int inject_new_session_ticket(SSL *ssl, uint32_t lifetime,
    uint32_t max_early_data)
{
    SSL_CONNECTION *sc = NULL;
    unsigned char body[128], nonce[8], tick[32];
    WPACKET wpkt;
    PACKET pkt;
    size_t written = 0;

    memset(nonce, 0xff, sizeof(nonce));
    memset(tick, 0xaa, sizeof(tick));

    return TEST_true(WPACKET_init_static_len(&wpkt, body, sizeof(body), 0))
        && TEST_true(WPACKET_put_bytes_u32(&wpkt, lifetime))
        && TEST_true(WPACKET_put_bytes_u32(&wpkt, 0))
        && TEST_true(WPACKET_sub_memcpy_u8(&wpkt, nonce, sizeof(nonce)))
        && TEST_true(WPACKET_sub_memcpy_u16(&wpkt, tick, sizeof(tick)))
        && TEST_true(WPACKET_start_sub_packet_u16(&wpkt))
        /* A non-zero max_early_data adds an early_data extension (RFC 9846 4.7.1) */
        && (max_early_data == 0
            || (TEST_true(WPACKET_put_bytes_u16(&wpkt, TLSEXT_TYPE_early_data))
                && TEST_true(WPACKET_start_sub_packet_u16(&wpkt))
                && TEST_true(WPACKET_put_bytes_u32(&wpkt, max_early_data))
                && TEST_true(WPACKET_close(&wpkt))))
        && TEST_true(WPACKET_close(&wpkt))
        && TEST_true(WPACKET_get_total_written(&wpkt, &written))
        && TEST_true(WPACKET_finish(&wpkt))
        && TEST_ptr(sc = SSL_CONNECTION_FROM_SSL(ssl))
        && TEST_true(PACKET_buf_init(&pkt, body, written))
        && TEST_int_eq(tls_process_new_session_ticket(sc, &pkt),
            MSG_PROCESS_FINISHED_READING);
}

/*
 * RFC 9846 4.7.1: Servers MUST NOT use any value greater than 604800 seconds
 * (7 days). Clients MUST NOT use tickets for longer than 7 days after
 * issuance, regardless of the ticket_lifetime.
 *
 * A lifetime received from the wire is capped at 7 days in the stored session
 * and the capped value survives a DER round trip. Exactly 7 days is kept as is
 * (idx 0); one second more (idx 1) and the largest encodable value (idx 2) are
 * both reduced to 7 days.
 */
static int test_tls13_ticket_lifetime_cap(int idx)
{
    static const uint32_t wire[] = { ONE_WEEK_SEC, ONE_WEEK_SEC + 1, UINT32_MAX };
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel ch = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL, *rt = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &ch))
        && TEST_true(create_ssl_connection(ch.s.ssl, ch.c.ssl, SSL_ERROR_NONE))
        && TEST_true(inject_new_session_ticket(ch.c.ssl, wire[idx], 0))
        && TEST_ptr(sess = SSL_get1_session(ch.c.ssl))
        && TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(sess), ONE_WEEK_SEC)
        && TEST_ptr(rt = session_der_roundtrip(sess))
        && TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(rt), ONE_WEEK_SEC);

    SSL_SESSION_free(sess);
    SSL_SESSION_free(rt);
    tls_channel_fini(&ch);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * The cap applied when a NewSessionTicket is parsed does not reach sessions
 * that enter the process through d2i_SSL_SESSION(): an external cache, or a
 * client built before the cap existed, can hand back a session whose stored
 * lifetime exceeds 7 days. The 7 day limit therefore has to be enforced when
 * deciding whether to offer the ticket as well.
 *
 * Emulate such a session by overwriting the stored lifetime hint before the
 * DER round trip and by backdating the decoded session, then check that a
 * ticket aged beyond 7 days is not offered (idx 0) while the same ticket aged
 * a little less than 7 days still is (idx 1).
 */
static int test_tls13_ticket_lifetime_bound_offer(int idx)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL, *rt = NULL;
    const unsigned long hint = ONE_WEEK_SEC + 3600;
    const time_t age = idx == 0 ? ONE_WEEK_SEC + 1800 : ONE_WEEK_SEC - 3600;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        /* The server side must not be the one refusing the old ticket */
        && TEST_long_gt(SSL_CTX_set_timeout(s, 2 * ONE_WEEK_SEC), 0)
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl));
    if (!test)
        goto end;

    /* What an external cache written without the cap would hand back */
    sess->ext.tick_lifetime_hint = hint;

    test = TEST_ptr(rt = session_der_roundtrip(sess))
        && TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(rt), hint)
        && TEST_time_t_gt(SSL_SESSION_set_time_ex(rt, time(NULL) - age), 0)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, rt))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, idx == 0 ? 0 : 1)
        && TEST_int_eq(SSL_session_reused(resumed.c.ssl), idx == 0 ? 0 : 1)
        && TEST_int_eq(SSL_session_reused(resumed.s.ssl), idx == 0 ? 0 : 1);

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(rt);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/* Ticket generation callback that makes the server advertise a zero lifetime */
static int zero_lifetime_gen_cb(SSL *ssl, void *arg)
{
    SSL_SESSION *sess = SSL_get_session(ssl);

    return sess != NULL && SSL_SESSION_set_timeout(sess, 0) == 1;
}

/*
 * RFC 9846 4.7.1: The value of zero indicates that the ticket should be
 * discarded immediately.
 *
 * A ticket received with a zero lifetime must not be offered on a subsequent
 * connection, whether it came from a real (stateful) server whose session
 * timeout is zero (idx 0) or from a NewSessionTicket message injected into
 * the client (idx 1). The connection that would have resumed completes as a
 * full handshake instead.
 */
static int test_tls13_ticket_lifetime_zero(int idx)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(ticket_enable(c));
    if (test && idx == 0) {
        SSL_CTX_set_options(s, SSL_OP_NO_TICKET);
        SSL_CTX_set_session_cache_mode(s, SSL_SESS_CACHE_SERVER);
        test = TEST_true(SSL_CTX_set_session_ticket_cb(s, zero_lifetime_gen_cb,
            NULL, NULL));
    } else if (test) {
        test = TEST_true(ticket_enable(s));
    }
    test = test
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && (idx == 0 || TEST_true(inject_new_session_ticket(initial.c.ssl, 0, 0)))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(sess), 0)
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, sess))
        && TEST_true(create_ssl_connection(resumed.s.ssl, resumed.c.ssl, SSL_ERROR_NONE))
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 0)
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_false(SSL_session_reused(resumed.s.ssl));

    SSL_SESSION_free(sess);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

/*
 * tls13_check_tick_lifetime_hint() also gates the early_data extension, through
 * tls13_check_resumption_psk(). A 0-RTT capable ticket that is unusable because
 * of the 7 day bound or a zero lifetime must therefore neither be offered as a
 * PSK nor have early data advertised: the client's SSL_write_early_data()
 * completes a full handshake behind the scenes and reports the early data as
 * rejected, and the server never sees an early_data extension.
 *
 * idx 0: stored lifetime above 7 days (external cache), ticket aged beyond
 *        7 days but still within the stored lifetime
 * idx 1: zero lifetime ticket, as received from the wire
 * idx 2: zero lifetime ticket after a DER round trip, where the zero hint is
 *        omitted from the encoding
 */
static int test_tls13_ticket_lifetime_suppress_early_data(int idx)
{
    SSL_CTX *c = NULL, *s = NULL;
    struct tls13_channel initial = { .c.ssl = NULL, .s.ssl = NULL };
    struct tls13_channel resumed = { .c.ssl = NULL, .s.ssl = NULL };
    SSL_SESSION *sess = NULL, *rt = NULL, *use;
    int test;

    test = TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), TLS_client_method(),
               TLS1_3_VERSION, TLS1_3_VERSION, &s, &c, cert, pkey))
        && TEST_true(set_ctx_callbacks(c, s))
        && TEST_true(SSL_CTX_set_max_early_data(s, SSL3_RT_MAX_PLAIN_LENGTH))
        /* The server side must not be the one refusing the old ticket */
        && TEST_long_gt(SSL_CTX_set_timeout(s, 2 * ONE_WEEK_SEC), 0)
        && TEST_true(ticket_enable(s))
        && TEST_true(ticket_enable(c))
        && TEST_true(tls_channel_init(c, s, &initial))
        && TEST_true(create_ssl_connection(initial.s.ssl, initial.c.ssl, SSL_ERROR_NONE))
        && (idx == 0
            || TEST_true(inject_new_session_ticket(initial.c.ssl, 0,
                SSL3_RT_MAX_PLAIN_LENGTH)))
        && TEST_true(tls_shutdown(&initial))
        && TEST_ptr(sess = SSL_get1_session(initial.c.ssl))
        && TEST_uint_eq(SSL_SESSION_get_max_early_data(sess),
            SSL3_RT_MAX_PLAIN_LENGTH)
        && TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(sess),
            idx == 0 ? (unsigned long)ONE_WEEK_SEC : 0);
    if (!test)
        goto end;

    if (idx == 0) {
        /* What an external cache written without the cap would hand back */
        sess->ext.tick_lifetime_hint = ONE_WEEK_SEC + 3600;
        test = TEST_ptr(rt = session_der_roundtrip(sess))
            && TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(rt),
                ONE_WEEK_SEC + 3600)
            && TEST_time_t_gt(SSL_SESSION_set_time_ex(rt, time(NULL) - ONE_WEEK_SEC - 1800), 0);
    } else if (idx == 2) {
        test = TEST_ptr(rt = session_der_roundtrip(sess))
            && TEST_ulong_eq(SSL_SESSION_get_ticket_lifetime_hint(rt), 0)
            && TEST_uint_eq(SSL_SESSION_get_max_early_data(rt),
                SSL3_RT_MAX_PLAIN_LENGTH);
    }
    use = rt != NULL ? rt : sess;

    test = test
        && TEST_true(tls_channel_init(c, s, &resumed))
        && TEST_true(SSL_set_session(resumed.c.ssl, use))
        && TEST_true(tls_early_data_retry(&resumed))
        && TEST_int_eq(SSL_get_early_data_status(resumed.c.ssl), SSL_EARLY_DATA_REJECTED)
        && TEST_false(SSL_session_reused(resumed.c.ssl))
        && TEST_false(SSL_session_reused(resumed.s.ssl))
        && TEST_uint_eq(resumed.c.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_psk, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.s.stats.ch_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ch_has_psk_kex_modes, 1)
        && TEST_uint_eq(resumed.s.stats.ee_has_early_data, 0)
        && TEST_uint_eq(resumed.c.stats.ee_has_early_data, 0);

end:
    SSL_SESSION_free(sess);
    SSL_SESSION_free(rt);
    tls_channel_fini(&initial);
    tls_channel_fini(&resumed);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return test;
}

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(cert = test_get_argument(0))
        || !TEST_ptr(pkey = test_get_argument(1)))
        return 0;

    stats_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    ADD_TEST(test_tls12_ticket_enable);
    ADD_TEST(test_tls12_ticket_disable_server);
    ADD_TEST(test_tls13_ticket_ciphersuite_mismatch);
    ADD_TEST(test_tls13_ticket_enable);
    ADD_TEST(test_tls13_ticket_initial_set_num_tickets_zero);
    ADD_TEST(test_tls13_ticket_resumed_set_num_tickets_zero);
    ADD_TEST(test_tls13_ticket_disable_server);
    ADD_TEST(test_tls13_ticket_no_decrypt);
    ADD_TEST(test_tls13_ticket_alpn_cleared);
    ADD_TEST(test_tls13_ticket_alpn_mismatch_reject_early_data);
    ADD_TEST(test_tls13_ticket_cipher_mismatch_reject_early_data);
    ADD_TEST(test_tls13_ticket_early_data_accepted);
    ADD_TEST(test_tls13_ticket_client_age_mismatch_reject_early_data_retry);
    ADD_TEST(test_tls13_ticket_client_age_mismatch_reject_early_data_outer);
    ADD_TEST(test_tls13_ticket_server_age_mismatch_reject_early_data);
    ADD_TEST(test_tls13_aged_ticket_external_psk_early_data);
    ADD_TEST(test_tls13_external_psk_sid_ctx_not_shared);
    ADD_TEST(test_tls13_ticket_cipher_mismatch_suppress_early_data);
    ADD_ALL_TESTS(test_tls13_suppressed_early_data_read_interleave, 2);
    ADD_TEST(test_tls13_ticket_alpn_mismatch_suppress_early_data);
    ADD_TEST(test_tls13_ticket_cipher_retire_external_psk_early_data);
    ADD_TEST(test_tls13_ticket_cipher_retire_full_handshake);
    ADD_TEST(test_tls13_tls12_session_external_psk_early_data);
    ADD_TEST(test_tls13_external_psk_digest_not_offered);
    ADD_TEST(test_tls13_external_psk_no_master_key);
    ADD_TEST(test_tls13_ticket_sni_session_ctx);
    ADD_ALL_TESTS(test_tls13_ticket_sni_sid_ctx, 4);
    ADD_ALL_TESTS(test_tls13_ticket_sni_clear_verify, 7);
    ADD_ALL_TESTS(test_tls13_ticket_unknown_late_cert, 2);
    ADD_ALL_TESTS(test_tls13_psk_unknown_identity_alert, 4);
    ADD_ALL_TESTS(test_tls13_psk_unknown_identity_callbacks, 3);
    ADD_TEST(test_tls13_psk_dropped_after_hrr);
#ifndef OPENSSL_NO_PSK
    ADD_ALL_TESTS(test_tls13_psk_cb_switches_ctx, 4);
#else
    ADD_ALL_TESTS(test_tls13_psk_cb_switches_ctx, 2);
#endif
    ADD_ALL_TESTS(test_tls13_psk_cb_switches_custom_exts, 2);
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    ADD_ALL_TESTS(test_tls13_suppress_early_data_want_write, 2);
#endif
    ADD_ALL_TESTS(test_tls13_psk_bad_server_session, 4);
    ADD_ALL_TESTS(test_tls13_ticket_lifetime_cap, 3);
    ADD_ALL_TESTS(test_tls13_ticket_lifetime_bound_offer, 2);
    ADD_ALL_TESTS(test_tls13_ticket_lifetime_zero, 2);
    ADD_ALL_TESTS(test_tls13_ticket_lifetime_suppress_early_data, 3);

    return 1;
}
