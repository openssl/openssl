/*
 * Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright Siemens AG 2020
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/http.h>
#include <openssl/httperr.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <limits.h>
#include <string.h>

#include "testutil.h"

#define HTTP_STATUS_CODE_OK 200
#define HTTP_STATUS_CODES_FATAL_ERROR 399
#define HTTP_STATUS_CODES_NONFATAL_ERROR 400

static const ASN1_ITEM *x509_it = NULL;
static X509 *x509 = NULL;
#define RPATH "/path"

typedef struct {
    BIO *out;
    const char *content_type;
    const char *txt;
    char version;
    int keep_alive;
} server_args;

/*-
 * Pretty trivial HTTP mock server:
 * For POST, copy request headers+body from mem BIO |in| as response to |out|.
 * For GET, redirect to RPATH unless already there, else use |content_type| and
 * respond with |txt| if not NULL, else with |rsp| of ASN1 type |it|.
 * Take the status code suggsted by the client via special prefix of the path.
 * On fatal status, respond with empty content.
 * Response hdr has HTTP version 1.|version| and |keep_alive| (unless implicit).
 */
static int mock_http_server(BIO *in, BIO *out, char version, int keep_alive,
    const char *content_type, const char *txt,
    ASN1_VALUE *rsp, const ASN1_ITEM *it)
{
    const char *req, *path;
    long count = BIO_get_mem_data(in, (unsigned char **)&req);
    const char *hdr = (char *)req, *suggested_status;
    char status[4] = "200";
    int len;
    int is_get = count >= 4 && CHECK_AND_SKIP_PREFIX(hdr, "GET ");

    /* first line should contain "(GET|POST) (/<suggested status>)?/<path> HTTP/1.x" */
    if (!is_get
        && !(TEST_true(count >= 5 && CHECK_AND_SKIP_PREFIX(hdr, "POST "))))
        return 0;

    /* get any status code string to be returned suggested by test client */
    if (*hdr == '/') {
        suggested_status = ++hdr;
        while (*hdr >= '0' && *hdr <= '9')
            hdr++;
        if (hdr == suggested_status + sizeof(status) - 1)
            strncpy(status, suggested_status, sizeof(status) - 1);
        else
            hdr = suggested_status - 1;
    }

    path = hdr;
    hdr = strchr(hdr, ' ');
    if (hdr == NULL)
        return 0;
    len = (int)strlen("HTTP/1.");
    if (!TEST_strn_eq(++hdr, "HTTP/1.", len))
        return 0;
    hdr += len;
    /* check for HTTP version 1.0 .. 1.1 */
    if (!TEST_char_le('0', *hdr) || !TEST_char_le(*hdr++, '1'))
        return 0;
    if (!TEST_char_eq(*hdr++, '\r') || !TEST_char_eq(*hdr++, '\n'))
        return 0;

    count -= (long)(hdr - req);
    if (count < 0 || out == NULL)
        return 0;

    if (!HAS_PREFIX(path, RPATH)) {
        if (!is_get)
            return 0;
        return BIO_printf(out, "HTTP/1.%c 301 Moved Permanently\r\n"
                               "Location: %s\r\n\r\n",
                   version, RPATH)
            > 0; /* same server */
    }
    if (BIO_printf(out, "HTTP/1.%c %s %s\r\n", version, status,
            /* mock some reason string: */
            strcmp(status, "200") == 0 ? "OK" : strcmp(status, "400") >= 0 ? "error"
                                                                           : "fatal")
        <= 0)
        return 0;
    if ((version == '0') == keep_alive) /* otherwise, default */
        if (BIO_printf(out, "Connection: %s\r\n",
                version == '0' ? "keep-alive" : "close")
            <= 0)
            return 0;

    if (strcmp(status, "399") == 0) /* HTTP_STATUS_CODES_FATAL_ERROR */
        return BIO_puts(out, "\r\n") == 2; /* empty content */

    if (is_get) { /* construct new header and body */
        if (txt != NULL)
            len = (int)strlen(txt);
        else if ((len = ASN1_item_i2d(rsp, NULL, it)) <= 0)
            return 0;
        if (BIO_printf(out, "Content-Type: %s\r\n"
                            "Content-Length: %d\r\n\r\n",
                content_type, len)
            <= 0)
            return 0;
        if (txt != NULL)
            return BIO_puts(out, txt);
        return ASN1_item_i2d_bio(it, out, rsp);
    } else { /* respond on POST request */
        if (CHECK_AND_SKIP_PREFIX(hdr, "Connection: ")) {
            /* skip req Connection header */
            hdr = strstr(hdr, "\r\n");
            if (hdr == NULL)
                return 0;
            hdr += 2;
        }
        /* echo remaining request header and body */
        return BIO_write(out, hdr, count) == count;
    }
}

static long http_bio_cb_ex(BIO *bio, int oper, const char *argp, size_t len,
    int cmd, long argl, int ret, size_t *processed)
{
    server_args *args = (server_args *)BIO_get_callback_arg(bio);

    if (oper == (BIO_CB_CTRL | BIO_CB_RETURN) && cmd == BIO_CTRL_FLUSH)
        ret = mock_http_server(bio, args->out, args->version, args->keep_alive,
            args->content_type, args->txt,
            (ASN1_VALUE *)x509, x509_it);
    return ret;
}

#define text1 "test\n"
#define text2 "more\n"
#define REAL_SERVER_URL "http://httpbin.org/"
#define DOCTYPE_HTML "<!DOCTYPE html>\n"

/* do_get > 1 used for testing redirection */
static int test_http_method(int do_get, int do_txt, int suggested_status)
{
    BIO *wbio = BIO_new(BIO_s_mem());
    BIO *rbio = BIO_new(BIO_s_mem());
    server_args mock_args = { NULL, NULL, NULL, '0', 0 };
    BIO *req, *rsp;
    char path[80];
    STACK_OF(CONF_VALUE) *headers = NULL;
    const char *content_type;
    int res = 0;
    int real_server = do_txt && 0; /* remove "&& 0" for using real server */

    snprintf(path, sizeof(path), "/%d%s", suggested_status,
        do_get > 1 ? "/will-be-redirected" : RPATH);
    if (do_txt) {
        content_type = "text/plain";
        req = BIO_new(BIO_s_mem());
        if (req == NULL
            || BIO_puts(req, text1) != sizeof(text1) - 1
            || BIO_puts(req, text2) != sizeof(text2) - 1) {
            BIO_free(req);
            req = NULL;
        }
        mock_args.txt = text1;
    } else {
        content_type = "application/x-x509-ca-cert";
        req = ASN1_item_i2d_mem_bio(x509_it, (ASN1_VALUE *)x509);
        mock_args.txt = NULL;
    }
    if (wbio == NULL || rbio == NULL || req == NULL)
        goto err;

    mock_args.out = rbio;
    mock_args.content_type = content_type;
    BIO_set_callback_ex(wbio, http_bio_cb_ex);
    BIO_set_callback_arg(wbio, (char *)&mock_args);

    rsp = do_get ? OSSL_HTTP_get(real_server ? REAL_SERVER_URL : path,
                       NULL /* proxy */, NULL /* no_proxy */,
                       real_server ? NULL : wbio,
                       real_server ? NULL : rbio,
                       NULL /* bio_update_fn */, NULL /* arg */,
                       0 /* buf_size */, headers,
                       real_server ? "text/html; charset=utf-8" : content_type,
                       !do_txt /* expect_asn1 */,
                       OSSL_HTTP_DEFAULT_MAX_RESP_LEN, 0 /* timeout */)
                 : OSSL_HTTP_transfer(NULL, NULL /* host */, NULL /* port */, path,
                       0 /* use_ssl */, NULL /* proxy */, NULL /* no_pr */,
                       wbio, rbio, NULL /* bio_fn */, NULL /* arg */,
                       0 /* buf_size */, headers, content_type,
                       req, content_type, !do_txt /* expect_asn1 */,
                       OSSL_HTTP_DEFAULT_MAX_RESP_LEN, 0 /* timeout */,
                       0 /* keep_alive */);
    if (!TEST_int_eq(suggested_status == HTTP_STATUS_CODES_FATAL_ERROR, rsp == NULL))
        goto err;
    if (suggested_status == HTTP_STATUS_CODES_FATAL_ERROR)
        res = 1;
    if (rsp != NULL) {
        if (do_get && real_server) {
            char rtext[sizeof(DOCTYPE_HTML)];

            res = TEST_int_eq(BIO_gets(rsp, rtext, sizeof(rtext)),
                      sizeof(DOCTYPE_HTML) - 1)
                && TEST_str_eq(rtext, DOCTYPE_HTML);
        } else if (do_txt) {
            char rtext[sizeof(text1) + 1 /* more space than needed */];

            res = TEST_int_eq(BIO_gets(rsp, rtext, sizeof(rtext)),
                      sizeof(text1) - 1)
                && TEST_str_eq(rtext, text1);
        } else {
            X509 *rcert = d2i_X509_bio(rsp, NULL);

            res = TEST_ptr(rcert) && TEST_int_eq(X509_cmp(x509, rcert), 0);
            X509_free(rcert);
        }
        BIO_free(rsp);
    }

err:
    BIO_free(req);
    BIO_free(wbio);
    BIO_free(rbio);
    sk_CONF_VALUE_pop_free(headers, X509V3_conf_free);
    return res;
}

static const struct {
    const char *url;
    const char *redirects[4];
    int success;
} redirect_tests[] = {
    { "https://server/start", { "http://server/end" }, 0 },
    { "https://server/start", { "/relative", "http://server/end" }, 0 },
    { "http://server/start",
        { "https://server/secure", "/relative", "http://server/end" }, 0 },
    { "http://server/start", { "/relative", "http://server/end" }, 1 },
    { "https://server/start", { "/relative", "https://server/end" }, 1 },
};

/* Replace each flushed request with the next response, using a single mem BIO. */
static long http_redirect_cb(BIO *bio, int oper, const char *argp, size_t len,
    int cmd, long argl, int ret, size_t *processed)
{
    const char *const *redirect = (const char *const *)BIO_get_callback_arg(bio);

    if (oper != (BIO_CB_CTRL | BIO_CB_RETURN))
        return ret;
    if (cmd == BIO_C_DO_STATE_MACHINE)
        return 1; /* mock a successful connection */
    if (cmd != BIO_CTRL_FLUSH)
        return ret;
    if (!TEST_int_eq(BIO_reset(bio), 1))
        return 0;
    if (*redirect != NULL) {
        BIO_set_callback_arg(bio, (char *)(redirect + 1));
        return BIO_printf(bio, "HTTP/1.0 302 Found\r\nLocation: %s\r\n\r\n",
                   *redirect)
            > 0;
    }
    return BIO_puts(bio, "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\n" text1) > 0;
}

/* The redirect policy uses the requested protocol; no actual TLS is needed. */
static BIO *http_noop_update(BIO *bio, void *arg, int connect, int detail)
{
    return bio;
}

static int test_http_redirect(int idx)
{
    BIO *bio = BIO_new(BIO_s_mem());
    BIO *rsp = NULL;
    char buf[sizeof(text1)];
    unsigned long err;
    int res = 0;

    if (!TEST_ptr(bio))
        goto end;
    BIO_set_callback_ex(bio, http_redirect_cb);
    BIO_set_callback_arg(bio, (char *)redirect_tests[idx].redirects);
    ERR_clear_error();
    rsp = OSSL_HTTP_get(redirect_tests[idx].url, NULL, NULL, bio, NULL,
        http_noop_update, NULL, 0, NULL, NULL, 0,
        OSSL_HTTP_DEFAULT_MAX_RESP_LEN, 0);
    if (redirect_tests[idx].success) {
        res = TEST_ptr(rsp)
            && TEST_int_eq(BIO_read(rsp, buf, sizeof(buf)), sizeof(text1) - 1)
            && TEST_mem_eq(buf, sizeof(text1) - 1, text1, sizeof(text1) - 1);
    } else {
        err = ERR_peek_last_error();
        res = TEST_ptr_null(rsp)
            && TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_HTTP)
            && TEST_int_eq(ERR_GET_REASON(err), HTTP_R_REDIRECTION_FROM_HTTPS_TO_HTTP);
    }

end:
    BIO_free(rsp);
    BIO_free(bio);
    ERR_clear_error();
    return res;
}

static const struct {
    const char *url;
    const char *redirect;
    const char *second_redirect;
    int expect_sensitive_headers;
} redirect_header_tests[] = {
    { "https://server/start", "/relative", NULL, 1 },
    { "https://server/start", "https://SERVER:443/end", NULL, 1 },
    { "https://server/start", "https://other/end", NULL, 0 },
    { "https://server/start", "https://server:444/end", NULL, 0 },
    { "http://server/start", "https://server/end", NULL, 0 },
    { "https://server/start", "https://other/middle",
        "https://server/end", 0 },
};

typedef struct {
    const char *redirect;
    const char *second_redirect;
    int request_count;
    int expect_sensitive_headers;
    int requests_ok;
} redirect_header_args;

static int request_contains(const char *request, long request_len,
    const char *text)
{
    size_t i, text_len = strlen(text);

    for (i = 0; i + text_len <= (size_t)request_len; i++)
        if (memcmp(request + i, text, text_len) == 0)
            return 1;
    return 0;
}

static int check_redirect_headers(BIO *bio, int expect_sensitive_headers)
{
    const char *request;
    long request_len = BIO_get_mem_data(bio, (char **)&request);

    return TEST_long_ge(request_len, 0)
        && TEST_int_eq(request_contains(request, request_len,
                           "authorization: secret\r\n"),
            expect_sensitive_headers)
        && TEST_int_eq(request_contains(request, request_len,
                           "Cookie: secret\r\n"),
            expect_sensitive_headers)
        && TEST_int_eq(request_contains(request, request_len,
                           "PROXY-AUTHORIZATION: secret\r\n"),
            expect_sensitive_headers)
        && TEST_true(request_contains(request, request_len,
            "X-Test: value\r\n"));
}

static long http_redirect_header_cb(BIO *bio, int oper, const char *argp,
    size_t len, int cmd, long argl, int ret, size_t *processed)
{
    redirect_header_args *args = (redirect_header_args *)BIO_get_callback_arg(bio);
    int expect_sensitive_headers;

    if (oper != (BIO_CB_CTRL | BIO_CB_RETURN))
        return ret;
    if (cmd == BIO_C_DO_STATE_MACHINE)
        return 1;
    if (cmd != BIO_CTRL_FLUSH)
        return ret;

    expect_sensitive_headers = args->request_count == 0
        || args->expect_sensitive_headers;
    args->requests_ok &= check_redirect_headers(bio, expect_sensitive_headers);
    if (!TEST_int_eq(BIO_reset(bio), 1))
        return 0;
    if (args->request_count++ == 0)
        return BIO_printf(bio, "HTTP/1.0 302 Found\r\nLocation: %s\r\n\r\n",
                   args->redirect)
            > 0;
    if (args->request_count == 2 && args->second_redirect != NULL)
        return BIO_printf(bio, "HTTP/1.0 302 Found\r\nLocation: %s\r\n\r\n",
                   args->second_redirect)
            > 0;
    return BIO_puts(bio, "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\n" text1) > 0;
}

static int test_http_redirect_headers(int idx)
{
    BIO *bio = BIO_new(BIO_s_mem());
    BIO *rsp = NULL;
    STACK_OF(CONF_VALUE) *headers = NULL;
    redirect_header_args args = { redirect_header_tests[idx].redirect,
        redirect_header_tests[idx].second_redirect, 0,
        redirect_header_tests[idx].expect_sensitive_headers, 1 };
    char buf[sizeof(text1)];
    int expected_requests = args.second_redirect == NULL ? 2 : 3;
    int res = 0;

    if (!TEST_ptr(bio)
        || !TEST_true(X509V3_add_value("authorization", "secret", &headers))
        || !TEST_true(X509V3_add_value("Cookie", "secret", &headers))
        || !TEST_true(X509V3_add_value("PROXY-AUTHORIZATION", "secret", &headers))
        || !TEST_true(X509V3_add_value("X-Test", "value", &headers)))
        goto end;

    BIO_set_callback_ex(bio, http_redirect_header_cb);
    BIO_set_callback_arg(bio, (char *)&args);
    rsp = OSSL_HTTP_get(redirect_header_tests[idx].url, NULL, NULL, bio, NULL,
        http_noop_update, NULL, 0, headers, NULL, 0,
        OSSL_HTTP_DEFAULT_MAX_RESP_LEN, 0);
    res = TEST_ptr(rsp) && TEST_int_eq(args.request_count, expected_requests)
        && TEST_true(args.requests_ok)
        && TEST_int_eq(BIO_read(rsp, buf, sizeof(buf)), sizeof(text1) - 1)
        && TEST_mem_eq(buf, sizeof(text1) - 1, text1, sizeof(text1) - 1);

end:
    BIO_free(rsp);
    BIO_free(bio);
    sk_CONF_VALUE_pop_free(headers, X509V3_conf_free);
    return res;
}

static int test_http_keep_alive(char version, int keep_alive, int kept_alive)
{
    BIO *wbio = BIO_new(BIO_s_mem());
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *rsp;
    const char *const content_type = "application/x-x509-ca-cert";
    server_args mock_args = { NULL, NULL, NULL, '0', 0 };
    OSSL_HTTP_REQ_CTX *rctx = NULL;
    int i, res = 0;

    if (wbio == NULL || rbio == NULL)
        goto err;
    mock_args.out = rbio;
    mock_args.content_type = content_type;
    mock_args.version = version;
    mock_args.keep_alive = kept_alive;
    BIO_set_callback_ex(wbio, http_bio_cb_ex);
    BIO_set_callback_arg(wbio, (char *)&mock_args);

    for (res = 1, i = 1; res && i <= 2; i++) {
        rsp = OSSL_HTTP_transfer(&rctx, NULL /* server */, NULL /* port */,
            RPATH, 0 /* use_ssl */,
            NULL /* proxy */, NULL /* no_proxy */,
            wbio, rbio, NULL /* bio_update_fn */, NULL,
            0 /* buf_size */, NULL /* headers */,
            NULL /* content_type */, NULL /* req => GET */,
            content_type, 0 /* ASN.1 not expected */,
            0 /* max_resp_len */, 0 /* timeout */,
            keep_alive);
        if (keep_alive == 2 && kept_alive == 0)
            res = res && TEST_ptr_null(rsp)
                && TEST_int_eq(OSSL_HTTP_is_alive(rctx), 0);
        else
            res = res && TEST_ptr(rsp)
                && TEST_int_eq(OSSL_HTTP_is_alive(rctx), keep_alive > 0);
        BIO_free(rsp);
        (void)BIO_reset(rbio); /* discard response contents */
        keep_alive = 0;
    }
    OSSL_HTTP_close(rctx, res);

err:
    BIO_free(wbio);
    BIO_free(rbio);
    return res;
}

static int test_http_url_invalid(const char *url);

static int test_http_url_frag_ok(const char *url, int exp_ssl, const char *exp_host,
    const char *exp_port, const char *exp_path, const char *exp_frag)
{
    char *user, *host, *port, *path, *query, *frag;
    int exp_num, num, ssl;
    int res;

    if (!TEST_int_eq(sscanf(exp_port, "%d", &exp_num), 1))
        return 0;
    res = TEST_true(OSSL_HTTP_parse_url(url, &ssl, &user, &host, &port, &num,
              &path, &query, &frag))
        && TEST_str_eq(host, exp_host)
        && TEST_str_eq(port, exp_port)
        && TEST_int_eq(num, exp_num)
        && TEST_str_eq(path, exp_path)
        && TEST_int_eq(ssl, exp_ssl);
    if (res && *user != '\0')
        res = TEST_str_eq(user, "user:pass");
    if (res)
        res = TEST_str_eq(frag, exp_frag);
    if (res && *query != '\0')
        res = TEST_str_eq(query, "q");
    OPENSSL_free(user);
    OPENSSL_free(host);
    OPENSSL_free(port);
    OPENSSL_free(path);
    OPENSSL_free(query);
    OPENSSL_free(frag);
    return res;
}

static int test_http_url_ok(const char *url, int exp_ssl, const char *exp_host,
    const char *exp_port, const char *exp_path)
{
    return test_http_url_frag_ok(url, exp_ssl, exp_host, exp_port, exp_path, "");
}

static int test_http_url_path_query_ok(const char *url, const char *exp_path_qu)
{
    char *host, *path;
    int res;

    res = TEST_true(OSSL_HTTP_parse_url(url, NULL, NULL, &host, NULL, NULL,
              &path, NULL, NULL))
        && TEST_str_eq(host, "host")
        && TEST_str_eq(path, exp_path_qu);
    OPENSSL_free(host);
    OPENSSL_free(path);
    return res;
}

static int test_http_url_host_ok(const char *url, const char *exp_host)
{
    char *host;
    int res;

    res = TEST_true(OSSL_HTTP_parse_url(url, NULL, NULL, &host, NULL, NULL,
              NULL, NULL, NULL))
        && TEST_str_eq(host, exp_host);
    OPENSSL_free(host);
    return res;
}

static int test_http_url_dns(void)
{
    return test_http_url_ok("host:65535/path", 0, "host", "65535", "/path");
}

static int test_http_url_ip(void)
{
    return test_http_url_ok("1.2.3.4:5678//blahblablah", 0, "1.2.3.4", "5678", "//blahblablah");
}

static int test_http_url_timestamp(void)
{
    return test_http_url_ok("host/p/2017-01-03T00:00:00", 0, "host", "80",
               "/p/2017-01-03T00:00:00")
        && test_http_url_ok("http://host/p/2017-01-03T00:00:00", 0, "host",
            "80", "/p/2017-01-03T00:00:00")
        && test_http_url_ok("https://host/p/2017-01-03T00:00:00", 1, "host",
            "443", "/p/2017-01-03T00:00:00");
}

static int test_http_url_path_query(void)
{
    return test_http_url_path_query_ok("http://usr@host:1/p?q=x#frag", "/p?q=x")
        && test_http_url_path_query_ok("http://host?query#frag", "/?query")
        && test_http_url_path_query_ok("http://host:9999#frag", "/");
}

static int test_http_url_userinfo_query_fragment(void)
{
    return test_http_url_frag_ok("user:pass@host/p?q#fr", 0, "host", "80", "/p", "fr")
        && test_http_url_frag_ok("host.example.org/some/path#://not-a-scheme/not.a.host:404", 0,
            "host.example.org", "80", "/some/path", "://not-a-scheme/not.a.host:404");
}

static int test_http_url_at_sign_outside_authority(void)
{
    return test_http_url_host_ok("http://host/p@attacker.test", "host")
        && test_http_url_host_ok("http://host/p?q=@attacker.test", "host")
        && test_http_url_host_ok("http://host/p?q#fr@attacker.test", "host");
}

static int test_http_url_ipv4(void)
{
    return test_http_url_ok("https://1.2.3.4/p/q", 1, "1.2.3.4", "443", "/p/q");
}

static int test_http_url_ipv6(void)
{
    return test_http_url_ok("http://[FF01::101]:6", 0, "[FF01::101]", "6", "/")
        && test_http_url_invalid("http://[FF01::101/path]");
}

static int test_http_url_invalid(const char *url)
{
    char *host = "1", *port = "1", *path = "1";
    int num = 1, ssl = 1;
    int res;

    res = TEST_false(OSSL_HTTP_parse_url(url, &ssl, NULL, &host, &port, &num,
              &path, NULL, NULL))
        && TEST_ptr_null(host)
        && TEST_ptr_null(port)
        && TEST_ptr_null(path);
    if (!res) {
        OPENSSL_free(host);
        OPENSSL_free(port);
        OPENSSL_free(path);
    }
    return res;
}

static int test_http_url_invalid_prefix(void)
{
    return test_http_url_invalid("htttps://1.2.3.4:65535/pkix");
}

static int test_http_url_invalid_port(void)
{
    return test_http_url_invalid("https://1.2.3.4:65536/pkix")
        && test_http_url_invalid("https://1.2.3.4:");
}

static int test_http_url_invalid_path(void)
{
    return test_http_url_invalid("https://[FF01::101]pkix");
}

static int test_http_crlf_rejected(void)
{
    BIO *wbio = BIO_new(BIO_s_mem());
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *req = BIO_new(BIO_s_mem());
    BIO *proxy_bio = BIO_new(BIO_s_mem());
    OSSL_HTTP_REQ_CTX *rctx = NULL;
    int res = 0;

    if (!TEST_ptr(wbio)
        || !TEST_ptr(rbio)
        || !TEST_ptr(req)
        || !TEST_ptr(proxy_bio)
        || !TEST_int_eq(BIO_puts(req, "x"), 1)
        || !TEST_ptr(rctx = OSSL_HTTP_REQ_CTX_new(wbio, rbio, 0)))
        goto err;

    ERR_clear_error();
    res = TEST_false(OSSL_HTTP_REQ_CTX_set_request_line(rctx, 0 /* GET */,
              NULL, NULL, "/path\r\nInjected: value"))
        && TEST_false(OSSL_HTTP_REQ_CTX_set_request_line(rctx, 0 /* GET */,
            "server\r\nInjected: value", "80", RPATH))
        && TEST_false(OSSL_HTTP_REQ_CTX_set_request_line(rctx, 0 /* GET */,
            "server", "80\r\nInjected: value", RPATH))
        && TEST_true(OSSL_HTTP_REQ_CTX_set_request_line(rctx, 0 /* GET */,
            NULL, NULL, RPATH))
        && TEST_false(OSSL_HTTP_REQ_CTX_add1_header(rctx,
            "X-Test\r\nInjected", "value"))
        && TEST_false(OSSL_HTTP_REQ_CTX_add1_header(rctx,
            "X-Test", "value\r\nInjected: value"))
        && TEST_false(OSSL_HTTP_set1_request(rctx, RPATH, NULL,
            "text/plain\r\nInjected: value", req,
            NULL, 0 /* expect_asn1 */, 0 /* max_resp_len */,
            0 /* timeout */, 0 /* keep_alive */))
        && TEST_false(OSSL_HTTP_proxy_connect(proxy_bio,
            "server\r\nInjected: value", "443", NULL, NULL,
            0 /* timeout */, NULL, NULL))
        && TEST_false(OSSL_HTTP_proxy_connect(proxy_bio,
            "server", "443\r\nInjected: value", NULL, NULL,
            0 /* timeout */, NULL, NULL));

err:
    ERR_clear_error();
    OSSL_HTTP_REQ_CTX_free(rctx);
    BIO_free(wbio);
    BIO_free(rbio);
    BIO_free(req);
    BIO_free(proxy_bio);
    return res;
}

static int test_http_get_txt(void)
{
    return test_http_method(1 /* GET */, 1, HTTP_STATUS_CODE_OK);
}

static int test_http_get_txt_redirected(void)
{
    return test_http_method(2 /* GET with redirection */, 1, HTTP_STATUS_CODE_OK);
}

static int test_http_get_txt_fatal_status(void)
{
    return test_http_method(1 /* GET */, 1, HTTP_STATUS_CODES_FATAL_ERROR);
}

static int test_http_get_txt_error_status(void)
{
    return test_http_method(1 /* GET */, 1, HTTP_STATUS_CODES_NONFATAL_ERROR);
}

static int test_http_post_txt(void)
{
    return test_http_method(0 /* POST */, 1, HTTP_STATUS_CODE_OK);
}

static int test_http_get_x509(void)
{
    return test_http_method(1 /* GET */, 0, HTTP_STATUS_CODE_OK);
}

static int test_http_get_x509_redirected(void)
{
    return test_http_method(2 /* GET with redirection */, 0, HTTP_STATUS_CODE_OK);
}

static int test_http_post_x509(void)
{
    return test_http_method(0 /* POST */, 0, HTTP_STATUS_CODE_OK);
}

static int test_http_post_x509_fatal_status(void)
{
    return test_http_method(0 /* POST */, 0, HTTP_STATUS_CODES_FATAL_ERROR);
}

static int test_http_post_x509_error_status(void)
{
    return test_http_method(0 /* POST */, 0, HTTP_STATUS_CODES_NONFATAL_ERROR);
}

static int test_http_keep_alive_0_no_no(void)
{
    return test_http_keep_alive('0', 0, 0);
}

static int test_http_keep_alive_1_no_no(void)
{
    return test_http_keep_alive('1', 0, 0);
}

static int test_http_keep_alive_0_prefer_yes(void)
{
    return test_http_keep_alive('0', 1, 1);
}

static int test_http_keep_alive_1_prefer_yes(void)
{
    return test_http_keep_alive('1', 1, 1);
}

static int test_http_keep_alive_0_require_yes(void)
{
    return test_http_keep_alive('0', 2, 1);
}

static int test_http_keep_alive_1_require_yes(void)
{
    return test_http_keep_alive('1', 2, 1);
}

static int test_http_keep_alive_0_require_no(void)
{
    return test_http_keep_alive('0', 2, 0);
}

static int test_http_keep_alive_1_require_no(void)
{
    return test_http_keep_alive('1', 2, 0);
}

static int test_http_resp_hdr_limit(size_t limit)
{
    BIO *wbio = BIO_new(BIO_s_mem());
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *mem = NULL;
    server_args mock_args = { NULL, NULL, NULL, '0', 0 };
    int res = 0;
    OSSL_HTTP_REQ_CTX *rctx = NULL;

    if (!TEST_ptr(wbio) || !TEST_ptr(rbio))
        goto err;

    mock_args.txt = text1;
    mock_args.content_type = "text/plain";
    mock_args.version = '1';
    mock_args.out = rbio;

    BIO_set_callback_ex(wbio, http_bio_cb_ex);
    BIO_set_callback_arg(wbio, (char *)&mock_args);

    rctx = OSSL_HTTP_REQ_CTX_new(wbio, rbio, 8192);
    if (!TEST_ptr(rctx))
        goto err;

    if (!TEST_true(OSSL_HTTP_REQ_CTX_set_request_line(rctx, 0 /* GET */,
            NULL, NULL, RPATH)))
        goto err;

    OSSL_HTTP_REQ_CTX_set_max_response_hdr_lines(rctx, limit);
    mem = OSSL_HTTP_REQ_CTX_exchange(rctx);

    /*
     * Note the server sends 4 http response headers, thus we expect to
     * see failure here when we set header limit in http response to 1.
     */
    if (limit == 1)
        res = TEST_ptr_null(mem);
    else
        res = TEST_ptr(mem);

err:
    BIO_free(wbio);
    BIO_free(rbio);
    OSSL_HTTP_REQ_CTX_free(rctx);

    return res;
}

static int test_hdr_resp_hdr_limit_none(void)
{
    return test_http_resp_hdr_limit(0);
}

static int test_hdr_resp_hdr_limit_short(void)
{
    return test_http_resp_hdr_limit(1);
}

static int test_hdr_resp_hdr_limit_256(void)
{
    return test_http_resp_hdr_limit(256);
}

/**
 * @struct resp_test_fixture_st
 * @brief An HTTP response to be received via OSSL_HTTP_REQ_CTX_nbio(),
 * with the request settings and the outcome expected for it.
 */
typedef struct resp_test_fixture_st {
    const char *resp; /**< Response bytes */
    size_t resp_len; /**< Length of resp */
    size_t max_hdr_lines; /**< Max. number of response header lines, or 0 */
    const char *expected_ct; /**< Expected Content-Type, or NULL */
    int expect_asn1; /**< Response content must be ASN.1-encoded */
    int keep_alive; /**< Persistent conn. 0=no, 1=prefer, 2=require */
    int exp_ret; /**< Expected final result of OSSL_HTTP_REQ_CTX_nbio() */
    int exp_reason; /**< Expected HTTP error reason code if exp_ret == 0 */
    size_t expected_body_len; /**< Expected ASN.1 body length on success */
    int expect_alive; /**< Expected connection persistence on success */
} RESP_TEST_FIXTURE;

/**
 * @def RESP(s)
 * Expands to the resp and resp_len initialisers of RESP_TEST_FIXTURE.
 * @param s string literal holding the response
 */
#define RESP(s) s, sizeof(s) - 1

/**
 * @def KEEP_ALIVE_HDR
 * Request header including the preceding and terminating CRLF.
 */
#define KEEP_ALIVE_HDR "\r\nConnection: keep-alive\r\n"

/**
 * @brief Send a GET request on |rctx| and receive |fixture->resp|.
 * Checks that the request carries "Connection: keep-alive" exactly when
 * keep-alive is requested, and that the outcome is the expected one.
 * @param rctx context created by new_nbio_ctx()
 * @param wbio request BIO of |rctx|
 * @param rbio response BIO chain of |rctx|
 * @param fixture response to receive and expected outcome
 * @param piecemeal if nonzero, provide the response one byte per call
 * of OSSL_HTTP_REQ_CTX_nbio(), else all at once
 * @returns 1 if all checks pass, else 0
 */
static int exchange(OSSL_HTTP_REQ_CTX *rctx, BIO *wbio, BIO *rbio,
    const RESP_TEST_FIXTURE *fixture, int piecemeal)
{
    size_t i;
    unsigned long err;
    char *sent;
    long sent_len;
    int ret = -1, found_ka = 0, chunk;

    (void)BIO_reset(wbio);
    if (!TEST_true(OSSL_HTTP_REQ_CTX_set_request_line(rctx, 0 /* GET */,
            NULL, NULL, RPATH))
        || !TEST_true(OSSL_HTTP_REQ_CTX_set_expected(rctx, fixture->expected_ct,
            fixture->expect_asn1, 0, fixture->keep_alive))
        /* adds the Connection header if keep-alive is requested */
        || !TEST_true(OSSL_HTTP_REQ_CTX_set1_req(rctx, NULL, NULL, NULL)))
        return 0;
    OSSL_HTTP_REQ_CTX_set_max_response_hdr_lines(rctx, fixture->max_hdr_lines);

    /* send GET request; no response available yet, so result should request retry */
    if (!TEST_int_eq(OSSL_HTTP_REQ_CTX_nbio(rctx), -1))
        return 0;

    sent_len = BIO_get_mem_data(wbio, &sent);
    for (i = 0; sent_len > 0 && i + strlen(KEEP_ALIVE_HDR) <= (size_t)sent_len; i++)
        if (strncmp(sent + i, KEEP_ALIVE_HDR, sizeof(KEEP_ALIVE_HDR) - 1) == 0)
            found_ka = 1;
    if (!TEST_int_eq(found_ka, fixture->keep_alive != 0))
        return 0;

    ERR_clear_error();
    /* core of the test: simulate full or piecemeal response transfer */
    if (!TEST_size_t_le(fixture->resp_len, INT_MAX))
        return 0;
    chunk = piecemeal ? 1 : (int)fixture->resp_len;
    for (i = 0; i < fixture->resp_len && ret == -1; i += (size_t)chunk) {
        /* provide to the buffer part/all of the response */
        if (!TEST_int_eq(BIO_write(BIO_next(rbio), fixture->resp + i, chunk), chunk))
            return 0;
        ret = OSSL_HTTP_REQ_CTX_nbio(rctx);
    }

    if (!TEST_int_eq(ret, fixture->exp_ret))
        return 0;
    if (fixture->exp_ret == 0) {
        err = ERR_peek_last_error();
        if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_HTTP)
            || !TEST_int_eq(ERR_GET_REASON(err), fixture->exp_reason))
            return 0;
    } else if (!TEST_int_eq(OSSL_HTTP_is_alive(rctx), fixture->expect_alive)
        || (fixture->expect_asn1
            && !TEST_size_t_eq(OSSL_HTTP_REQ_CTX_get_resp_len(rctx),
                fixture->expected_body_len))) {
        return 0;
    }
    return 1;
}

/**
 * @brief Create an OSSL_HTTP_REQ_CTX on mem BIOs for non-blocking I/O.
 * Reading from the response BIO signals retry while no data is available.
 * BIO_gets() on a mem BIO does not signal retry, hence the buffer BIO on
 * top of it. Response data is written to BIO_next(*rbio).
 * @param wbio set to the BIO receiving the request, freed by the caller
 * @param rbio set to the BIO chain providing the response, freed by the
 * caller with BIO_free_all()
 * @returns the new context, or NULL on error
 */
static OSSL_HTTP_REQ_CTX *new_nbio_ctx(BIO **wbio, BIO **rbio)
{
    BIO *in = NULL;

    *rbio = NULL;
    if (!TEST_ptr(*wbio = BIO_new(BIO_s_mem()))
        || !TEST_ptr(*rbio = BIO_new(BIO_f_buffer()))
        || !TEST_ptr(in = BIO_new(BIO_s_mem())))
        return NULL;
    BIO_set_mem_eof_return(in, -1);
    *rbio = BIO_push(*rbio, in);
    return OSSL_HTTP_REQ_CTX_new(*wbio, *rbio, 1024);
}

/**
 * Responses whose outcome must not depend on how they are split across
 * calls to OSSL_HTTP_REQ_CTX_nbio() that return -1.
 */
static const RESP_TEST_FIXTURE split_resp_tests[] = {
    /* 4 response header lines (including the empty one) exceed limit 2 */
    { RESP("HTTP/1.0 200 OK\r\n"
           "X-Test-A: 1\r\n"
           "X-Test-B: 2\r\n"
           "\r\n"),
        .max_hdr_lines = 2,
        .exp_ret = 0,
        .exp_reason = HTTP_R_RESPONSE_TOO_MANY_HDRLINES },
    /*-
     * Text Content-Type on status 200 while ASN.1 is expected.
     * The piecemeal case checks preservation of the status code across calls.
     * If it were reset to 0, the expected Content-Type mismatch would not
     * be reported and the test would fail.
     */
    { RESP("HTTP/1.1 200 OK\r\n"
           "Content-Type: text/plain\r\n"
           "\r\n"),
        .expect_asn1 = 1,
        .exp_ret = 0,
        .exp_reason = HTTP_R_CONTENT_TYPE_MISMATCH },
    /* expected Content-Type was given before end of headers */
    { RESP("HTTP/1.0 200 OK\r\n"
           "Content-Type: text/plain\r\n"
           "X-Test: 1\r\n"
           "\r\n"),
        .expected_ct = "text/plain",
        .exp_ret = 1,
        .expect_alive = 0 },
    /* HTTP/1.1 implies keep-alive, as required by the client */
    { RESP("HTTP/1.1 200 OK\r\n"
           "Content-Type: text/plain\r\n"
           "\r\n"),
        .keep_alive = 2,
        .exp_ret = 1,
        .expect_alive = 1 },
    /* ASN.1 response body is read after the headers */
    { RESP("HTTP/1.0 200 OK\r\n"
           "Content-Type: application/octet-stream\r\n"
           "Content-Length: 2\r\n"
           "\r\n"
           "\x30\x00"),
        .expect_asn1 = 1,
        .exp_ret = 1,
        .expected_body_len = 2,
        .expect_alive = 0 },
    /* server persistence does not enable keep-alive without a request */
    { RESP("HTTP/1.1 200 OK\r\n"
           "Content-Length: 0\r\n"
           "\r\n"),
        .keep_alive = 0,
        .exp_ret = 1,
        .expect_alive = 0 },
    /* the server may decline keep-alive when it is only preferred */
    { RESP("HTTP/1.1 200 OK\r\n"
           "Connection: close\r\n"
           "Content-Length: 0\r\n"
           "\r\n"),
        .keep_alive = 1,
        .exp_ret = 1,
        .expect_alive = 0 },
};

/**
 * @brief Receive split_resp_tests[idx / 2], all at once if idx is even,
 * else one byte at a time.
 * @param idx test iteration index
 * @returns 1 on success, else 0
 */
static int test_http_split_resp(int idx)
{
    int piecemeal = idx % 2;
    BIO *wbio = NULL, *rbio = NULL;
    OSSL_HTTP_REQ_CTX *rctx = new_nbio_ctx(&wbio, &rbio);
    int res;

    TEST_info("response #%d, %s", idx / 2,
        piecemeal ? "piecemeal" : "at once");
    res = rctx != NULL
        && exchange(rctx, wbio, rbio, &split_resp_tests[idx / 2], piecemeal);

    ERR_clear_error();
    OSSL_HTTP_REQ_CTX_free(rctx);
    BIO_free(wbio);
    BIO_free_all(rbio);
    return res;
}

/**
 * Pairs of responses received in order on the same OSSL_HTTP_REQ_CTX over
 * a persistent connection, the first response being complete before the
 * second request is sent. The outcome for each response must not depend
 * on the one before it.
 */
static const RESP_TEST_FIXTURE reuse_resp_tests[][2] = {
    /* 4 response header lines each, 8 in total, limit 4 */
    {
        { RESP("HTTP/1.1 200 OK\r\n"
               "Content-Type: text/plain\r\n"
               "Content-Length: 0\r\n"
               "\r\n"),
            .max_hdr_lines = 4,
            .keep_alive = 2,
            .exp_ret = 1,
            .expect_alive = 1 },
        { RESP("HTTP/1.1 200 OK\r\n"
               "Content-Type: text/plain\r\n"
               "Content-Length: 0\r\n"
               "\r\n"),
            .max_hdr_lines = 4,
            .keep_alive = 2,
            .exp_ret = 1,
            .expect_alive = 1 },
    },
    /*-
     * Both requests expect text/plain, but only the first response provides it.
     * The second must fail if its own Content-Type header is missing.
     */
    {
        { RESP("HTTP/1.1 200 OK\r\n"
               "Content-Type: text/plain\r\n"
               "Content-Length: 0\r\n"
               "\r\n"),
            .expected_ct = "text/plain",
            .keep_alive = 2,
            .exp_ret = 1,
            .expect_alive = 1 },
        { RESP("HTTP/1.1 200 OK\r\n"
               "Content-Length: 0\r\n"
               "\r\n"),
            .expected_ct = "text/plain",
            .keep_alive = 2,
            .exp_ret = 0,
            .exp_reason = HTTP_R_MISSING_CONTENT_TYPE },
    },
};

/**
 * @brief Receive the pair reuse_resp_tests[idx / 2] on one context, each
 * response all at once if idx is even, else one byte at a time.
 * @param idx test iteration index
 * @returns 1 on success, else 0
 */
static int test_http_reuse_resp(int idx)
{
    int piecemeal = idx % 2;
    BIO *wbio = NULL, *rbio = NULL;
    OSSL_HTTP_REQ_CTX *rctx = new_nbio_ctx(&wbio, &rbio);
    int res;

    TEST_info("response pair #%d, %s", idx / 2,
        piecemeal ? "piecemeal" : "at once");
    res = rctx != NULL
        && exchange(rctx, wbio, rbio, &reuse_resp_tests[idx / 2][0], piecemeal)
        && TEST_int_eq(BIO_pending(rbio), 0)
        && exchange(rctx, wbio, rbio, &reuse_resp_tests[idx / 2][1], piecemeal);

    ERR_clear_error();
    OSSL_HTTP_REQ_CTX_free(rctx);
    BIO_free(wbio);
    BIO_free_all(rbio);
    return res;
}

static int test_http_adapt_proxy_empty_server(void)
{
    const char *proxy = "http://proxy.local:8080";

    return TEST_str_eq(OSSL_HTTP_adapt_proxy(proxy, "abc", "", 0), proxy)
        && TEST_str_eq(OSSL_HTTP_adapt_proxy(proxy, "abc", "[]", 0), proxy);
}

void cleanup_tests(void)
{
    X509_free(x509);
}

OPT_TEST_DECLARE_USAGE("cert.pem\n")

int setup_tests(void)
{
    if (!test_skip_common_options())
        return 0;

    x509_it = ASN1_ITEM_rptr(X509);
    if (!TEST_ptr((x509 = load_cert_pem(test_get_argument(0), NULL))))
        return 0;

    ADD_TEST(test_http_url_dns);
    ADD_TEST(test_http_url_ip);
    ADD_TEST(test_http_url_timestamp);
    ADD_TEST(test_http_url_path_query);
    ADD_TEST(test_http_url_userinfo_query_fragment);
    ADD_TEST(test_http_url_at_sign_outside_authority);
    ADD_TEST(test_http_url_ipv4);
    ADD_TEST(test_http_url_ipv6);
    ADD_TEST(test_http_url_invalid_prefix);
    ADD_TEST(test_http_url_invalid_port);
    ADD_TEST(test_http_url_invalid_path);
    ADD_TEST(test_http_crlf_rejected);

    ADD_TEST(test_http_get_txt);
    ADD_TEST(test_http_get_txt_redirected);
    ADD_ALL_TESTS(test_http_redirect, OSSL_NELEM(redirect_tests));
    ADD_ALL_TESTS(test_http_redirect_headers,
        OSSL_NELEM(redirect_header_tests));
    ADD_TEST(test_http_get_txt_fatal_status);
    ADD_TEST(test_http_get_txt_error_status);
    ADD_TEST(test_http_post_txt);
    ADD_TEST(test_http_get_x509);
    ADD_TEST(test_http_get_x509_redirected);
    ADD_TEST(test_http_post_x509);
    ADD_TEST(test_http_post_x509_fatal_status);
    ADD_TEST(test_http_post_x509_error_status);

    ADD_TEST(test_http_keep_alive_0_no_no);
    ADD_TEST(test_http_keep_alive_1_no_no);
    ADD_TEST(test_http_keep_alive_0_prefer_yes);
    ADD_TEST(test_http_keep_alive_1_prefer_yes);
    ADD_TEST(test_http_keep_alive_0_require_yes);
    ADD_TEST(test_http_keep_alive_1_require_yes);
    ADD_TEST(test_http_keep_alive_0_require_no);
    ADD_TEST(test_http_keep_alive_1_require_no);

    ADD_TEST(test_hdr_resp_hdr_limit_none);
    ADD_TEST(test_hdr_resp_hdr_limit_short);
    ADD_TEST(test_hdr_resp_hdr_limit_256);
    ADD_ALL_TESTS(test_http_split_resp, 2 * OSSL_NELEM(split_resp_tests));
    ADD_ALL_TESTS(test_http_reuse_resp, 2 * OSSL_NELEM(reuse_resp_tests));
    ADD_TEST(test_http_adapt_proxy_empty_server);
    return 1;
}
