/*
 * Copyright 2001-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/opensslconf.h>

#ifdef OPENSSL_SYS_VMS
/* So fd_set and friends get properly defined on OpenVMS */
#define _XOPEN_SOURCE_EXTENDED
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>

/* Needs to be included before the openssl headers */
#include "apps.h"
#include "http_server.h"
#include "progs.h"
#include "internal/sockets.h"
#include <openssl/e_os2.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/x509v3.h>

#if defined(OPENSSL_SYS_VXWORKS)
/* not supported */
int setpgid(pid_t pid, pid_t pgid)
{
    errno = ENOSYS;
    return 0; /* no error if setpgid() is not provided by platform */
}
/* not supported */
pid_t fork(void)
{
    errno = ENOSYS;
    return (pid_t)-1;
}
#endif
/* Maximum leeway in validity period: default 5 minutes */
#define MAX_VALIDITY_PERIOD (5 * 60)

static int add_ocsp_cert(OCSP_REQUEST **req, X509 *cert,
    const EVP_MD *cert_id_md, X509 *issuer,
    STACK_OF(OCSP_CERTID) *ids, int rfc9919_mode);
static int add_ocsp_serial(OCSP_REQUEST **req, char *serial,
    const EVP_MD *cert_id_md, X509 *issuer,
    STACK_OF(OCSP_CERTID) *ids, int rfc9919_mode);
static int check_rfc9919_response(BIO *out, OCSP_BASICRESP *bs,
    long nsec, long maxage);
static int print_ocsp_summary(BIO *out, OCSP_BASICRESP *bs, OCSP_REQUEST *req,
    STACK_OF(OPENSSL_STRING) *names,
    STACK_OF(OCSP_CERTID) *ids, long nsec,
    long maxage, int rfc9919_mode);
static void make_ocsp_response(BIO *err, OCSP_RESPONSE **resp, OCSP_REQUEST *req,
    CA_DB *db, STACK_OF(X509) *ca, X509 *rcert,
    EVP_PKEY *rkey, const EVP_MD *md,
    STACK_OF(OPENSSL_STRING) *sigopts,
    STACK_OF(X509) *rother, unsigned long flags,
    int nmin, int ndays, int badsig,
    const EVP_MD *resp_md, int rfc9919_mode);

static char **lookup_serial(CA_DB *db, ASN1_INTEGER *ser);
static int do_responder(OCSP_REQUEST **preq, BIO **pcbio, BIO *acbio,
    int timeout);
static int send_ocsp_response(BIO *cbio, const OCSP_RESPONSE *resp, int rfc9919_mode);

#ifndef OPENSSL_NO_SOCK
static OCSP_RESPONSE *process_responder_get(
    OCSP_REQUEST *req, const char *host, const char *port,
    const char *path, const char *proxy, const char *no_proxy,
    int use_ssl, STACK_OF(CONF_VALUE) *headers,
    int req_timeout, int *attempted);
#endif

static char *prog;

#ifndef OPENSSL_NO_POSIX_IO
static int index_changed(CA_DB *);
#endif

#ifndef OPENSSL_NO_SOCK
static char *ocsp_cache_path(const char *dir, const char *host,
    const char *port, const char *path, int use_ssl, OCSP_REQUEST *req);
static OCSP_RESPONSE *ocsp_cache_load(const char *file,
    OCSP_REQUEST *req, long nsec, long maxage);
static void ocsp_cache_store(const char *file, OCSP_RESPONSE *resp);
#endif

typedef enum OPTION_choice {
    OPT_COMMON,
    OPT_OUTFILE,
    OPT_TIMEOUT,
    OPT_URL,
    OPT_HOST,
    OPT_PORT,
#ifndef OPENSSL_NO_SOCK
    OPT_PROXY,
    OPT_NO_PROXY,
#endif
    OPT_IGNORE_ERR,
    OPT_NOVERIFY,
    OPT_NONCE,
    OPT_NO_NONCE,
    OPT_RESP_NO_CERTS,
    OPT_RESP_KEY_ID,
    OPT_NO_RESP_KEY_ID,
    OPT_RFC9919,
    OPT_RESP_CACHE,
    OPT_NO_CERTS,
    OPT_NO_SIGNATURE_VERIFY,
    OPT_NO_CERT_VERIFY,
    OPT_NO_CHAIN,
    OPT_NO_CERT_CHECKS,
    OPT_NO_EXPLICIT,
    OPT_TRUST_OTHER,
    OPT_NO_INTERN,
    OPT_BADSIG,
    OPT_TEXT,
    OPT_REQ_TEXT,
    OPT_RESP_TEXT,
    OPT_REQIN,
    OPT_RESPIN,
    OPT_SIGNER,
    OPT_VAFILE,
    OPT_SIGN_OTHER,
    OPT_VERIFY_OTHER,
    OPT_CAFILE,
    OPT_CAPATH,
    OPT_CASTORE,
    OPT_NOCAFILE,
    OPT_NOCAPATH,
    OPT_NOCASTORE,
    OPT_VALIDITY_PERIOD,
    OPT_STATUS_AGE,
    OPT_SIGNKEY,
    OPT_REQOUT,
    OPT_RESPOUT,
    OPT_PATH,
    OPT_ISSUER,
    OPT_CERT,
    OPT_SERIAL,
    OPT_INDEX,
    OPT_CA,
    OPT_NMIN,
    OPT_REQUEST,
    OPT_NDAYS,
    OPT_RSIGNER,
    OPT_RKEY,
    OPT_ROTHER,
    OPT_RMD,
    OPT_RSIGOPT,
    OPT_HEADER,
    OPT_PASSIN,
    OPT_RCID,
    OPT_V_ENUM,
    OPT_MD,
    OPT_MULTI,
    OPT_PROV_ENUM
} OPTION_CHOICE;

const OPTIONS ocsp_options[] = {
    OPT_SECTION("General"),
    { "help", OPT_HELP, '-', "Display this summary" },
    { "ignore_err", OPT_IGNORE_ERR, '-',
        "Ignore error on OCSP request or response and continue running" },
    { "CAfile", OPT_CAFILE, '<', "File in PEM format with trusted CA certs" },
    { "CApath", OPT_CAPATH, '/', "Dir with trusted CA cert files in PEM format" },
    { "CAstore", OPT_CASTORE, ':', "URI of store with trusted CA certs" },
    { "no-CAfile", OPT_NOCAFILE, '-',
        "Do not load the default certificates file" },
    { "no-CApath", OPT_NOCAPATH, '-',
        "Do not load certificates from the default certificates directory" },
    { "no-CAstore", OPT_NOCASTORE, '-',
        "Do not load certificates from the default certificates store" },
    { "rfc9919", OPT_RFC9919, '-',
        "Enable RFC 9919 lightweight OCSP profile restrictions" },
    { "resp_cache", OPT_RESP_CACHE, '/',
        "RFC 9919: directory for locally cached OCSP responses" },
    OPT_SECTION("Responder"),
    { "timeout", OPT_TIMEOUT, 'p',
        "Connection timeout (in seconds) to the OCSP responder" },
    { "resp_no_certs", OPT_RESP_NO_CERTS, '-',
        "Don't include any certificates in response" },
#ifdef HTTP_DAEMON
    { "multi", OPT_MULTI, 'p', "run multiple responder processes" },
#endif
    { "no_certs", OPT_NO_CERTS, '-',
        "Don't include any certificates in signed request" },
    { "badsig", OPT_BADSIG, '-',
        "Corrupt last byte of loaded OCSP response signature (for test)" },
    { "CA", OPT_CA, '<', "CA certificates" },
    { "nmin", OPT_NMIN, 'p', "Number of minutes before next update" },
    { "nrequest", OPT_REQUEST, 'p',
        "Number of requests to accept (default unlimited)" },
    { "reqin", OPT_REQIN, 's', "File with the DER-encoded request" },
    { "signer", OPT_SIGNER, '<', "Certificate to sign OCSP request with" },
    { "sign_other", OPT_SIGN_OTHER, '<',
        "Additional certificates to include in signed request" },
    { "index", OPT_INDEX, '<', "Certificate status index file" },
    { "ndays", OPT_NDAYS, 'p', "Number of days before next update" },
    { "rsigner", OPT_RSIGNER, '<',
        "Responder certificate to sign responses with" },
    { "rkey", OPT_RKEY, '<', "Responder key to sign responses with" },
    { "passin", OPT_PASSIN, 's', "Responder key pass phrase source" },
    { "rother", OPT_ROTHER, '<', "Other certificates to include in response" },
    { "rmd", OPT_RMD, 's', "Digest Algorithm to use in signature of OCSP response" },
    { "rsigopt", OPT_RSIGOPT, 's', "OCSP response signature parameter in n:v form" },
    { "header", OPT_HEADER, 's', "key=value header to add" },
    { "rcid", OPT_RCID, 's', "Use specified algorithm for cert id in response" },
    { "", OPT_MD, '-', "Any supported digest algorithm (sha1,sha256, ... )" },

    OPT_SECTION("Client"),
    { "url", OPT_URL, 's', "Responder URL" },
    { "host", OPT_HOST, 's', "TCP/IP hostname:port to connect to" },
    { "port", OPT_PORT, 'N', "Port to run responder on" },
    { "path", OPT_PATH, 's', "Path to use in OCSP request" },
#ifndef OPENSSL_NO_SOCK
    { "proxy", OPT_PROXY, 's',
        "[http[s]://]host[:port][/path] of HTTP(S) proxy to use; path is ignored" },
    { "no_proxy", OPT_NO_PROXY, 's',
        "List of addresses of servers not to use HTTP(S) proxy for" },
    { OPT_MORE_STR, 0, 0,
        "Default from environment variable 'no_proxy', else 'NO_PROXY', else none" },
#endif
    { "out", OPT_OUTFILE, '>', "Output filename" },
    { "noverify", OPT_NOVERIFY, '-', "Don't verify response at all" },
    { "nonce", OPT_NONCE, '-', "Add OCSP nonce to request" },
    { "no_nonce", OPT_NO_NONCE, '-', "Don't add OCSP nonce to request" },
    { "no_signature_verify", OPT_NO_SIGNATURE_VERIFY, '-',
        "Don't check signature on response" },
    { "resp_key_id", OPT_RESP_KEY_ID, '-',
        "Identify response by signing certificate key ID" },
    { "no_resp_key_id",OPT_NO_RESP_KEY_ID,'-',
    	"Identify response by signer name instead of key ID, for legacy clients"},
    { "no_cert_verify", OPT_NO_CERT_VERIFY, '-',
        "Don't check signing certificate" },
    { "text", OPT_TEXT, '-', "Print text form of request and response" },
    { "req_text", OPT_REQ_TEXT, '-', "Print text form of request" },
    { "resp_text", OPT_RESP_TEXT, '-', "Print text form of response" },
    { "no_chain", OPT_NO_CHAIN, '-', "Don't chain verify response" },
    { "no_cert_checks", OPT_NO_CERT_CHECKS, '-',
        "Don't do additional checks on signing certificate" },
    { "no_explicit", OPT_NO_EXPLICIT, '-',
        "Do not explicitly check the chain, just verify the root" },
    { "trust_other", OPT_TRUST_OTHER, '-',
        "Don't verify additional certificates" },
    { "no_intern", OPT_NO_INTERN, '-',
        "Don't search certificates contained in response for signer" },
    { "respin", OPT_RESPIN, 's', "File with the DER-encoded response" },
    { "VAfile", OPT_VAFILE, '<', "Validator certificates file" },
    { "verify_other", OPT_VERIFY_OTHER, '<',
        "Additional certificates to search for signer" },
    { "cert", OPT_CERT, '<',
        "Certificate to check; may be given multiple times" },
    { "serial", OPT_SERIAL, 's',
        "Serial number to check; may be given multiple times" },
    { "validity_period", OPT_VALIDITY_PERIOD, 'u',
        "Maximum validity discrepancy in seconds" },
    { "signkey", OPT_SIGNKEY, 's', "Private key to sign OCSP request with" },
    { "reqout", OPT_REQOUT, 's', "Output file for the DER-encoded request" },
    { "respout", OPT_RESPOUT, 's', "Output file for the DER-encoded response" },
    { "issuer", OPT_ISSUER, '<', "Issuer certificate" },
    { "status_age", OPT_STATUS_AGE, 'p', "Maximum status age in seconds" },

    OPT_V_OPTIONS,
    OPT_PROV_OPTIONS,
    { NULL }
};

int ocsp_main(int argc, char **argv)
{
    BIO *acbio = NULL, *cbio = NULL, *derbio = NULL, *out = NULL;
    EVP_MD *cert_id_md = NULL, *rsign_md = NULL;
    STACK_OF(OPENSSL_STRING) *rsign_sigopts = NULL;
    int trailing_md = 0;
    CA_DB *rdb = NULL;
    EVP_PKEY *key = NULL, *rkey = NULL;
    OCSP_BASICRESP *bs = NULL;
    OCSP_REQUEST *req = NULL;
    OCSP_RESPONSE *resp = NULL;
    STACK_OF(CONF_VALUE) *headers = NULL;
    STACK_OF(OCSP_CERTID) *ids = NULL;
    STACK_OF(OPENSSL_STRING) *reqnames = NULL;
    STACK_OF(X509) *sign_other = NULL, *verify_other = NULL, *rother = NULL;
    STACK_OF(X509) *issuers = NULL;
    X509 *issuer = NULL, *cert = NULL;
    STACK_OF(X509) *rca_certs = NULL;
    EVP_MD *resp_certid_md = NULL;
    X509 *signer = NULL, *rsigner = NULL;
    X509_STORE *store = NULL;
    X509_VERIFY_PARAM *vpm = NULL;
    const char *CAfile = NULL, *CApath = NULL, *CAstore = NULL;
    char *header, *value, *respdigname = NULL;
    char *host = NULL, *port = NULL, *path = "/", *outfile = NULL;
#ifndef OPENSSL_NO_SOCK
    char *opt_proxy = NULL;
    char *opt_no_proxy = NULL;
#endif
    char *rca_filename = NULL, *reqin = NULL, *respin = NULL;
    char *reqout = NULL, *respout = NULL, *ridx_filename = NULL;
    char *rsignfile = NULL, *rkeyfile = NULL;
    char *passinarg = NULL, *passin = NULL;
    char *sign_certfile = NULL, *verify_certfile = NULL, *rcertfile = NULL;
    char *signfile = NULL, *keyfile = NULL;
    char *thost = NULL, *tport = NULL, *tpath = NULL;
    int noCAfile = 0, noCApath = 0, noCAstore = 0;
    int accept_count = -1, add_nonce = 1, noverify = 0, use_ssl = -1;
    int nonce_explicit = 0;
    int resp_key_id_explicit = 0;
    int vpmtouched = 0, badsig = 0, i, ignore_err = 0, nmin = 0, ndays = -1;
    int req_text = 0, resp_text = 0, res, ret = 1;
    int rfc9919_mode = 0;
    const char *cache_dir = NULL;
    char *cache_path = NULL;
    int from_cache = 0;
    int req_timeout = -1;
    long nsec = MAX_VALIDITY_PERIOD, maxage = -1;
    unsigned long sign_flags = 0, verify_flags = 0, rflags = 0;
    OPTION_CHOICE o;

    if ((reqnames = sk_OPENSSL_STRING_new_null()) == NULL
        || (ids = sk_OCSP_CERTID_new_null()) == NULL
        || (vpm = X509_VERIFY_PARAM_new()) == NULL)
        goto end;

    /*
    * Determine RFC 9919 mode before processing certificate IDs,
    * regardless of command-line option order.
    */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-rfc9919") == 0
            || strcmp(argv[i], "--rfc9919") == 0) {
            rfc9919_mode = 1;
            break;
            }
    }
    opt_set_unknown_name("digest");
    prog = opt_init(argc, argv, ocsp_options);
    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_EOF:
        case OPT_ERR:
        opthelp:
            BIO_printf(bio_err, "%s: Use -help for summary.\n", prog);
            goto end;
        case OPT_HELP:
            ret = 0;
            opt_help(ocsp_options);
            goto end;
        case OPT_RFC9919:
            rfc9919_mode = 1;
            break;
        case OPT_RESP_CACHE:
            cache_dir = opt_arg();
            break;
        case OPT_OUTFILE:
            outfile = opt_arg();
            break;
        case OPT_TIMEOUT:
#ifndef OPENSSL_NO_SOCK
            req_timeout = opt_int_arg();
#endif
            break;
        case OPT_URL:
            OPENSSL_free(thost);
            OPENSSL_free(tport);
            OPENSSL_free(tpath);
            thost = tport = tpath = NULL;
            if (!OSSL_HTTP_parse_url(opt_arg(), &use_ssl, NULL /* userinfo */,
                    &host, &port, NULL /* port_num */,
                    &path, NULL /* qry */, NULL /* frag */)) {
                BIO_printf(bio_err, "%s Error parsing -url argument\n", prog);
                goto end;
            }
            thost = host;
            tport = port;
            tpath = path;
            break;
        case OPT_HOST:
            host = opt_arg();
            break;
        case OPT_PORT:
            port = opt_arg();
            break;
        case OPT_PATH:
            path = opt_arg();
            break;
#ifndef OPENSSL_NO_SOCK
        case OPT_PROXY:
            opt_proxy = opt_arg();
            break;
        case OPT_NO_PROXY:
            opt_no_proxy = opt_arg();
            break;
#endif
        case OPT_IGNORE_ERR:
            ignore_err = 1;
            break;
        case OPT_NOVERIFY:
            noverify = 1;
            break;
        case OPT_NONCE:
            add_nonce = 2;
            nonce_explicit = 1;
            break;
        case OPT_NO_NONCE:
            add_nonce = 0;
            nonce_explicit = 1;
            break;
        case OPT_RESP_NO_CERTS:
            rflags |= OCSP_NOCERTS;
            break;
        case OPT_RESP_KEY_ID:
            rflags |= OCSP_RESPID_KEY;
	    resp_key_id_explicit = 1;
            break;
	case OPT_NO_RESP_KEY_ID:
	    rflags &= ~OCSP_RESPID_KEY;
	    resp_key_id_explicit = 1;
	    break;
        case OPT_NO_CERTS:
            sign_flags |= OCSP_NOCERTS;
            break;
        case OPT_NO_SIGNATURE_VERIFY:
            verify_flags |= OCSP_NOSIGS;
            break;
        case OPT_NO_CERT_VERIFY:
            verify_flags |= OCSP_NOVERIFY;
            break;
        case OPT_NO_CHAIN:
            verify_flags |= OCSP_NOCHAIN;
            break;
        case OPT_NO_CERT_CHECKS:
            verify_flags |= OCSP_NOCHECKS;
            break;
        case OPT_NO_EXPLICIT:
            verify_flags |= OCSP_NOEXPLICIT;
            break;
        case OPT_TRUST_OTHER:
            verify_flags |= OCSP_TRUSTOTHER;
            break;
        case OPT_NO_INTERN:
            verify_flags |= OCSP_NOINTERN;
            break;
        case OPT_BADSIG:
            badsig = 1;
            break;
        case OPT_TEXT:
            req_text = resp_text = 1;
            break;
        case OPT_REQ_TEXT:
            req_text = 1;
            break;
        case OPT_RESP_TEXT:
            resp_text = 1;
            break;
        case OPT_REQIN:
            reqin = opt_arg();
            break;
        case OPT_RESPIN:
            respin = opt_arg();
            break;
        case OPT_SIGNER:
            signfile = opt_arg();
            break;
        case OPT_VAFILE:
            verify_certfile = opt_arg();
            verify_flags |= OCSP_TRUSTOTHER;
            break;
        case OPT_SIGN_OTHER:
            sign_certfile = opt_arg();
            break;
        case OPT_VERIFY_OTHER:
            verify_certfile = opt_arg();
            break;
        case OPT_CAFILE:
            CAfile = opt_arg();
            break;
        case OPT_CAPATH:
            CApath = opt_arg();
            break;
        case OPT_CASTORE:
            CAstore = opt_arg();
            break;
        case OPT_NOCAFILE:
            noCAfile = 1;
            break;
        case OPT_NOCAPATH:
            noCApath = 1;
            break;
        case OPT_NOCASTORE:
            noCAstore = 1;
            break;
        case OPT_V_CASES:
            if (!opt_verify(o, vpm))
                goto end;
            vpmtouched++;
            break;
        case OPT_VALIDITY_PERIOD:
            opt_long(opt_arg(), &nsec);
            break;
        case OPT_STATUS_AGE:
            opt_long(opt_arg(), &maxage);
            break;
        case OPT_SIGNKEY:
            keyfile = opt_arg();
            break;
        case OPT_REQOUT:
            reqout = opt_arg();
            break;
        case OPT_RESPOUT:
            respout = opt_arg();
            break;
        case OPT_ISSUER:
            issuer = load_cert(opt_arg(), FORMAT_UNDEF, "issuer certificate");
            if (issuer == NULL)
                goto end;
            if (issuers == NULL) {
                if ((issuers = sk_X509_new_null()) == NULL) {
                    X509_free(issuer);
                    goto end;
                }
            }
            if (!sk_X509_push(issuers, issuer)) {
                X509_free(issuer);
                goto end;
            }
            break;
        case OPT_CERT:
            reset_unknown();
            X509_free(cert);
            cert = load_cert(opt_arg(), FORMAT_UNDEF, "certificate");
            if (cert == NULL)
                goto end;
            if (cert_id_md == NULL)
                cert_id_md = (EVP_MD *)(rfc9919_mode ? EVP_sha256() : EVP_sha1());
            if (!add_ocsp_cert(&req, cert, cert_id_md, issuer, ids, rfc9919_mode))
                goto end;
            if (!sk_OPENSSL_STRING_push(reqnames, opt_arg()))
                goto end;
            trailing_md = 0;
            break;
        case OPT_SERIAL:
            reset_unknown();
            if (cert_id_md == NULL)
                cert_id_md = (EVP_MD *)(rfc9919_mode ? EVP_sha256() : EVP_sha1());
            if (!add_ocsp_serial(&req, opt_arg(), cert_id_md, issuer, ids, rfc9919_mode))
                goto end;
            if (!sk_OPENSSL_STRING_push(reqnames, opt_arg()))
                goto end;
            trailing_md = 0;
            break;
        case OPT_INDEX:
            ridx_filename = opt_arg();
            break;
        case OPT_CA:
            rca_filename = opt_arg();
            break;
        case OPT_NMIN:
            nmin = opt_int_arg();
            if (ndays == -1)
                ndays = 0;
            break;
        case OPT_REQUEST:
            accept_count = opt_int_arg();
            break;
        case OPT_NDAYS:
            ndays = opt_int_arg();
            break;
        case OPT_RSIGNER:
            rsignfile = opt_arg();
            break;
        case OPT_RKEY:
            rkeyfile = opt_arg();
            break;
        case OPT_PASSIN:
            passinarg = opt_arg();
            break;
        case OPT_ROTHER:
            rcertfile = opt_arg();
            break;
        case OPT_RMD: /* Response MessageDigest */
            respdigname = opt_arg();
            break;
        case OPT_RSIGOPT:
            if (rsign_sigopts == NULL)
                rsign_sigopts = sk_OPENSSL_STRING_new_null();
            if (rsign_sigopts == NULL
                || !sk_OPENSSL_STRING_push(rsign_sigopts, opt_arg()))
                goto end;
            break;
        case OPT_HEADER:
            header = opt_arg();
            value = strchr(header, '=');
            if (value == NULL) {
                BIO_puts(bio_err, "Missing = in header key=value\n");
                goto opthelp;
            }
            *value++ = '\0';
            if (!X509V3_add_value(header, value, &headers))
                goto end;
            break;
        case OPT_RCID:
            if (!opt_md(opt_arg(), &resp_certid_md))
                goto opthelp;
            break;
        case OPT_MD:
            if (trailing_md) {
                BIO_printf(bio_err,
                    "%s: Digest must be before -cert or -serial\n",
                    prog);
                goto opthelp;
            }
            if (!opt_md(opt_unknown(), &cert_id_md))
                goto opthelp;
            trailing_md = 1;
            break;
        case OPT_MULTI:
#ifdef HTTP_DAEMON
            n_responders = opt_int_arg();
#endif
            break;
        case OPT_PROV_CASES:
            if (!opt_provider(o))
                goto end;
            break;
        }
    }
    /* Enforce SHA-256 certificate IDs in RFC 9919 mode. */
    if (rfc9919_mode && cert_id_md != NULL
        && !EVP_MD_is_a(cert_id_md, "SHA256")) {
        BIO_puts(bio_err, "Error: RFC 9919 requires SHA-256 certificate IDs\n");
        goto end;
        }
    /* Response caching is available only in RFC 9919 mode. */
    if (cache_dir != NULL && !rfc9919_mode) {
        BIO_printf(bio_err, "%s: -resp_cache requires -rfc9919\n", prog);
        goto end;
    }
         /*
         * RFC 9919 favors cacheable OCSP responses, so do not
         * automatically add a nonce unless explicitly requested.
         * Preserve the existing default outside RFC 9919 mode.
         */
    if (rfc9919_mode && !nonce_explicit)
        add_nonce = 0;
    if (rfc9919_mode && !resp_key_id_explicit)
        rflags |= OCSP_RESPID_KEY;
    /* No extra arguments. */
    if (!opt_check_rest_arg(NULL))
        goto opthelp;

    if (trailing_md) {
        BIO_printf(bio_err, "%s: Digest must be before -cert or -serial\n",
            prog);
        goto opthelp;
    }

    if (respdigname != NULL) {
        if (!opt_md(respdigname, &rsign_md))
            goto end;
    }

    /* Have we anything to do? */
    if (req == NULL && reqin == NULL
        && respin == NULL && !(port != NULL && ridx_filename != NULL))
        goto opthelp;

    if (req == NULL && (add_nonce != 2))
        add_nonce = 0;

    if (req == NULL && reqin != NULL) {
        derbio = bio_open_default(reqin, 'r', FORMAT_ASN1);
        if (derbio == NULL)
            goto end;
        req = d2i_OCSP_REQUEST_bio(derbio, NULL);
        BIO_free(derbio);
        if (req == NULL) {
            BIO_puts(bio_err, "Error reading OCSP request\n");
            goto end;
        }
    }
    /*
  * RFC 9919 requires exactly one certificate per OCSP request.
  * Enforce this when the profile is enabled, regardless of
  * command-line option order or whether the request was loaded from a file.
  */

    if (rfc9919_mode && req != NULL) {
        OCSP_ONEREQ *one;
        OCSP_CERTID *id;
        ASN1_OBJECT *md_oid = NULL;

        if (OCSP_request_onereq_count(req) != 1) {
            BIO_puts(bio_err,
                     "Error: RFC 9919 requires exactly one certificate per request\n");
            goto end;
        }

        one = OCSP_request_onereq_get0(req, 0);
        if (one == NULL)
            goto end;

        id = OCSP_onereq_get0_id(one);
        if (id == NULL
                || !OCSP_id_get0_info(NULL, &md_oid, NULL, NULL, id)
                || md_oid == NULL
                || OBJ_obj2nid(md_oid) != NID_sha256) {
            BIO_puts(bio_err,
                     "Error: RFC 9919 requires SHA-256 certificate IDs\n");
            goto end;
                }
    }
    if (req == NULL && port != NULL) {
#ifndef OPENSSL_NO_SOCK
        acbio = http_server_init(prog, port, -1);
        if (acbio == NULL)
            goto end;
#else
        BIO_puts(bio_err, "Cannot act as server - sockets not supported\n");
        goto end;
#endif
    }

    if (rsignfile != NULL) {
        if (rkeyfile == NULL)
            rkeyfile = rsignfile;
        rsigner = load_cert(rsignfile, FORMAT_UNDEF, "responder certificate");
        if (rsigner == NULL) {
            BIO_puts(bio_err, "Error loading responder certificate\n");
            goto end;
        }
        if (!load_certs(rca_filename, 0, &rca_certs, NULL, "CA certificates"))
            goto end;
        if (rcertfile != NULL) {
            if (!load_certs(rcertfile, 0, &rother, NULL,
                    "responder other certificates"))
                goto end;
        }
        if (!app_passwd(passinarg, NULL, &passin, NULL)) {
            BIO_puts(bio_err, "Error getting password\n");
            goto end;
        }
        rkey = load_key(rkeyfile, FORMAT_UNDEF, 0, passin,
            "responder private key");
        if (rkey == NULL)
            goto end;
    }

    if (ridx_filename != NULL
        && (rkey == NULL || rsigner == NULL || rca_certs == NULL)) {
        BIO_puts(bio_err,
            "Responder mode requires certificate, key, and CA.\n");
        goto end;
    }

    if (ridx_filename != NULL) {
        rdb = load_index(ridx_filename, NULL);
        if (rdb == NULL || index_index(rdb) <= 0) {
            BIO_printf(bio_err,
                "Problem with index file: %s (could not load/parse file)\n",
                ridx_filename);
            ret = 1;
            goto end;
        }
    }

#ifdef HTTP_DAEMON
    if (n_responders != 0 && acbio != NULL)
        spawn_loop(prog);
    if (acbio != NULL && req_timeout > 0)
        signal(SIGALRM, socket_timeout);
#endif

    if (acbio != NULL)
        trace_log_message(-1, prog,
            LOG_INFO, "waiting for OCSP client connections...");

redo_accept:

    if (acbio != NULL) {
#ifndef OPENSSL_NO_POSIX_IO
        if (index_changed(rdb)) {
            CA_DB *newrdb = load_index(ridx_filename, NULL);

            if (newrdb != NULL && index_index(newrdb) > 0) {
                free_index(rdb);
                rdb = newrdb;
            } else {
                free_index(newrdb);
                trace_log_message(-1, prog,
                    LOG_ERR, "error reloading updated index: %s",
                    ridx_filename);
            }
        }
#endif

        req = NULL;
        res = do_responder(&req, &cbio, acbio, req_timeout);
        if (res == 0)
            goto redo_accept;

        if (req == NULL) {
            if (res == 1) {
                resp = OCSP_response_create(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST,
                    NULL);
                if (resp != NULL)
                    send_ocsp_response(cbio, resp, rfc9919_mode);
            }
            goto done_resp;
        }
    }

    if (req == NULL
        && (signfile != NULL || reqout != NULL
            || host != NULL || add_nonce || ridx_filename != NULL)) {
        BIO_puts(bio_err, "Need an OCSP request for this operation!\n");
        goto end;
    }

    if (req != NULL && add_nonce) {
        if (!OCSP_request_add1_nonce(req, NULL, -1))
            goto end;
    }

    if (signfile != NULL) {
        if (keyfile == NULL)
            keyfile = signfile;
        signer = load_cert(signfile, FORMAT_UNDEF, "signer certificate");
        if (signer == NULL) {
            BIO_puts(bio_err, "Error loading signer certificate\n");
            goto end;
        }
        if (sign_certfile != NULL) {
            if (!load_certs(sign_certfile, 0, &sign_other, NULL,
                    "signer certificates"))
                goto end;
        }
        key = load_key(keyfile, FORMAT_UNDEF, 0, NULL,
            "signer private key");
        if (key == NULL)
            goto end;

        if (!OCSP_request_sign(req, signer, key, NULL,
                sign_other, sign_flags)) {
            BIO_puts(bio_err, "Error signing OCSP request\n");
            goto end;
        }
    }

    out = bio_open_default(outfile, 'w', FORMAT_TEXT);
    if (out == NULL)
        goto end;

    if (req_text && req != NULL)
        OCSP_REQUEST_print(out, req, 0);

    if (reqout != NULL) {
        derbio = bio_open_default(reqout, 'w', FORMAT_ASN1);
        if (derbio == NULL)
            goto end;
        i2d_OCSP_REQUEST_bio(derbio, req);
        BIO_free(derbio);
    }

    if (rdb != NULL) {
        make_ocsp_response(bio_err, &resp, req, rdb, rca_certs, rsigner, rkey,
            rsign_md, rsign_sigopts, rother, rflags, nmin, ndays,
            badsig, resp_certid_md, rfc9919_mode);
        if (resp == NULL)
            goto end;
        if (cbio != NULL)
            send_ocsp_response(cbio, resp, rfc9919_mode);
    } else if (host != NULL) {
#ifndef OPENSSL_NO_SOCK
        int get_attempted = 0;
        /*
         * RFC 9919 s7.1: serve from the local cache while fresh. A request
         * carrying a nonce cannot match a cached response, so it bypasses.
         */
        if (cache_dir != NULL && !noverify
            && OCSP_REQUEST_get_ext_by_NID(req, NID_id_pkix_OCSP_Nonce, -1) < 0
            && (cache_path = ocsp_cache_path(cache_dir, host, port, path,
                use_ssl, req)) != NULL
            && (resp = ocsp_cache_load(cache_path, req, nsec, maxage)) != NULL)
            from_cache = 1;

        /* Verify a cached response before accepting the cache hit. */
        if (from_cache) {
            store = setup_verify(CAfile, noCAfile, CApath, noCApath,
                CAstore, noCAstore);
            if (store == NULL)
                goto end;

            if (vpmtouched && !X509_STORE_set1_param(store, vpm))
                goto end;

            if (verify_certfile != NULL
                && !load_certs(verify_certfile, 0, &verify_other, NULL,
                    "validator certificates"))
                goto end;

            bs = OCSP_response_get1_basic(resp);
            i = bs != NULL
                ? OCSP_basic_verify(bs, verify_other, store, verify_flags)
                : 0;

            if (i <= 0 && bs != NULL && issuers != NULL) {
                i = OCSP_basic_verify(bs, issuers, store, verify_flags);
                if (i > 0)
                    ERR_clear_error();
            }

            OCSP_BASICRESP_free(bs);
            bs = NULL;

            if (i <= 0) {
                OCSP_RESPONSE_free(resp);
                resp = NULL;
                from_cache = 0;
                ERR_clear_error();
                BIO_puts(bio_err,
                    "Cached OCSP response verification failed, re-querying responder\n");
            }
        }

        if (!from_cache) {
        /*
        * RFC 9919: Attempt HTTP GET when the complete
        * encoded request URL is <= 255 bytes.
        */

            if (rfc9919_mode) {
                resp = process_responder_get(
                req,
                host,
                port,
                path,
                opt_proxy,
                opt_no_proxy,
                use_ssl,
                headers,
                req_timeout,
                &get_attempted);
            }
            if (resp == NULL) {
                if (get_attempted) {
                    ERR_clear_error();
                    BIO_puts(bio_err,
                        "HTTP GET failed, retrying using POST\n");
                }
                resp = process_responder(req, host, port, path, opt_proxy, opt_no_proxy,
                    use_ssl, headers, req_timeout);
            }
            if (resp == NULL)
                goto end;
        }
#else
        BIO_puts(bio_err,
            "Error creating connect BIO - sockets not supported\n");
        goto end;
#endif
    } else if (respin != NULL) {
        derbio = bio_open_default(respin, 'r', FORMAT_ASN1);
        if (derbio == NULL)
            goto end;
        resp = d2i_OCSP_RESPONSE_bio(derbio, NULL);
        BIO_free(derbio);
        if (resp == NULL) {
            BIO_puts(bio_err, "Error reading OCSP response\n");
            goto end;
        }
    } else {
        ret = 0;
        goto end;
    }

done_resp:

    if (respout != NULL) {
        derbio = bio_open_default(respout, 'w', FORMAT_ASN1);
        if (derbio == NULL)
            goto end;
        i2d_OCSP_RESPONSE_bio(derbio, resp);
        BIO_free(derbio);
    }

    if (resp != NULL) {
        i = OCSP_response_status(resp);
        if (i != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
            BIO_printf(out, "Responder Error: %s (%d)\n",
                OCSP_response_status_str(i), i);
            if (!ignore_err && !cbio)
                goto end;
        }

        if (resp_text)
            OCSP_RESPONSE_print(out, resp, 0);
    }

    /* If running as responder don't verify our own response */
    if (cbio != NULL) {
        /* If not unlimited, see if we took all we should. */
        if (accept_count != -1 && --accept_count <= 0) {
            ret = 0;
            goto end;
        }
        BIO_free_all(cbio);
        cbio = NULL;
        OCSP_REQUEST_free(req);
        req = NULL;
        OCSP_RESPONSE_free(resp);
        resp = NULL;
        goto redo_accept;
    }
    if (ridx_filename != NULL) {
        ret = 0;
        goto end;
    }

    if (store == NULL) {
        store = setup_verify(CAfile, noCAfile, CApath, noCApath,
            CAstore, noCAstore);
        if (!store)
            goto end;
    }
    if (vpmtouched)
        X509_STORE_set1_param(store, vpm);
    if (verify_certfile != NULL && verify_other == NULL) {
        if (!load_certs(verify_certfile, 0, &verify_other, NULL,
                "validator certificates"))
            goto end;
    }

    bs = OCSP_response_get1_basic(resp);
    if (bs == NULL) {
        BIO_puts(bio_err, "Error parsing response\n");
        goto end;
    }
    if (rfc9919_mode
            && !check_rfc9919_response(bio_err, bs, nsec, maxage))
        goto end;
    ret = 0;

    if (!noverify) {
        if (req != NULL && ((i = OCSP_check_nonce(req, bs)) <= 0)) {
            if (i == -1)
                BIO_puts(bio_err, "WARNING: no nonce in response\n");
            else {
                BIO_puts(bio_err, "Nonce Verify error\n");
                ret = 1;
                goto end;
            }
        }

        i = from_cache ? 1
            : OCSP_basic_verify(bs, verify_other, store, verify_flags);
        if (i <= 0 && issuers) {
            i = OCSP_basic_verify(bs, issuers, store, verify_flags);
            if (i > 0)
                ERR_clear_error();
        }
        if (i <= 0) {
            BIO_puts(bio_err, "Response Verify Failure\n");
            ERR_print_errors(bio_err);
            ret = 1;
        } else {
            BIO_puts(bio_err, "Response verify OK\n");
#ifndef OPENSSL_NO_SOCK
            /* RFC 9919 s7.1: cache authoritative (verified) responses only */
            if (cache_path != NULL && !from_cache)
                ocsp_cache_store(cache_path, resp);
#endif
        }
    }

    if (!print_ocsp_summary(out, bs, req, reqnames, ids, nsec, maxage, rfc9919_mode))
        ret = 1;

end:
    ERR_print_errors(bio_err);
    X509_free(signer);
    X509_STORE_free(store);
    X509_VERIFY_PARAM_free(vpm);
    sk_OPENSSL_STRING_free(rsign_sigopts);
    EVP_PKEY_free(key);
    EVP_PKEY_free(rkey);
    EVP_MD_free(cert_id_md);
    EVP_MD_free(rsign_md);
    EVP_MD_free(resp_certid_md);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(issuers);
    X509_free(rsigner);
    OSSL_STACK_OF_X509_free(rca_certs);
    free_index(rdb);
    BIO_free_all(cbio);
    BIO_free_all(acbio);
    BIO_free_all(out);
    OCSP_REQUEST_free(req);
    OCSP_RESPONSE_free(resp);
    OCSP_BASICRESP_free(bs);
    sk_OPENSSL_STRING_free(reqnames);
    sk_OCSP_CERTID_free(ids);
    OSSL_STACK_OF_X509_free(sign_other);
    OSSL_STACK_OF_X509_free(verify_other);
    sk_CONF_VALUE_pop_free(headers, X509V3_conf_free);
    OPENSSL_free(thost);
    OPENSSL_free(tport);
    OPENSSL_free(tpath);
    OPENSSL_free(cache_path);

    return ret;
}

#ifndef OPENSSL_NO_POSIX_IO

static int index_changed(CA_DB *rdb)
{
    struct stat sb;

    if (rdb != NULL && stat(rdb->dbfname, &sb) != -1) {
        if (rdb->dbst.st_mtime != sb.st_mtime
            || rdb->dbst.st_ctime != sb.st_ctime
            || rdb->dbst.st_ino != sb.st_ino
            || rdb->dbst.st_dev != sb.st_dev) {
#ifdef HTTP_DAEMON
            syslog(LOG_INFO, "index file changed, reloading");
#else
            BIO_printf(bio_err, "%s: index file changed, reloading\n", prog);
#endif
            return 1;
        }
    }
    return 0;
}

#endif

/**
 * @brief Add a certificate identifier to a request.
 * @param req request created on demand and updated on success
 * @param cert certificate whose status is requested
 * @param cert_id_md certificate identifier digest
 * @param issuer issuer certificate
 * @param ids list of certificate identifiers
 * @param rfc9919_mode reject a second identifier when nonzero
 * @returns 1 on success, 0 on failure
 */
static int add_ocsp_cert(OCSP_REQUEST **req, X509 *cert,
    const EVP_MD *cert_id_md, X509 *issuer,
    STACK_OF(OCSP_CERTID) *ids, int rfc9919_mode)
{
    OCSP_CERTID *id = NULL;

    if (issuer == NULL) {
        BIO_puts(bio_err, "No issuer certificate specified\n");
        return 0;
    }
    if (rfc9919_mode && sk_OCSP_CERTID_num(ids) > 0) {
        BIO_puts(bio_err,
	    "Error: only one certificate per request is allowed "
	    "(RFC 9919 lightweight OCSP profile)\n");
        return 0;
    }
    if (*req == NULL)
        *req = OCSP_REQUEST_new();
    if (*req == NULL)
        goto err;
    id = OCSP_cert_to_id(cert_id_md, cert, issuer);
    if (id == NULL || !sk_OCSP_CERTID_push(ids, id))
        goto err;
    if (!OCSP_request_add0_id(*req, id)) {
        id = NULL;
        goto err;
    }
    return 1;

err:
    OCSP_CERTID_free(id);
    BIO_puts(bio_err, "Error Creating OCSP request\n");
    return 0;
}

/**
 * @brief Add a serial-number certificate identifier to a request.
 * @param req request created on demand and updated on success
 * @param serial certificate serial number in text form
 * @param cert_id_md certificate identifier digest
 * @param issuer issuer certificate
 * @param ids list of certificate identifiers
 * @param rfc9919_mode reject a second identifier when nonzero
 * @returns 1 on success, 0 on failure
 */
static int add_ocsp_serial(OCSP_REQUEST **req, char *serial,
    const EVP_MD *cert_id_md, X509 *issuer,
    STACK_OF(OCSP_CERTID) *ids, int rfc9919_mode)
{
    OCSP_CERTID *id = NULL;
    const X509_NAME *iname;
    const ASN1_BIT_STRING *ikey;
    ASN1_INTEGER *sno;

    if (issuer == NULL) {
        BIO_puts(bio_err, "No issuer certificate specified\n");
        return 0;
    }
    if  (rfc9919_mode && sk_OCSP_CERTID_num(ids) > 0) {
        BIO_puts(bio_err,
           "Error: only one certificate per request is allowed "
           "(RFC 9919 lightweight OCSP profile)\n");
        return 0;
    }
    if (*req == NULL)
        *req = OCSP_REQUEST_new();
    if (*req == NULL)
        goto err;
    iname = X509_get_subject_name(issuer);
    ikey = X509_get0_pubkey_bitstr(issuer);
    sno = s2i_ASN1_INTEGER(NULL, serial);
    if (sno == NULL) {
        BIO_printf(bio_err, "Error converting serial number %s\n", serial);
        return 0;
    }
    id = OCSP_cert_id_new(cert_id_md, iname, ikey, sno);
    ASN1_INTEGER_free(sno);
    if (id == NULL || !sk_OCSP_CERTID_push(ids, id))
        goto err;
    if (!OCSP_request_add0_id(*req, id)) {
        id = NULL;
        goto err;
    }
    return 1;

err:
    OCSP_CERTID_free(id);
    BIO_puts(bio_err, "Error Creating OCSP request\n");
    return 0;
}


/**
 * @brief Validate RFC 9919 response freshness for every SingleResponse.
 * Both thisUpdate and nextUpdate are required in this profile.
 * @param out diagnostic output BIO
 * @param bs basic OCSP response to check
 * @param nsec permitted clock skew in seconds
 * @param maxage maximum age in seconds, or -1 for no additional limit
 * @returns 1 if all entries pass, 0 otherwise
 */
static int check_rfc9919_response(BIO *out, OCSP_BASICRESP *bs,
                                  long nsec, long maxage)
{
    int i, count = OCSP_resp_count(bs);

    if (count <= 0)
        return 0;

    for (i = 0; i < count; i++) {
        OCSP_SINGLERESP *single = OCSP_resp_get0(bs, i);
        ASN1_GENERALIZEDTIME *thisupd = NULL, *nextupd = NULL;

        if (single == NULL
                || OCSP_single_get0_status(single, NULL, NULL,
                                           &thisupd, &nextupd) < 0
                || thisupd == NULL || nextupd == NULL
                || !OCSP_check_validity(thisupd, nextupd, nsec, maxage)) {
            BIO_printf(out, "ERROR: Invalid RFC 9919 response entry %d\n", i);
            return 0;
                }
    }

    return 1;
}

/**
 * @brief Print statuses and check their validity for requested certificates.
 * In RFC 9919 mode, a missing nextUpdate is an error.
 * @param out output BIO
 * @param bs basic OCSP response
 * @param req matching OCSP request
 * @param names names used for the printed results
 * @param ids requested certificate identifiers
 * @param nsec permitted clock skew in seconds
 * @param maxage maximum response age in seconds
 * @param rfc9919_mode enforce the lightweight profile if nonzero
 * @returns 1 on success, 0 on failure
 */
static int print_ocsp_summary(BIO *out, OCSP_BASICRESP *bs, OCSP_REQUEST *req,
    STACK_OF(OPENSSL_STRING) *names,
    STACK_OF(OCSP_CERTID) *ids, long nsec,
    long maxage, int rfc9919_mode)
{
    OCSP_CERTID *id;
    const char *name;
    int i, status, reason;
    ASN1_GENERALIZEDTIME *rev, *thisupd, *nextupd;
    int ret = 1;

    if (req == NULL || !sk_OPENSSL_STRING_num(names))
        return 1;

    if (bs == NULL || !sk_OCSP_CERTID_num(ids))
        return 0;

    for (i = 0; i < sk_OCSP_CERTID_num(ids); i++) {
        id = sk_OCSP_CERTID_value(ids, i);
        name = sk_OPENSSL_STRING_value(names, i);
        BIO_printf(out, "%s: ", name);

        if (!OCSP_resp_find_status(bs, id, &status, &reason,
                &rev, &thisupd, &nextupd)) {
            BIO_puts(out, "ERROR: No Status found.\n");
            ret = 0;
            continue;
        }

	/*
	 * RFC 9919 (Lightweight OCSP Profile) requires next Update to be
	 * present so clients can determine freshness/cache lifetime.
	 * RFC 6960 treats it as optional, so OCSP_check_validity() below
	 * will not itself reject a NULL nextupd --enforce it here.
	*/
        if (rfc9919_mode && nextupd == NULL) {
            BIO_puts(out, "ERROR: No nextUpdate field in response.\n");
	    ret = 0;
	    continue;
	}

        /*
         * Check validity: if invalid write to output BIO so we know which
         * response this refers to.
         */
        if (!OCSP_check_validity(thisupd, nextupd, nsec, maxage)) {
            BIO_puts(out, "WARNING: Status times invalid.\n");
            ERR_print_errors(out);
            ret = 0;
        }
        BIO_printf(out, "%s\n"
                        "\tThis Update: ",
            OCSP_cert_status_str(status));

        ASN1_GENERALIZEDTIME_print(out, thisupd);
        BIO_puts(out, "\n");

        if (nextupd) {
            BIO_puts(out, "\tNext Update: ");
            ASN1_GENERALIZEDTIME_print(out, nextupd);
            BIO_puts(out, "\n");
        }

        if (status != V_OCSP_CERTSTATUS_REVOKED)
            continue;

        if (reason != -1)
            BIO_printf(out, "\tReason: %s\n", OCSP_crl_reason_str(reason));

        BIO_puts(out, "\tRevocation Time: ");
        ASN1_GENERALIZEDTIME_print(out, rev);
        BIO_puts(out, "\n");
    }
    return ret;
}

/**
 * @brief Create an OCSP response from the responder's CA and index records.
 * In RFC 9919 mode, enforce the lightweight request constraints and create
 * a nextUpdate timestamp. Return unauthorized if status cannot be supplied.
 * @param err diagnostic output BIO
 * @param resp receives an allocated OCSP response
 * @param req incoming request
 * @param db responder certificate status database
 * @param ca issuer certificates
 * @param rcert responder signing certificate
 * @param rkey responder signing key
 * @param rmd response signing digest
 * @param sigopts responder signature options
 * @param rother additional responder certificates
 * @param flags response signing flags
 * @param nmin minutes until nextUpdate
 * @param ndays days until nextUpdate, or -1 when unspecified
 * @param badsig whether to corrupt the signature for tests
 * @param resp_md optional certificate identifier digest override
 * @param rfc9919_mode enforce RFC 9919 constraints if nonzero
 */
static void make_ocsp_response(BIO *err, OCSP_RESPONSE **resp, OCSP_REQUEST *req,
    CA_DB *db, STACK_OF(X509) *ca, X509 *rcert,
    EVP_PKEY *rkey, const EVP_MD *rmd,
    STACK_OF(OPENSSL_STRING) *sigopts,
    STACK_OF(X509) *rother, unsigned long flags,
    int nmin, int ndays, int badsig,
    const EVP_MD *resp_md, int rfc9919_mode)
{
    ASN1_TIME *thisupd = NULL, *nextupd = NULL;
    OCSP_CERTID *cid;
    OCSP_BASICRESP *bs = NULL;
    int i, id_count;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pkctx = NULL;

    id_count = OCSP_request_onereq_count(req);

    if (id_count <= 0
            || (rfc9919_mode && id_count > 1)) {
        *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST, NULL);
        goto end;
    }

    if (rfc9919_mode) {
        int j;
        if (OCSP_ONEREQ_get_ext_count(OCSP_request_onereq_get0(req, 0)) > 0) {
            BIO_puts(err,
                "Rejecting request: disallowed singleRequestExtensions present\n");
            *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST, NULL);
            goto end;
        }
        /*
	 * RFC 9919 3.1.1: clients SHOULD NOT include  requestExtensions
	 * except the nonce. This is a SHOULD NOT, not a MUST NOT, so
	 * reject only non-nonce extensions rather than any extension
	 */
        for (j=0; j < OCSP_REQUEST_get_ext_count(req); j++) {
            const X509_EXTENSION *ext = OCSP_REQUEST_get_ext(req, j);
            const ASN1_OBJECT *obj = X509_EXTENSION_get_object(ext);

            if (OBJ_obj2nid(obj) != NID_id_pkix_OCSP_Nonce) {
                BIO_puts(err,
                    "Rejecting request: disallowed requestExtensions present\n");
                *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST,
                    NULL);
                goto end;
            }
        }
    }

    bs = OCSP_BASICRESP_new();
    if (bs == NULL) {
        *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR, bs);
        goto end;
    }
    thisupd = X509_gmtime_adj(NULL, 0);
    if (rfc9919_mode && ndays == -1) {
        /* Default to a 60-minute validity period in RFC 9919 mode. */
        ndays = 0;
        nmin = 60;
    }
    if (ndays != -1)
        nextupd = X509_time_adj_ex(NULL, ndays, nmin * 60, NULL);
    if (thisupd == NULL || (rfc9919_mode && nextupd == NULL)) {
        BIO_puts(err, "Error generating RFC 9919 response timestamps\n");
        *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR, NULL);
        goto end;
    }
    /* Examine each certificate id in the request */
    for (i = 0; i < id_count; i++) {
        OCSP_ONEREQ *one;
        ASN1_INTEGER *serial;
        char **inf;
        int jj;
        int found = 0;
        ASN1_OBJECT *cert_id_md_oid;
        EVP_MD *cert_id_md;
        OCSP_CERTID *cid_resp_md = NULL;

        one = OCSP_request_onereq_get0(req, i);
        cid = OCSP_onereq_get0_id(one);

        OCSP_id_get0_info(NULL, &cert_id_md_oid, NULL, NULL, cid);

        cert_id_md = EVP_MD_fetch(app_get0_libctx(), OBJ_nid2sn(OBJ_obj2nid(cert_id_md_oid)),
            app_get0_propq());
        if (cert_id_md == NULL) {
            *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR,
                NULL);
            goto end;
        }
        for (jj = 0; jj < sk_X509_num(ca) && !found; jj++) {
            X509 *ca_cert = sk_X509_value(ca, jj);
            OCSP_CERTID *ca_id = OCSP_cert_to_id(cert_id_md, NULL, ca_cert);

            if (ca_id == NULL) {
                *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR,
                    NULL);
                EVP_MD_free(cert_id_md);
                goto end;
            }

            if (OCSP_id_issuer_cmp(ca_id, cid) == 0) {
                found = 1;
                if (resp_md != NULL)
                    cid_resp_md = OCSP_cert_to_id(resp_md, NULL, ca_cert);
            }
            OCSP_CERTID_free(ca_id);
        }
        EVP_MD_free(cert_id_md);
        OCSP_id_get0_info(NULL, NULL, NULL, &serial, cid);
        inf = lookup_serial(db, serial);

        /* at this point, we can have cid be an alias of cid_resp_md */
        cid = (cid_resp_md != NULL) ? cid_resp_md : cid;

        if (!found) {
            if (rfc9919_mode) {
                *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_UNAUTHORIZED, NULL);
                goto end;
            }
            OCSP_basic_add1_status(bs, cid,
                V_OCSP_CERTSTATUS_UNKNOWN,
                0, NULL, thisupd, nextupd);
            continue;
        }
        if (inf == NULL) {
            if (rfc9919_mode) {
                OCSP_CERTID_free(cid_resp_md);
                *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_UNAUTHORIZED, NULL);
                goto end;
            }
            OCSP_basic_add1_status(bs, cid,
                V_OCSP_CERTSTATUS_UNKNOWN,
                0, NULL, thisupd, nextupd);
        } else if (inf[DB_type][0] == DB_TYPE_VAL) {
            OCSP_basic_add1_status(bs, cid,
                V_OCSP_CERTSTATUS_GOOD,
                0, NULL, thisupd, nextupd);
        } else if (inf[DB_type][0] == DB_TYPE_REV) {
            ASN1_OBJECT *inst = NULL;
            ASN1_TIME *revtm = NULL;
            ASN1_GENERALIZEDTIME *invtm = NULL;
            OCSP_SINGLERESP *single;
            int reason = -1;

            unpack_revinfo(&revtm, &reason, &inst, &invtm, inf[DB_rev_date]);
            single = OCSP_basic_add1_status(bs, cid,
                V_OCSP_CERTSTATUS_REVOKED,
                reason, revtm, thisupd, nextupd);
            if (single == NULL) {
                *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR,
                    NULL);
                goto end;
            }
            if (invtm != NULL)
                OCSP_SINGLERESP_add1_ext_i2d(single, NID_invalidity_date,
                    invtm, 0, 0);
            else if (inst != NULL)
                OCSP_SINGLERESP_add1_ext_i2d(single,
                    NID_hold_instruction_code, inst,
                    0, 0);
            ASN1_OBJECT_free(inst);
            ASN1_TIME_free(revtm);
            ASN1_GENERALIZEDTIME_free(invtm);
        }
        OCSP_CERTID_free(cid_resp_md);
    }

    OCSP_copy_nonce(bs, req);

    mctx = EVP_MD_CTX_new();
    if (mctx == NULL || !EVP_DigestSignInit(mctx, &pkctx, rmd, NULL, rkey)) {
        *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR, NULL);
        goto end;
    }
    for (i = 0; i < sk_OPENSSL_STRING_num(sigopts); i++) {
        char *sigopt = sk_OPENSSL_STRING_value(sigopts, i);

        if (pkey_ctrl_string(pkctx, sigopt) <= 0) {
            BIO_printf(err, "parameter error \"%s\"\n", sigopt);
            ERR_print_errors(bio_err);
            *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR,
                NULL);
            goto end;
        }
    }
    if (!OCSP_basic_sign_ctx(bs, rcert, mctx, rother, flags)) {
        *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR, bs);
        goto end;
    }

    if (badsig) {
        const ASN1_OCTET_STRING *sig = OCSP_resp_get0_signature(bs);
        /* XXX Casts away const, because it mutates the value! */
        if (!corrupt_signature((ASN1_STRING *)sig))
            goto end;
    }

    *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, bs);

end:
    EVP_MD_CTX_free(mctx);
    ASN1_TIME_free(thisupd);
    ASN1_TIME_free(nextupd);
    OCSP_BASICRESP_free(bs);
}

static char **lookup_serial(CA_DB *db, ASN1_INTEGER *ser)
{
    int i;
    BIGNUM *bn = NULL;
    char *itmp, *row[DB_NUMBER], **rrow;
    for (i = 0; i < DB_NUMBER; i++)
        row[i] = NULL;
    bn = ASN1_INTEGER_to_BN(ser, NULL);
    OPENSSL_assert(bn); /* FIXME: should report an error at this
                         * point and abort */
    if (BN_is_zero(bn)) {
        itmp = OPENSSL_strdup("00");
        OPENSSL_assert(itmp);
    } else {
        itmp = BN_bn2hex(bn);
    }
    row[DB_serial] = itmp;
    BN_free(bn);
    rrow = TXT_DB_get_by_index(db->db, DB_serial, row);
    OPENSSL_free(itmp);
    return rrow;
}

static int do_responder(OCSP_REQUEST **preq, BIO **pcbio, BIO *acbio,
    int timeout)
{
#ifndef OPENSSL_NO_SOCK
    return http_server_get_asn1_req(ASN1_ITEM_rptr(OCSP_REQUEST),
        (ASN1_VALUE **)preq, NULL, pcbio, acbio,
        NULL /* found_keep_alive */,
        prog, 1 /* accept_get */, timeout);
#else
    BIO_puts(bio_err,
        "Error getting OCSP request - sockets not supported\n");
    *preq = NULL;
    return 0;
#endif
}

#ifndef OPENSSL_NO_SOCK
/**
 * @brief Build HTTP caching headers for an RFC 9919 OCSP response.
 * Only a successful response with one entry and usable timestamps is
 * eligible. The headers use CRLF line endings and include an ETag based
 * on the SHA-256 digest of the encoded OCSP response.
 * @param resp encoded response source
 * @param buf destination for the header lines
 * @param len capacity of buf in bytes
 * @returns 1 if the headers were generated, 0 otherwise
 */
static int build_cache_headers(OCSP_RESPONSE *resp, char *buf, size_t len)
{
    OCSP_BASICRESP *bs = NULL;
    ASN1_GENERALIZEDTIME *thisupd = NULL, *nextupd = NULL;
    const ASN1_GENERALIZEDTIME *produced;
    unsigned char *der = NULL, md[32];
    char date[HTTP_DATE_MAX], lastmod[HTTP_DATE_MAX], expires[HTTP_DATE_MAX];
    char etag[65];
    int derlen, days, secs, i, r, ok = 0;
    long window, maxage;

    if (OCSP_response_status(resp) != OCSP_RESPONSE_STATUS_SUCCESSFUL
        || (bs = OCSP_response_get1_basic(resp)) == NULL
        || OCSP_resp_count(bs) != 1 /* RFC 9919 mode: exactly one cert */
        /* returns the cert status (GOOD == 0), or -1 on error */
        || OCSP_single_get0_status(OCSP_resp_get0(bs, 0), NULL, NULL,
               &thisupd, &nextupd) < 0
        || thisupd == NULL || nextupd == NULL
        || (produced = OCSP_resp_get0_produced_at(bs)) == NULL
        || !ASN1_TIME_diff(&days, &secs, thisupd, nextupd)
        || (derlen = i2d_OCSP_RESPONSE(resp, &der)) <= 0
        || !EVP_Q_digest(app_get0_libctx(), "SHA256", app_get0_propq(),
               der, derlen, md, NULL)
        || !http_date(NULL, date, sizeof(date)) /* NULL = now */
        || !http_date(produced, lastmod, sizeof(lastmod))
        || !http_date(nextupd, expires, sizeof(expires)))
        goto end;

    for (i = 0; i < 32; i++)
        snprintf(etag + 2 * i, 3, "%02x", md[i]);

    /* max-age must land strictly between thisUpdate and nextUpdate */
    window = (long)days * 86400 + secs;
    maxage = window > 1 ? window / 2 : 0;

    r = snprintf(buf, len,
        "Date: %s\r\n"
        "Last-Modified: %s\r\n"
        "Expires: %s\r\n"
        "ETag: \"%s\"\r\n"
        "Cache-Control: max-age=%ld, public, no-transform, must-revalidate\r\n",
        date, lastmod, expires, etag, maxage);
    ok = r > 0 && (size_t)r < len;

end:
    OPENSSL_free(der);
    OCSP_BASICRESP_free(bs);
    return ok;
}
#endif /* OPENSSL_NO_SOCK */

/**
 * @brief Send an OCSP response, adding cache headers when eligible.
 * @param cbio HTTP connection BIO
 * @param resp OCSP response to send
 * @param rfc9919_mode enable RFC 9919 cache headers if nonzero
 * @returns 1 on success, 0 on failure
 */
static int send_ocsp_response(BIO *cbio, const OCSP_RESPONSE *resp,
                              int rfc9919_mode)
{
#ifndef OPENSSL_NO_SOCK
    char headers[512];
    const char *extra_headers = NULL;

    if (rfc9919_mode
        && build_cache_headers((OCSP_RESPONSE *)resp,
                               headers, sizeof(headers))) {
        extra_headers = headers;
                               }

    if (extra_headers != NULL) {
        return http_server_send_asn1_resp_hdrs(
            prog, cbio,
            0 /* no keep-alive */,
            "application/ocsp-response",
            extra_headers,
            ASN1_ITEM_rptr(OCSP_RESPONSE),
            (const ASN1_VALUE *)resp);
    }

    return http_server_send_asn1_resp(
        prog, cbio,
        0 /* no keep-alive */,
        "application/ocsp-response",
        ASN1_ITEM_rptr(OCSP_RESPONSE),
        (const ASN1_VALUE *)resp);
#else
    BIO_puts(bio_err,
        "Error sending OCSP response - sockets not supported\n");
    return 0;
#endif
}
#ifndef OPENSSL_NO_SOCK
/**
 * @brief Calculate the signed interval between two ASN.1 times.
 * @param from start of the interval
 * @param to end of the interval
 * @param secs receives the interval in seconds; may be negative
 * @returns 1 on success, 0 on failure
 */
static int ocsp_secs(const ASN1_TIME *from, const ASN1_TIME *to, long *secs)
{
    int d, s;

    if (!ASN1_TIME_diff(&d, &s, from, to))
        return 0;
    *secs = (long)d * 86400 + s;
    return 1;
}

/**
 * @brief Derive a local cache filename for a responder and OCSP request.
 * The filename is a SHA-256 digest of the responder URL, a NUL separator,
 * and the DER-encoded request, followed by the .der suffix.
 * @param dir caller-supplied cache directory
 * @param host responder hostname
 * @param port responder port, or NULL
 * @param path responder path, or NULL
 * @param use_ssl nonzero for HTTPS
 * @param req OCSP request to identify
 * @returns allocated path to be freed with OPENSSL_free(), or NULL
 */
static char *ocsp_cache_path(const char *dir, const char *host,
    const char *port, const char *path, int use_ssl, OCSP_REQUEST *req)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD *sha256 = NULL;
    unsigned char *der = NULL, md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    char id[1024], *out = NULL;
    int derlen, idlen, n, i;
    size_t outlen;

    idlen = snprintf(id, sizeof(id), "%s://%s:%s/%s",
        use_ssl == 1 ? "https" : "http", host,
        port != NULL ? port : "", path != NULL ? path : "");
    derlen = i2d_OCSP_REQUEST(req, &der);
    sha256 = EVP_MD_fetch(app_get0_libctx(), "SHA256", app_get0_propq());

    if (ctx == NULL || sha256 == NULL
        || idlen < 0 || (size_t)idlen >= sizeof(id) || derlen <= 0
        || !EVP_DigestInit_ex(ctx, sha256, NULL)
        || !EVP_DigestUpdate(ctx, id, (size_t)idlen + 1) /* includes NUL */
        || !EVP_DigestUpdate(ctx, der, (size_t)derlen)
        || !EVP_DigestFinal_ex(ctx, md, &mdlen))
        goto end;

    outlen = strlen(dir) + 1 + 2 * mdlen + sizeof(".der");
    if ((out = OPENSSL_malloc(outlen)) == NULL)
        goto end;
    n = snprintf(out, outlen, "%s/", dir);
    for (i = 0; i < (int)mdlen; i++)
        n += snprintf(out + n, outlen - n, "%02x", md[i]);
    snprintf(out + n, outlen - n, ".der");
end:
    OPENSSL_free(der);
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(sha256);
    return out;
}

/**
 * @brief Load a cached OCSP response within its freshness window.
 * Reject entries lacking usable timestamps. A cache miss, parse failure,
 * or stale entry returns NULL; normal signature verification still follows
 * in the caller before the response can be trusted.
 * @param file path of the cached DER-encoded response
 * @param req OCSP request the cached response must match
 * @param nsec permitted clock skew in seconds
 * @param maxage maximum response age in seconds
 * @returns a newly allocated response or NULL on cache miss
 */
static OCSP_RESPONSE *ocsp_cache_load(const char *file,
    OCSP_REQUEST *req, long nsec, long maxage)
{
    BIO *in = BIO_new_file(file, "rb");
    OCSP_RESPONSE *resp = NULL;
    OCSP_BASICRESP *bs = NULL;
    OCSP_ONEREQ *one = NULL;
    OCSP_CERTID *id = NULL;
    ASN1_GENERALIZEDTIME *thisupd = NULL, *nextupd = NULL;
    ASN1_TIME *now = NULL;
    long age, window;
    int ok = 0;

    if (in == NULL) {
        ERR_clear_error();
        return NULL;
    }

    if ((resp = d2i_OCSP_RESPONSE_bio(in, NULL)) != NULL
        && OCSP_response_status(resp) == OCSP_RESPONSE_STATUS_SUCCESSFUL
        && (bs = OCSP_response_get1_basic(resp)) != NULL
        && OCSP_resp_count(bs) == 1
        && OCSP_request_onereq_count(req) == 1
        && (one = OCSP_request_onereq_get0(req, 0)) != NULL
        && (id = OCSP_onereq_get0_id(one)) != NULL
        && OCSP_resp_find(bs, id, -1) >= 0
        && OCSP_check_nonce(req, bs) > 0
        && OCSP_single_get0_status(OCSP_resp_get0(bs, 0), NULL, NULL,
               &thisupd, &nextupd) >= 0
        && thisupd != NULL && nextupd != NULL
        && OCSP_check_validity(thisupd, nextupd, nsec, maxage)
        && (now = X509_gmtime_adj(NULL, 0)) != NULL
        && ocsp_secs(thisupd, now, &age)
        && ocsp_secs(thisupd, nextupd, &window))
        ok = age >= 0 && age < window / 2;

    ASN1_TIME_free(now);
    OCSP_BASICRESP_free(bs);
    BIO_free(in);

    if (!ok) {
        OCSP_RESPONSE_free(resp);
        resp = NULL;
        ERR_clear_error();
    }

    return resp;
}

/**
 * @brief Write a verified OCSP response to the on-disk cache.
 * The caller must have verified the response before calling this helper.
 * @param file destination cache file
 * @param resp DER-encoded response source
 */
static void ocsp_cache_store(const char *file, OCSP_RESPONSE *resp)
{
    BIO *out = BIO_new_file(file, "wb");

    /* a torn write from a concurrent run fails to parse later: a miss */
    if (out == NULL || i2d_OCSP_RESPONSE_bio(out, resp) <= 0)
        BIO_printf(bio_err, "Warning: cannot write OCSP cache file %s\n", file);
    BIO_free(out);
}
#endif

#ifndef OPENSSL_NO_SOCK
OCSP_RESPONSE *process_responder(OCSP_REQUEST *req, const char *host,
    const char *port, const char *path,
    const char *proxy, const char *no_proxy,
    int use_ssl, STACK_OF(CONF_VALUE) *headers,
    int req_timeout)
{
    SSL_CTX *ctx = NULL;
    OCSP_RESPONSE *resp = NULL;

    if (use_ssl == 1) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (ctx == NULL) {
            BIO_puts(bio_err, "Error creating SSL context.\n");
            goto end;
        }
    }

    resp = (OCSP_RESPONSE *)
        app_http_post_asn1(host, port, path, proxy, no_proxy,
            ctx, headers, "application/ocsp-request",
            (ASN1_VALUE *)req, ASN1_ITEM_rptr(OCSP_REQUEST),
            "application/ocsp-response",
            req_timeout, ASN1_ITEM_rptr(OCSP_RESPONSE));

    if (resp == NULL)
        BIO_puts(bio_err, "Error querying OCSP responder\n");

end:
    SSL_CTX_free(ctx);
    return resp;
}
#endif

#ifndef OPENSSL_NO_SOCK
/**
 * @brief Send an OCSP request using HTTP GET when its URL is short enough.
 * The request is DER encoded, Base64 encoded, and URI percent encoded.
 * A URL longer than 255 bytes is left for the caller to send using POST.
 * A failed GET returns NULL so the caller can retry using POST.
 * @param req OCSP request
 * @param host responder hostname
 * @param port responder port, or NULL
 * @param path responder path, or NULL
 * @param proxy HTTP(S) proxy URL, or NULL
 * @param no_proxy addresses bypassing the proxy, or NULL
 * @param use_ssl nonzero to use HTTPS
 * @param headers additional HTTP headers
 * @param req_timeout request timeout
 * @param attempted set to 1 if GET is attempted, 0 if no GET was sent
 * @returns allocated OCSP response, or NULL on failure or POST fallback
 */
static OCSP_RESPONSE *process_responder_get(
    OCSP_REQUEST *req,
    const char *host,
    const char *port,
    const char *path,
    const char *proxy,
    const char *no_proxy,
    int use_ssl,
    STACK_OF(CONF_VALUE) *headers,
    int req_timeout,
    int *attempted)
{
    unsigned char *der = NULL;
    unsigned char *b64 = NULL;
    char *url = NULL;
    char *p;
    SSL_CTX *ctx = NULL;
    OCSP_RESPONSE *resp = NULL;
    int der_len, b64_len;
    size_t base_len, encoded_len = 0;
    size_t i, url_len, path_len;
    const char *scheme = use_ssl == 1 ? "https" : "http";
    const char *req_path = path != NULL && *path != '\0' ? path : "/";
    const char *leading_slash, *trailing_slash;

    *attempted = 0;

    /*
     * Use POST when the responder URL contains a query string
     * or fragment, since appending the encoded request would
     * produce an incorrect GET URL.
     */
    if (strchr(req_path, '?') != NULL
        || strchr(req_path, '#') != NULL)
        return NULL;
    /* Normalize the path separators before constructing the GET URL. */
    path_len = strlen(req_path);
    leading_slash = req_path[0] == '/' ? "" : "/";
    trailing_slash = req_path[path_len - 1] == '/' ? "" : "/";

    /* DER-encode the OCSP request. */
    der_len = i2d_OCSP_REQUEST(req, &der);
    if (der_len <= 0)
        goto end;

    /* Base64-encode the DER request. */
    b64 = OPENSSL_malloc(4 * ((der_len + 2) / 3) + 1);
    if (b64 == NULL)
        goto end;

    b64_len = EVP_EncodeBlock(b64, der, der_len);
    if (b64_len <= 0)
        goto end;

    /*
     * RFC 3986 URL encoding:
     * '+' becomes %2B
     * '/' becomes %2F
     * '=' becomes %3D
     */
    for (i = 0; i < (size_t)b64_len; i++) {
        if (b64[i] == '+' || b64[i] == '/' || b64[i] == '=')
            encoded_len += 3;
        else
            encoded_len++;
    }
    /* Include any required leading and trailing path separators. */
    base_len = strlen(scheme) + 3 + strlen(host)
        + (port != NULL ? strlen(port) + 1 : 0)
        + strlen(leading_slash)
        + path_len
        + strlen(trailing_slash);
    url_len = base_len + encoded_len;

    /*
     * RFC 9919 Section 6:
     * GET MUST be used when the complete encoded URL
     * is less than or equal to 255 bytes.
     */
    if (url_len > 255)
        goto end;
    url = OPENSSL_malloc(url_len + 1);
    if (url == NULL)
        goto end;

    if (port != NULL) {
        snprintf(url, url_len + 1, "%s://%s:%s%s%s%s",
            scheme, host, port, leading_slash, req_path,
            trailing_slash);
    } else {
        snprintf(url, url_len + 1, "%s://%s%s%s%s",
            scheme, host, leading_slash, req_path,
            trailing_slash);
    }
    /* Append the URL-encoded Base64 request. */
    p = url + strlen(url);

    for (i = 0; i < (size_t)b64_len; i++) {
        if (b64[i] == '+') {
            memcpy(p, "%2B", 3);
            p += 3;
        } else if (b64[i] == '/') {
            memcpy(p, "%2F", 3);
            p += 3;
        } else if (b64[i] == '=') {
            memcpy(p, "%3D", 3);
            p += 3;
        } else {
            *p++ = b64[i];
        }
    }
    *p = '\0';
    /* Create TLS context for HTTPS connections. */
    if (use_ssl == 1) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (ctx == NULL)
            goto end;
    }

    *attempted = 1;

    /* Perform ASN.1 HTTP GET. */
    resp = (OCSP_RESPONSE *)app_http_get_asn1(
        url,
        proxy,
        no_proxy,
        ctx,
        headers,
        req_timeout,
        "application/ocsp-response",
        ASN1_ITEM_rptr(OCSP_RESPONSE));

end:
    OPENSSL_free(der);
    OPENSSL_free(b64);
    OPENSSL_free(url);
    SSL_CTX_free(ctx);

    return resp;
}
#endif
