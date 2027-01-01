/*
 * Copyright 2012-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>

#include <openssl/e_os2.h>
#include <openssl/err.h>
#include <openssl/macros.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "internal/nelem.h"
#include "testutil.h"

#if !defined(OPENSSL_NO_DEPRECATED_4_1)
OSSL_BEGIN_ALLOW_DEPRECATED
static const char *const names[] = {
    "a", "b", ".", "*", "@",
    ".a", "a.", ".b", "b.", ".*", "*.", "*@", "@*", "a@", "@a", "b@", "..",
    "-example.com", "example-.com",
    "@@", "**", "*.com", "*com", "*.*.com", "*com", "com*", "*example.com",
    "*@example.com", "test@*.example.com", "example.com", "www.example.com",
    "test.www.example.com", "*.example.com", "*.www.example.com",
    "test.*.example.com", "www.*.com",
    ".www.example.com", "*www.example.com",
    "example.net", "xn--rger-koa.example.com",
    "*.xn--rger-koa.example.com", "www.xn--rger-koa.example.com",
    "*.good--example.com", "www.good--example.com",
    "*.xn--bar.com", "xn--foo.xn--bar.com",
    "a.example.com", "b.example.com",
    "postmaster@example.com", "Postmaster@example.com",
    "postmaster@EXAMPLE.COM",
    NULL
};

static const char *const exceptions[] = {
    "set CN: host: [*.example.com] matches [a.example.com]",
    "set CN: host: [*.example.com] matches [b.example.com]",
    "set CN: host: [*.example.com] matches [www.example.com]",
    "set CN: host: [*.example.com] matches [xn--rger-koa.example.com]",
    "set CN: host: [*.www.example.com] matches [test.www.example.com]",
    "set CN: host: [*.www.example.com] matches [.www.example.com]",
    "set CN: host: [*www.example.com] matches [www.example.com]",
    "set CN: host: [test.www.example.com] matches [.www.example.com]",
    "set CN: host: [*.xn--rger-koa.example.com] matches [www.xn--rger-koa.example.com]",
    "set CN: host: [*.xn--bar.com] matches [xn--foo.xn--bar.com]",
    "set CN: host: [*.good--example.com] matches [www.good--example.com]",
    "set CN: host-no-wildcards: [*.www.example.com] matches [.www.example.com]",
    "set CN: host-no-wildcards: [test.www.example.com] matches [.www.example.com]",
    "set emailAddress: email: [postmaster@example.com] does not match [Postmaster@example.com]",
    "set emailAddress: email: [postmaster@EXAMPLE.COM] does not match [Postmaster@example.com]",
    "set emailAddress: email: [Postmaster@example.com] does not match [postmaster@example.com]",
    "set emailAddress: email: [Postmaster@example.com] does not match [postmaster@EXAMPLE.COM]",
    "set dnsName: host: [*.example.com] matches [www.example.com]",
    "set dnsName: host: [*.example.com] matches [a.example.com]",
    "set dnsName: host: [*.example.com] matches [b.example.com]",
    "set dnsName: host: [*.example.com] matches [xn--rger-koa.example.com]",
    "set dnsName: host: [*.www.example.com] matches [test.www.example.com]",
    "set dnsName: host-no-wildcards: [*.www.example.com] matches [.www.example.com]",
    "set dnsName: host-no-wildcards: [test.www.example.com] matches [.www.example.com]",
    "set dnsName: host: [*.www.example.com] matches [.www.example.com]",
    "set dnsName: host: [*www.example.com] matches [www.example.com]",
    "set dnsName: host: [test.www.example.com] matches [.www.example.com]",
    "set dnsName: host: [*.xn--rger-koa.example.com] matches [www.xn--rger-koa.example.com]",
    "set dnsName: host: [*.xn--bar.com] matches [xn--foo.xn--bar.com]",
    "set dnsName: host: [*.good--example.com] matches [www.good--example.com]",
    "set rfc822Name: email: [postmaster@example.com] does not match [Postmaster@example.com]",
    "set rfc822Name: email: [Postmaster@example.com] does not match [postmaster@example.com]",
    "set rfc822Name: email: [Postmaster@example.com] does not match [postmaster@EXAMPLE.COM]",
    "set rfc822Name: email: [postmaster@EXAMPLE.COM] does not match [Postmaster@example.com]",
    NULL
};

static int is_exception(const char *msg)
{
    const char *const *p;

    for (p = exceptions; *p; ++p)
        if (strcmp(msg, *p) == 0)
            return 1;
    return 0;
}

static int set_cn(X509 *crt, ...)
{
    int ret = 0;
    X509_NAME *n = NULL;
    va_list ap;

    va_start(ap, crt);
    n = X509_NAME_new();
    if (n == NULL)
        goto out;

    while (1) {
        int nid;
        const char *name;

        nid = va_arg(ap, int);
        if (nid == 0)
            break;
        name = va_arg(ap, const char *);
        if (!X509_NAME_add_entry_by_NID(n, nid, MBSTRING_ASC,
                (unsigned char *)name, -1, -1, 1))
            goto out;
    }
    if (!X509_set_subject_name(crt, n))
        goto out;
    ret = 1;
out:
    X509_NAME_free(n);
    va_end(ap);
    return ret;
}

/*-
int             X509_add_ext(X509 *x, X509_EXTENSION *ex, int loc);
X509_EXTENSION *X509_EXTENSION_create_by_NID(X509_EXTENSION **ex,
                        int nid, int crit, ASN1_OCTET_STRING *data);
int             X509_add_ext(X509 *x, X509_EXTENSION *ex, int loc);
*/

static int set_altname(X509 *crt, ...)
{
    int ret = 0;
    GENERAL_NAMES *gens = NULL;
    GENERAL_NAME *gen = NULL;
    ASN1_IA5STRING *ia5 = NULL;
    va_list ap;
    va_start(ap, crt);
    gens = sk_GENERAL_NAME_new_null();
    if (gens == NULL)
        goto out;
    while (1) {
        int type;
        const char *name;
        type = va_arg(ap, int);
        if (type == 0)
            break;
        name = va_arg(ap, const char *);

        gen = GENERAL_NAME_new();
        if (gen == NULL)
            goto out;
        ia5 = ASN1_IA5STRING_new();
        if (ia5 == NULL)
            goto out;
        if (!ASN1_STRING_set1_string(ia5, name))
            goto out;
        switch (type) {
        case GEN_EMAIL:
        case GEN_DNS:
            GENERAL_NAME_set0_value(gen, type, ia5);
            ia5 = NULL;
            break;
        default:
            abort();
        }
        if (!sk_GENERAL_NAME_push(gens, gen))
            goto out;
        gen = NULL;
    }
    if (!X509_add1_ext_i2d(crt, NID_subject_alt_name, gens, 0, 0))
        goto out;
    ret = 1;
out:
    ASN1_IA5STRING_free(ia5);
    GENERAL_NAME_free(gen);
    GENERAL_NAMES_free(gens);
    va_end(ap);
    return ret;
}

static int set_cn1(X509 *crt, const char *name)
{
    return set_cn(crt, NID_commonName, name, 0);
}

static int set_email1(X509 *crt, const char *name)
{
    return set_cn(crt, NID_pkcs9_emailAddress, name, 0);
}

static int set_altname_dns(X509 *crt, const char *name)
{
    return set_altname(crt, GEN_DNS, name, 0);
}

static int set_altname_dns2(X509 *crt, const char *name)
{
    return set_altname(crt, GEN_DNS, "dummy.example.org", GEN_DNS, name, 0);
}

static int set_altname_email(X509 *crt, const char *name)
{
    return set_altname(crt, GEN_EMAIL, name, 0);
}

static int set_altname_email2(X509 *crt, const char *name)
{
    return set_altname(crt, GEN_EMAIL, "dummy@example.com", GEN_EMAIL, name, 0);
}
OSSL_END_ALLOW_DEPRECATED
#endif /* !defined(OPENSSL_NO_DEPRECATED_4_1) */

struct set_name_fn {
    int (*fn)(X509 *, const char *);
    const char *name;
    int host;
    int email;
    int subject; /* name is in the subject DN, so needs ALWAYS_CHECK_SUBJECT */
};

#if !defined(OPENSSL_NO_DEPRECATED_4_1)
OSSL_BEGIN_ALLOW_DEPRECATED
static const struct set_name_fn name_fns[] = {
    { set_cn1, "set CN", 1, 0, 1 },
    { set_email1, "set emailAddress", 0, 1, 1 },
    { set_altname_dns, "set dnsName", 1, 0, 0 },
    { set_altname_dns2, "set dnsName", 1, 0, 0 },
    { set_altname_email, "set rfc822Name", 0, 1, 0 },
    { set_altname_email2, "set rfc822Name", 0, 1, 0 },
};

static X509 *make_cert(void)
{
    X509 *crt = NULL;

    if (!TEST_ptr(crt = X509_new()))
        return NULL;
    if (!TEST_true(X509_set_version(crt, X509_VERSION_3))) {
        X509_free(crt);
        return NULL;
    }
    return crt;
}

static int check_message(const struct set_name_fn *fn, const char *op,
    const char *nameincert, int match, const char *name)
{
    char msg[1024];

    if (match < 0)
        return 1;
    snprintf(msg, sizeof(msg), "%s: %s: [%s] %s [%s]",
        fn->name, op, nameincert,
        match ? "matches" : "does not match", name);
    if (is_exception(msg))
        return 1;
    TEST_error("%s", msg);
    return 0;
}

static int run_cert(X509 *crt, const char *nameincert,
    const struct set_name_fn *fn)
{
    const char *const *pname = names;
    int failed = 0;
    unsigned int subj = fn->subject ? X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT : 0;

    for (; *pname != NULL; ++pname) {
        int samename = OPENSSL_strcasecmp(nameincert, *pname) == 0;
        size_t namelen = strlen(*pname);
        char *name = OPENSSL_malloc(namelen + 1);
        int match, ret;

        if (!TEST_ptr(name))
            return 0;
        memcpy(name, *pname, namelen + 1);

        match = -1;
        if (!TEST_int_ge(ret = X509_check_host(crt, name, namelen, subj, NULL),
                0)) {
            failed = 1;
        } else if (fn->host) {
            if (ret == 1 && !samename)
                match = 1;
            if (ret == 0 && samename)
                match = 0;
        } else if (ret == 1)
            match = 1;
        if (!TEST_true(check_message(fn, "host", nameincert, match, *pname)))
            failed = 1;

        match = -1;
        if (!TEST_int_ge(ret = X509_check_host(crt, name, namelen,
                             X509_CHECK_FLAG_NO_WILDCARDS | subj,
                             NULL),
                0)) {
            failed = 1;
        } else if (fn->host) {
            if (ret == 1 && !samename)
                match = 1;
            if (ret == 0 && samename)
                match = 0;
        } else if (ret == 1)
            match = 1;
        if (!TEST_true(check_message(fn, "host-no-wildcards",
                nameincert, match, *pname)))
            failed = 1;

        match = -1;
        ret = X509_check_email(crt, name, namelen, subj);
        if (fn->email) {
            if (ret && !samename)
                match = 1;
            if (!ret && samename && strchr(nameincert, '@') != NULL)
                match = 0;
        } else if (ret)
            match = 1;
        if (!TEST_true(check_message(fn, "email", nameincert, match, *pname)))
            failed = 1;
        OPENSSL_free(name);
    }

    return failed == 0;
}

static int call_run_cert(int i)
{
    int failed = 0;
    const struct set_name_fn *pfn = &name_fns[i];
    X509 *crt;
    const char *const *pname;

    TEST_info("%s", pfn->name);
    for (pname = names; *pname != NULL; pname++) {
        if (!TEST_ptr(crt = make_cert())
            || !TEST_true(pfn->fn(crt, *pname))
            || !run_cert(crt, *pname, pfn))
            failed = 1;
        X509_free(crt);
    }
    return failed == 0;
}

/*
 * name64 is a well-formed dNSName exactly 64 bytes long; name68 is the same
 * 64 bytes followed by a further label, so it too is a well-formed dNSName
 * but 68 bytes long. The 64-byte prefix of name68 is thus a valid, distinct
 * name -- a check that only compared the first 64 bytes would wrongly treat
 * the two as equal.
 */
static const char name64[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com";
static const char name68[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com.net";

static int test_long_names(void)
{
    X509 *crt = NULL;
    int failed = 0;

    /*
     * A dNSName may exceed 64 bytes. Each name matches itself but not the
     * other: the 64-byte name must not match the 68-byte certificate, nor
     * vice versa (no truncation to 64 bytes).
     */
    if (!TEST_ptr(crt = make_cert())
        || !TEST_true(set_altname_dns(crt, name68))
        || !TEST_int_eq(X509_check_host(crt, name68, 0, 0, NULL), 1)
        || !TEST_int_eq(X509_check_host(crt, name64, 0, 0, NULL), 0))
        failed = 1;
    X509_free(crt);
    crt = NULL;

    if (!TEST_ptr(crt = make_cert())
        || !TEST_true(set_altname_dns(crt, name64))
        || !TEST_int_eq(X509_check_host(crt, name64, 0, 0, NULL), 1)
        || !TEST_int_eq(X509_check_host(crt, name68, 0, 0, NULL), 0))
        failed = 1;
    X509_free(crt);
    crt = NULL;

    /*
     * The 64-byte name can be a commonName and is matched when subject
     * checking is requested; the 68-byte name, which shares its first 64
     * bytes, must not match it.
     */
    if (!TEST_ptr(crt = make_cert())
        || !TEST_true(set_cn1(crt, name64))
        || !TEST_int_eq(X509_check_host(crt, name64, 0,
                            X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT, NULL),
            1)
        || !TEST_int_eq(X509_check_host(crt, name68, 0,
                            X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT, NULL),
            0))
        failed = 1;
    X509_free(crt);

    return failed == 0;
}

/*
 * The subject commonName / emailAddress is consulted during verification
 * only when X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT is set, and never when
 * X509_CHECK_FLAG_NEVER_CHECK_SUBJECT is set -- whether or not a subject
 * alternative name of the corresponding type is present. In particular the
 * default, flags == 0, matches neither, even when the certificate has no
 * subject alternative name at all.
 */
static int test_check_subject_flags(void)
{
    X509 *crt = NULL;
    int failed = 0;

    /* Subject commonName, no SAN. */
    if (!TEST_ptr(crt = make_cert())
        || !TEST_true(set_cn1(crt, "example.com"))
        || !TEST_int_eq(X509_check_host(crt, "example.com", 0, 0, NULL), 0)
        || !TEST_int_eq(X509_check_host(crt, "example.com", 0,
                            X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT, NULL),
            1)
        || !TEST_int_eq(X509_check_host(crt, "example.com", 0,
                            X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, NULL),
            0))
        failed = 1;
    X509_free(crt);
    crt = NULL;

    /*
     * A non-matching dNSName SAN alongside a matching commonName: the SAN
     * matches its own name, the requested name does not match the SAN, and
     * the commonName is consulted only under ALWAYS_CHECK_SUBJECT -- never
     * by default, despite a SAN being present.
     */
    if (!TEST_ptr(crt = make_cert())
        || !TEST_true(set_cn1(crt, "example.com"))
        || !TEST_true(set_altname_dns(crt, "san.example.net"))
        || !TEST_int_eq(X509_check_host(crt, "san.example.net", 0, 0, NULL), 1)
        || !TEST_int_eq(X509_check_host(crt, "example.com", 0, 0, NULL), 0)
        || !TEST_int_eq(X509_check_host(crt, "example.com", 0,
                            X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT, NULL),
            1)
        || !TEST_int_eq(X509_check_host(crt, "example.com", 0,
                            X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, NULL),
            0))
        failed = 1;
    X509_free(crt);
    crt = NULL;

    /* Subject emailAddress, no SAN. */
    if (!TEST_ptr(crt = make_cert())
        || !TEST_true(set_email1(crt, "user@example.com"))
        || !TEST_int_eq(X509_check_email(crt, "user@example.com", 0, 0), 0)
        || !TEST_int_eq(X509_check_email(crt, "user@example.com", 0,
                            X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT),
            1)
        || !TEST_int_eq(X509_check_email(crt, "user@example.com", 0,
                            X509_CHECK_FLAG_NEVER_CHECK_SUBJECT),
            0))
        failed = 1;
    X509_free(crt);
    crt = NULL;

    /* A non-matching rfc822Name SAN alongside a matching subject emailAddress. */
    if (!TEST_ptr(crt = make_cert())
        || !TEST_true(set_email1(crt, "user@example.com"))
        || !TEST_true(set_altname_email(crt, "san@example.net"))
        || !TEST_int_eq(X509_check_email(crt, "san@example.net", 0, 0), 1)
        || !TEST_int_eq(X509_check_email(crt, "user@example.com", 0, 0), 0)
        || !TEST_int_eq(X509_check_email(crt, "user@example.com", 0,
                            X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT),
            1)
        || !TEST_int_eq(X509_check_email(crt, "user@example.com", 0,
                            X509_CHECK_FLAG_NEVER_CHECK_SUBJECT),
            0))
        failed = 1;
    X509_free(crt);

    return failed == 0;
}
OSSL_END_ALLOW_DEPRECATED
#endif /* !defined(OPENSSL_NO_DEPRECATED_4_1) */

static struct gennamedata {
    const unsigned char der[22];
    size_t derlen;
} gennames[] = {
    { /*
       * [0] {
       *   OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585.2.1 }
       *   [0] {
       *     SEQUENCE {}
       *   }
       * }
       */
        {
            0xa0, 0x13, 0x06, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04,
            0x01, 0x84, 0xb7, 0x09, 0x02, 0x01, 0xa0, 0x02, 0x30, 0x00 },
        21 },
    { /*
       * [0] {
       *   OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585.2.1 }
       *   [0] {
       *     [APPLICATION 0] {}
       *   }
       * }
       */
        {
            0xa0, 0x13, 0x06, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04,
            0x01, 0x84, 0xb7, 0x09, 0x02, 0x01, 0xa0, 0x02, 0x60, 0x00 },
        21 },
    { /*
       * [0] {
       *   OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585.2.1 }
       *   [0] {
       *     UTF8String { "a" }
       *   }
       * }
       */
        {
            0xa0, 0x14, 0x06, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04,
            0x01, 0x84, 0xb7, 0x09, 0x02, 0x01, 0xa0, 0x03, 0x0c, 0x01, 0x61 },
        22 },
    { /*
       * [0] {
       *   OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585.2.2 }
       *   [0] {
       *     UTF8String { "a" }
       *   }
       * }
       */
        {
            0xa0, 0x14, 0x06, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04,
            0x01, 0x84, 0xb7, 0x09, 0x02, 0x02, 0xa0, 0x03, 0x0c, 0x01, 0x61 },
        22 },
    { /*
       * [0] {
       *   OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585.2.1 }
       *   [0] {
       *     UTF8String { "b" }
       *   }
       * }
       */
        {
            0xa0, 0x14, 0x06, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04,
            0x01, 0x84, 0xb7, 0x09, 0x02, 0x01, 0xa0, 0x03, 0x0c, 0x01, 0x62 },
        22 },
    { /*
       * [0] {
       *   OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585.2.1 }
       *   [0] {
       *     BOOLEAN { TRUE }
       *   }
       * }
       */
        {
            0xa0, 0x14, 0x06, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04,
            0x01, 0x84, 0xb7, 0x09, 0x02, 0x01, 0xa0, 0x03, 0x01, 0x01, 0xff },
        22 },
    { /*
       * [0] {
       *   OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585.2.1 }
       *   [0] {
       *     BOOLEAN { FALSE }
       *   }
       * }
       */
        {
            0xa0, 0x14, 0x06, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04,
            0x01, 0x84, 0xb7, 0x09, 0x02, 0x01, 0xa0, 0x03, 0x01, 0x01, 0x00 },
        22 },
    { /* [1 PRIMITIVE] { "a" } */
        {
            0x81, 0x01, 0x61 },
        3 },
    { /* [1 PRIMITIVE] { "b" } */
        {
            0x81, 0x01, 0x62 },
        3 },
    { /* [2 PRIMITIVE] { "a" } */
        {
            0x82, 0x01, 0x61 },
        3 },
    { /* [2 PRIMITIVE] { "b" } */
        {
            0x82, 0x01, 0x62 },
        3 },
    { /*
       * [4] {
       *   SEQUENCE {
       *     SET {
       *       SEQUENCE {
       *         # commonName
       *         OBJECT_IDENTIFIER { 2.5.4.3 }
       *         UTF8String { "a" }
       *       }
       *     }
       *   }
       * }
       */
        {
            0xa4, 0x0e, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55,
            0x04, 0x03, 0x0c, 0x01, 0x61 },
        16 },
    { /*
       * [4] {
       *   SEQUENCE {
       *     SET {
       *       SEQUENCE {
       *         # commonName
       *         OBJECT_IDENTIFIER { 2.5.4.3 }
       *         UTF8String { "b" }
       *       }
       *     }
       *   }
       * }
       */
        {
            0xa4, 0x0e, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55,
            0x04, 0x03, 0x0c, 0x01, 0x62 },
        16 },
    { /*
       * [5] {
       *   [1] {
       *     UTF8String { "a" }
       *   }
       * }
       */
        {
            0xa5, 0x05, 0xa1, 0x03, 0x0c, 0x01, 0x61 },
        7 },
    { /*
       * [5] {
       *   [1] {
       *     UTF8String { "b" }
       *   }
       * }
       */
        {
            0xa5, 0x05, 0xa1, 0x03, 0x0c, 0x01, 0x62 },
        7 },
    { /*
       * [5] {
       *   [0] {
       *     UTF8String {}
       *   }
       *   [1] {
       *     UTF8String { "a" }
       *   }
       * }
       */
        {
            0xa5, 0x09, 0xa0, 0x02, 0x0c, 0x00, 0xa1, 0x03, 0x0c, 0x01, 0x61 },
        11 },
    { /*
       * [5] {
       *   [0] {
       *     UTF8String { "a" }
       *   }
       *   [1] {
       *     UTF8String { "a" }
       *   }
       * }
       */
        {
            0xa5, 0x0a, 0xa0, 0x03, 0x0c, 0x01, 0x61, 0xa1, 0x03, 0x0c, 0x01,
            0x61 },
        12 },
    { /*
       * [5] {
       *   [0] {
       *     UTF8String { "b" }
       *   }
       *   [1] {
       *     UTF8String { "a" }
       *   }
       * }
       */
        {
            0xa5, 0x0a, 0xa0, 0x03, 0x0c, 0x01, 0x62, 0xa1, 0x03, 0x0c, 0x01,
            0x61 },
        12 },
    { /* [6 PRIMITIVE] { "a" } */
        {
            0x86, 0x01, 0x61 },
        3 },
    { /* [6 PRIMITIVE] { "b" } */
        {
            0x86, 0x01, 0x62 },
        3 },
    { /* [7 PRIMITIVE] { `11111111` } */
        {
            0x87, 0x04, 0x11, 0x11, 0x11, 0x11 },
        6 },
    { /* [7 PRIMITIVE] { `22222222`} */
        {
            0x87, 0x04, 0x22, 0x22, 0x22, 0x22 },
        6 },
    { /* [7 PRIMITIVE] { `11111111111111111111111111111111` } */
        {
            0x87, 0x10, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 },
        18 },
    { /* [7 PRIMITIVE] { `22222222222222222222222222222222` } */
        {
            0x87, 0x10, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22 },
        18 },
    { /* [8 PRIMITIVE] { 1.2.840.113554.4.1.72585.2.1 } */
        {
            0x88, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04, 0x01, 0x84,
            0xb7, 0x09, 0x02, 0x01 },
        15 },
    { /* [8 PRIMITIVE] { 1.2.840.113554.4.1.72585.2.2 } */
        {
            0x88, 0x0d, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04, 0x01, 0x84,
            0xb7, 0x09, 0x02, 0x02 },
        15 },
    { /*
       * Regression test for CVE-2023-0286.
       */
        {
            0xa3, 0x00 },
        2 }
};

static int test_GENERAL_NAME_cmp(void)
{
    size_t i, j;
    GENERAL_NAME **namesa = OPENSSL_malloc(sizeof(*namesa)
        * OSSL_NELEM(gennames));
    GENERAL_NAME **namesb = OPENSSL_malloc(sizeof(*namesb)
        * OSSL_NELEM(gennames));
    int testresult = 0;

    if (!TEST_ptr(namesa) || !TEST_ptr(namesb))
        goto end;

    for (i = 0; i < OSSL_NELEM(gennames); i++) {
        const unsigned char *derp = gennames[i].der;

        /*
         * We create two versions of each GENERAL_NAME so that we ensure when
         * we compare them they are always different pointers.
         */
        namesa[i] = d2i_GENERAL_NAME(NULL, &derp, (long)gennames[i].derlen);
        derp = gennames[i].der;
        namesb[i] = d2i_GENERAL_NAME(NULL, &derp, (long)gennames[i].derlen);
        if (!TEST_ptr(namesa[i]) || !TEST_ptr(namesb[i]))
            goto end;
    }

    /* Every name should be equal to itself and not equal to any others. */
    for (i = 0; i < OSSL_NELEM(gennames); i++) {
        for (j = 0; j < OSSL_NELEM(gennames); j++) {
            if (i == j) {
                if (!TEST_int_eq(GENERAL_NAME_cmp(namesa[i], namesb[j]), 0))
                    goto end;
            } else {
                if (!TEST_int_ne(GENERAL_NAME_cmp(namesa[i], namesb[j]), 0))
                    goto end;
            }
        }
    }
    testresult = 1;

end:
    for (i = 0; i < OSSL_NELEM(gennames); i++) {
        if (namesa != NULL)
            GENERAL_NAME_free(namesa[i]);
        if (namesb != NULL)
            GENERAL_NAME_free(namesb[i]);
    }
    OPENSSL_free(namesa);
    OPENSSL_free(namesb);

    return testresult;
}

#if !defined(OPENSSL_NO_RFC3779)
static int test_x509v3_addr_get_safi(void)
{

    IPAddressFamily *f = NULL;
    int ret = 0;
    unsigned char testdat[3] = { 0x00, 0x01, 0x07 };
    unsigned char testdat1[2] = { 0x00, 0x01 };

    if (!TEST_ptr(f = IPAddressFamily_new()))
        goto err;

    if (!TEST_true(ASN1_OCTET_STRING_set(f->addressFamily, testdat, sizeof(testdat))))
        goto err;

    if (!TEST_int_eq(X509v3_addr_get_safi(f), 7))
        goto err;

    if (!TEST_true(ASN1_OCTET_STRING_set(f->addressFamily, testdat1, sizeof(testdat1))))
        goto err;

    if (!TEST_int_eq(X509v3_addr_get_safi(f), 0))
        goto err;

    ret = 1;

err:
    IPAddressFamily_free(f);
    return ret;
}
#endif

/* DER subjectAltName values, including bytes that cannot occur in C strings. */
static const struct {
    const unsigned char der[32];
    int len;
    int duplicate;
    int expected; /* -1 for failure */
} uri_tests[] = {
    { { 0 }, 0, 0, 0 }, /* No extension */
    { { 0x30, 3, 0x82, 1, 'a' }, 5, 0, 0 }, /* DNS only */
    { { 0x30, 18, 0x86, 3, 'z', ':', '~', 0x82, 1, 'a',
          0x86, 3, 'a', ' ', 'b', 0x86, 3, 'z', ':', '~' },
        20, 0, 3 },
    { { 0x30, 3, 0x86, 1, 'a' }, 5, 1, -1 }, /* Duplicate extension */
    { { 0x30, 3, 0x86, 1 }, 4, 0, -1 }, /* Truncated */
    { { 0x30, 2, 0x86, 0 }, 4, 0, -1 },
    { { 0x30, 8, 0x86, 1, 'a', 0x86, 3, 'b', 0, 'c' }, 10, 0, -1 },
    { { 0x30, 3, 0x86, 1, 0x1f }, 5, 0, -1 },
    { { 0x30, 3, 0x86, 1, 0x7f }, 5, 0, -1 },
    { { 0x30, 3, 0x86, 1, 0x80 }, 5, 0, -1 },
};

static int test_get1_uris(int idx)
{
    X509 *x = X509_new();
    ASN1_OCTET_STRING *data = NULL;
    X509_EXTENSION *ext = NULL;
    STACK_OF(OPENSSL_STRING) *uris = NULL;
    int expected = uri_tests[idx].expected;
    int ret = 0;

    if (!TEST_ptr(x))
        goto end;
    if (uri_tests[idx].len != 0) {
        if (!TEST_ptr(data = ASN1_OCTET_STRING_new())
            || !TEST_true(ASN1_OCTET_STRING_set(data, uri_tests[idx].der,
                uri_tests[idx].len))
            || !TEST_ptr(ext = X509_EXTENSION_create_by_NID(NULL,
                NID_subject_alt_name, 0, data))
            || !TEST_true(X509_add_ext(x, ext, -1))
            || (uri_tests[idx].duplicate && !TEST_true(X509_add_ext(x, ext, -1))))
            goto end;
    }

    ERR_clear_error();
    if (expected < 0) {
        ret = TEST_int_eq(X509_get1_uris(x, &uris), 0)
            && TEST_ptr_null(uris)
            && TEST_ulong_ne(ERR_peek_error(), 0);
        ERR_clear_error();
        goto end;
    }
    if (!TEST_int_eq(X509_get1_uris(x, &uris), 1)
        || !TEST_ulong_eq(ERR_peek_error(), 0)
        || !TEST_ptr(uris)
        || !TEST_int_eq(sk_OPENSSL_STRING_num(uris), expected))
        goto end;
    ret = expected == 0
        || (TEST_str_eq(sk_OPENSSL_STRING_value(uris, 0), "z:~")
            && TEST_str_eq(sk_OPENSSL_STRING_value(uris, 1), "a b")
            && TEST_str_eq(sk_OPENSSL_STRING_value(uris, 2), "z:~"));

end:
    X509_uris_free(uris);
    X509_EXTENSION_free(ext);
    ASN1_OCTET_STRING_free(data);
    X509_free(x);
    return ret;
}

static int test_get1_uris_mfail(void)
{
    X509 *x = X509_new();
    X509_EXTENSION *ext = NULL;
    STACK_OF(OPENSSL_STRING) *uris = NULL;
    int ret = -1;

    /* Include enough URIs to exercise stack growth. */
    if (!TEST_ptr(x)
        || !TEST_ptr(ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_subject_alt_name,
            "URI:urn:a,URI:urn:b,URI:urn:c,URI:urn:d,URI:urn:e"))
        || !TEST_true(X509_add_ext(x, ext, -1)))
        goto end;

    MFAIL_start();
    ret = X509_get1_uris(x, &uris);
    MFAIL_end();
    if (ret == 0) {
        if (!TEST_ptr_null(uris) || !TEST_ulong_ne(ERR_peek_error(), 0))
            ret = -1;
    } else if (!TEST_int_eq(sk_OPENSSL_STRING_num(uris), 5)) {
        ret = -1;
    }

end:
    X509_uris_free(uris);
    X509_EXTENSION_free(ext);
    X509_free(x);
    return ret;
}

int setup_tests(void)
{
#if !defined(OPENSSL_NO_DEPRECATED_4_1)
    ADD_ALL_TESTS(call_run_cert, OSSL_NELEM(name_fns));
    ADD_TEST(test_long_names);
    ADD_TEST(test_check_subject_flags);
#endif /* !defined(OPENSSL_NO_DEPRECATED_4_1) */
    ADD_TEST(test_GENERAL_NAME_cmp);
    ADD_ALL_TESTS(test_get1_uris, OSSL_NELEM(uri_tests));
    ADD_MFAIL_TEST(test_get1_uris_mfail);

#if !defined(OPENSSL_NO_RFC3779)
    ADD_TEST(test_x509v3_addr_get_safi);
#endif
    return 1;
}
